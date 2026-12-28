package com.b3xal.headeranalyzer.deser;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.collaborator.CollaboratorClient;
import burp.api.montoya.collaborator.Interaction;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.util.regex.Matcher;

/**
 * rCeChAiN multiplex detection: ONE shared Collaborator domain + each gadget tagged with its name as customData.
 * When an interaction arrives, customData identifies EXACTLY which gadget chain fired.
 */
public class CollaboratorMonitor implements Runnable {
    private final MontoyaApi api;
    private final CollaboratorClient client;
    private volatile String sharedDomain = null;
    private final Map<String, GadgetInfo> gadgetsByName = new ConcurrentHashMap<>();
    private volatile boolean running = false;
    private Thread monitorThread;

    public record GadgetInfo(String command, long createdAt, HttpService targetService, HttpRequestResponse requestResponse) {}

    public CollaboratorMonitor(MontoyaApi api) {
        this.api = api;
        this.client = api.collaborator().createClient();
    }

    /** Generate ONE shared Collaborator domain for ALL gadgets (rCeChAiN multiplex). */
    public String generateSharedDomain() {
        try {
            sharedDomain = client.generatePayload().toString();
            return sharedDomain;
        } catch (Exception ex) {
            return null;
        }
    }

    /** Register a gadget to this shared domain (gadget name becomes the customData). */
    public void registerGadget(String gadgetName, String command, HttpService targetService, HttpRequestResponse rr) {
        gadgetsByName.put(gadgetName, new GadgetInfo(command, System.currentTimeMillis(), targetService, rr));
    }

    public String getSharedDomain() {
        return sharedDomain;
    }

    public void start() {
        if (running) return;
        running = true;
        monitorThread = new Thread(this, "Quimera-rCeChAiN-Monitor");
        monitorThread.setDaemon(true);
        monitorThread.start();
    }

    public void stop() {
        running = false;
        if (monitorThread != null) monitorThread.interrupt();
    }

    @Override
    public void run() {
        while (running) {
            try {
                // No gadget registered means the analyst has not generated a deserialization
                // payload this session: stay completely idle and never poll the Collaborator
                // server, so loading the extension causes no unsolicited outbound activity.
                if (gadgetsByName.isEmpty()) {
                    Thread.sleep(TimeUnit.SECONDS.toMillis(1));
                    continue;
                }
                List<Interaction> interactions = client.getAllInteractions();

                for (Interaction interaction : interactions) {
                    // Extract gadget name from HTTP request path (e.g., "GET /CommonsCollections4")
                    String gadgetName = interaction.customData().orElse(null);
                    if (gadgetName == null && interaction.httpDetails().isPresent()) {
                        try {
                            var rr = interaction.httpDetails().get().requestResponse();
                            if (rr != null && rr.request() != null) {
                                String url = rr.request().url();
                                // Extract path segment that matches a known chainname
                                // For Ruby: test_mode, whoami, curl_post, exfil_curl, exfil_wget
                                // For Java: CommonsCollections1, CommonsCollections2, etc.
                                Matcher m = Pattern
                                        .compile("/([A-Za-z0-9_]+)(?:[?#/]|$)").matcher(url);
                                String extracted = null;
                                String[] rubyChains = {"whoami", "exfil_curl", "exfil_wget", "test_mode", "curl_post"};
                                m.reset();
                                while (m.find()) {
                                    String segment = m.group(1);
                                    for (String chain : rubyChains) {
                                        // Exact match or segment is a prefix of chain (truncated case)
                                        if (segment.startsWith(chain) || chain.startsWith(segment.replaceAll("_+$", ""))) {
                                            extracted = chain;
                                            break;
                                        }
                                    }
                                    if (extracted != null) break;
                                }

                                // Second pass: if no Ruby chain found, take last alphanumeric segment (Java gadgets)
                                if (extracted == null) {
                                    m.reset();
                                    while (m.find()) {
                                        String segment = m.group(1);
                                        // Java gadgets don't have underscores; take if it's pure alphanumeric
                                        if (segment.matches("[A-Za-z0-9]+")) {
                                            extracted = segment;
                                        }
                                    }
                                }

                                if (extracted != null && !extracted.isEmpty()) {
                                    gadgetName = extracted;
                                }
                            }
                        } catch (Exception ex) {
                            // Best-effort gadget-name extraction; fall through with customData/null.
                        }
                    }

                    String clientIp = interaction.clientIp() != null
                            ? interaction.clientIp().getHostAddress() : "unknown";

                    GadgetInfo info = (gadgetName != null) ? gadgetsByName.get(gadgetName) : null;
                    createIssue(interaction, gadgetName, info, clientIp);
                }

                Thread.sleep(TimeUnit.SECONDS.toMillis(1));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (Exception ex) {
                // Transient polling error; the loop retries on the next tick without spamming logs.
            }
        }
    }

    private void createIssue(Interaction interaction, String gadgetName, GadgetInfo info, String clientIp) {
        try {
            String gadget = gadgetName != null ? gadgetName : "Unknown chain";
            String command = info != null ? info.command() : "(not recorded)";

            // Map gadget name to language + version
            String langVersion = "Unknown";
            if (gadgetName != null) {
                if (gadgetName.equals("whoami") || gadgetName.equals("test_mode") ||
                    gadgetName.equals("curl_post") || gadgetName.equals("exfil_curl") ||
                    gadgetName.equals("exfil_wget")) {
                    langVersion = "Ruby on Rails 2.7";
                    gadget = langVersion + " (" + gadgetName + ")";
                } else if (gadgetName.startsWith("Commons") || gadgetName.startsWith("Spring")) {
                    langVersion = "Java";
                    gadget = "Java - " + gadgetName;
                }
            }

            String name = "Insecure Deserialization (RCE) - " + gadget;
            String interactionDetail = "(DNS callback received)";
            try {
                if (interaction.httpDetails().isPresent()) {
                    var httpDetails = interaction.httpDetails().get();
                    var rr = httpDetails.requestResponse();
                    if (rr != null) {
                        interactionDetail = "<b>HTTP Request:</b><br><pre>" +
                                escapeHtml(rr.request().toString()) + "</pre><br>" +
                                "<b>HTTP Response:</b><br><pre>" +
                                escapeHtml(rr.response() != null ? rr.response().toString() : "(no response)") +
                                "</pre>";
                    }
                }
            } catch (Exception ex) {
                interactionDetail = "(error capturing interaction details)";
            }
            String rrDetail = interactionDetail;
            String detail = "<b>rCeChAiN deserialization exploitation confirmed via Collaborator callback.</b><br><br>" +
                    "A serialized object payload generated by Quimera triggered an out-of-band interaction, " +
                    "confirming the target deserialized attacker-controlled data.<br><br>" +
                    "<b>Gadget chain:</b> " + escapeHtml(gadget) + "<br>" +
                    "<b>Command:</b> " + escapeHtml(command) + "<br>" +
                    "<b>Interaction type:</b> " + interaction.type() + "<br>" +
                    "<b>Source IP:</b> " + clientIp + "<br>" +
                    "<b>Timestamp:</b> " + interaction.timeStamp() + "<br><br>" +
                    "<b>Collaborator interaction details:</b><br>" +
                    "<pre>" + escapeHtml(rrDetail) + "</pre>";

            String remediation = "Do not deserialize untrusted data. Use safe serialization formats with validation, " +
                    "implement look-ahead deserialization with allow-lists, or use integrity checks (HMAC).";

            HttpService service = info != null ? info.targetService() : null;
            String baseUrl = service != null
                    ? (service.secure() ? "https://" : "http://") + service.host()
                    : "https://" + sharedDomain;

            AuditIssue issue;
            if (info != null && info.requestResponse() != null && service != null) {
                issue = AuditIssue.auditIssue(name, detail, remediation, baseUrl,
                        AuditIssueSeverity.HIGH, AuditIssueConfidence.CERTAIN,
                        null, null, AuditIssueSeverity.HIGH, info.requestResponse());
            } else {
                // Use Collaborator interaction if available (HTTP details)
                List<HttpRequestResponse> rrList = List.of();
                if (interaction.httpDetails().isPresent()) {
                    try {
                        var rr = interaction.httpDetails().get().requestResponse();
                        if (rr != null) {
                            rrList = List.of(rr);
                        }
                    } catch (Exception ex) {
                        // Keep empty list
                    }
                }
                issue = AuditIssue.auditIssue(name, detail, remediation, baseUrl,
                        AuditIssueSeverity.HIGH, AuditIssueConfidence.CERTAIN,
                        null, null, AuditIssueSeverity.HIGH, rrList);
            }

            api.siteMap().add(issue);
        } catch (Exception ex) {
            // Issue surfaces in Burp's Issues tab on success; a failure here is non-fatal and silent.
        }
    }

    private static String escapeHtml(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
