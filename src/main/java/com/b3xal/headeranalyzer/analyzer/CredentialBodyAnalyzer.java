package com.b3xal.headeranalyzer.analyzer;

import com.b3xal.headeranalyzer.config.CookiesAndAuthConfig;
import com.b3xal.headeranalyzer.model.*;
import com.b3xal.headeranalyzer.util.JsonUtil;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Bounded passive auth-only body discovery, informed by SensitiveDiscoverer's section-aware,
 * high-specificity pattern methodology (Apache-2.0), reimplemented for Quimera. */
public final class CredentialBodyAnalyzer {
    private CredentialBodyAnalyzer() {}
    static final int MAX_BODY = 5_000_000;
    private static final int MAX_NODES = 500;
    /** One hostile/generated response must not manufacture an unbounded number of rows, but a
     * real page containing several distinct credentials must retain evidence for each of them. */
    private static final int MAX_DISTINCT_VALUES_PER_SIGNATURE = 12;
    /** Common response envelopes used by API gateways and application façades.  Only these
     * explicit wrappers are traversed: a token-like value in an arbitrary nested object must
     * remain reportable unless the surrounding response actually looks like token issuance. */
    private static final Set<String> OAUTH_RESPONSE_WRAPPERS = Set.of(
            "data", "payload", "result", "tokenresponse", "tokens");
    private static final Set<String> OAUTH_EXPIRY_FIELDS = Set.of(
            "expires", "expiresin", "expiresinseconds", "refreshexpiresin",
            "refreshexpiresinseconds", "expiresat", "expireson", "expiry",
            "expiration", "expirationtime", "validuntil");
    private static final Set<String> OAUTH_PROTOCOL_FIELDS = Set.of(
            "tokentype", "scope", "issuedtokentype", "sessionstate");
    private static final String FIELD_SEPARATOR = "\\s*(?::|=(?!=|>))\\s*";
    private static final String NAMED_RESPONSE_ISSUE_PREFIX =
            "Authentication secret embedded in client-visible response: ";
    private static final Pattern QUALIFIED_JS_FIELD = Pattern.compile(
            "[A-Za-z_$][A-Za-z0-9_$]*(?:\\.[A-Za-z_$][A-Za-z0-9_$]*)+");
    private static final Pattern UPPER_CONFIG_IDENTIFIER = Pattern.compile(
            "\\p{Lu}[\\p{Lu}\\p{M}0-9_]*+(?:\\.[\\p{Lu}0-9][\\p{Lu}\\p{M}0-9_]*+)*+");
    private static final Pattern LOWER_CONFIG_IDENTIFIER = Pattern.compile(
            "\\p{Ll}[\\p{Ll}\\p{M}0-9]*+(?:[._][\\p{Ll}\\p{M}0-9]++)++");
    private static final Pattern UNICODE_ESCAPE = Pattern.compile("(?<!\\\\)\\\\u([0-9A-Fa-f]{4})");
    private static final Pattern PASSWORD_UI_FIELD = Pattern.compile(
            "(?:forgot|forget|recover|reset|restore|change|update|confirm|repeat|show|hide|enter|new|current)"
                    + "(?:your)?password(?:label|title|text|link|button|hint|message)?");
    private static final Pattern PASSWORD_UI_INLINE_TAG = Pattern.compile("(?i)</?(?:span|strong|em|b|i|u|small)\\s*>");
    private static final Pattern PASSWORD_FEEDBACK = Pattern.compile(
            "(?i)(?:this|that|it)\\s+(?:is|was)\\s+(?:[a-z0-9-]+\\s+){1,8}(?:passwords?|passphrases?)[.!]?");
    private static final Pattern JS_MEMBER_NAME = Pattern.compile("[A-Za-z_$][A-Za-z0-9_$]{0,127}");
    private static final Pattern JS_DESCRIPTOR_FUNCTION = Pattern.compile(
            "\\s*,\\s*(?:value|get|set|\"(?:value|get|set)\"|'(?:value|get|set)')"
                    + "\\s*:\\s*(?:async\\s+)?function\\b");
    private static final Pattern JS_QUERY_TOKEN_EXPRESSION = Pattern.compile(
            "\\+\\s*(?:[A-Za-z_$][A-Za-z0-9_$]*\\.)+token\\s*\\+");
    private static final Pattern JS_TEMPLATE_NAMESPACE_PREFIX = Pattern.compile("[a-z]+(?:\\.[a-z]+){2,}\\.");
    private static final Pattern JS_CONCATENATED_MEMBER = Pattern.compile(
            "\\s*\\+\\s*[A-Za-z_$][A-Za-z0-9_$]*\\.");
    private static final Pattern SINGLE_QUOTED_PROPERTY_SEPARATOR = Pattern.compile("'\\s*:\\s*");
    private static final Pattern HTML_SCRIPT_START = Pattern.compile(
            "(?is)<!--.*?(?:-->|\\z)|<script(?=[\\s>])((?:\"[^\"]*+\"|'[^']*+'|[^\"'<>])*+)>");
    private static final Pattern HTML_SCRIPT_END = Pattern.compile("(?i)</script(?=[\\s/>])[^<>]*+>");
    private static final Pattern HTML_SCRIPT_TYPE = Pattern.compile(
            "(?i)\\stype\\s*=\\s*(\"[^\"]*\"|'[^']*'|[^\\s]+)|\"[^\"]*\"|'[^']*'");
    private static final Set<String> JAVASCRIPT_MEDIA_TYPES = Set.of(
            "application/javascript", "text/javascript", "application/ecmascript", "text/ecmascript",
            "application/x-javascript", "text/x-javascript");
    private static final Pattern PASSWORD_UI_TEXT = Pattern.compile(
            "(?:"
                    + "(?:has olvidado|olvidaste|olvido|recuperar|recupera|restablecer|restablece|"
                    + "cambiar|cambia|actualizar|confirmar|repetir|mostrar|ocultar|introduce|escribe|ingresa)"
                    + " (?:tu |su |mi |la |una )?(?:contrasena|contrasenya|clave)(?: actual| nueva| de nuevo)?"
                    + "|(?:nueva|actual) (?:contrasena|contrasenya)"
                    + "|(?:forgot(?:ten)?|recover|reset|restore|change|update|confirm|repeat|show|hide|enter)"
                    + " (?:your |my |the |a |new |current )?(?:password|passphrase)(?: again)?"
                    + "|(?:new|current) password"
                    // French (accents already stripped and text lowercased before matching):
                    // "Veuillez saisir/confirmer (le/un/votre) mot de passe", "nouveau mot de
                    // passe", "mot de passe oublie". Same hardcoded-phrase approach as the
                    // Spanish/English branches above: per-language (does not generalize to German,
                    // Italian, ...), but it never hides a real secret because the value must match
                    // a known prompt phrase in full.
                    + "|(?:veuillez |merci de |priere de )?"
                    + "(?:confirmer|saisir|entrer|entrez|ressaisir|reinitialiser|modifier|changer|"
                    + "repeter|afficher|masquer|oublier)"
                    + "(?: (?:le|la|les|un|une|votre|vos|son|mon|ma|ton|ta|nouveau|nouvelle|a|de))*"
                    + "(?: mots? de passe| passphrase)"
                    + "|(?:(?:nouveau|nouvelle|ancien|ancienne|votre|vos|le|la|un|une|mon|ma|ton|ta) )*"
                    + "mots? de passe(?: (?:oublie|actuel|actuelle|nouveau|nouvelle|confirme|confirmee))?"
                    + ")");
    /** A real quoted JSON/JS property, or a real unquoted JS identifier, followed by an assignment.
     * The two branches are deliberately separate: making the key quotes optional interpreted UI
     * strings such as createElement("label", null, "Password:") as assignments. Group 4 is the
     * value; group 0 is the exact evidence Burp should highlight. */
    private static final Pattern EMBEDDED_NAMED_CREDENTIAL = Pattern.compile(
            "(?i)(?:\\\\?[\"'`]([A-Za-z_$][A-Za-z0-9_$ .-]{0,80})\\\\?[\"'`]|" +
            "(?<![\"'`A-Za-z0-9_$])([A-Za-z_$][A-Za-z0-9_$.-]{0,80}))" +
            FIELD_SEPARATOR + "\\\\?([\"'`])([^\"'`\\r\\n]{1,8192}?)\\\\?\\3");
    /** Unquoted assignment, for env/YAML/properties/INI dumps where the value is bare, e.g.
     * {@code API_SECRET=Z1i7...} or {@code api_secret: Z1i7...}. Only used with a strict gate
     * (explicit secret field name AND a high-entropy value) so a JS variable reference such as
     * {@code authSecret: someVariable} or an ordinary {@code width=100} never becomes a finding. */
    private static final Pattern UNQUOTED_NAMED_CREDENTIAL = Pattern.compile(
            "(?m)(?<![\"'`A-Za-z0-9_$./-])([A-Za-z_$][A-Za-z0-9_$.-]{0,80})" + FIELD_SEPARATOR
            + "([A-Za-z0-9._+/~=-]{12,4096})(?![A-Za-z0-9._+/~=-])");
    /** Framework debug/configuration pages often HTML-escape a language-level map, e.g.
     * {@code &#x27;PASSWORD&#x27;: &#x27;real-value&#x27;}. This is representation-based, not
     * Django-specific. Scan the original representation so evidence stays exact. */
    private static final Pattern HTML_ESCAPED_NAMED_CREDENTIAL = Pattern.compile(
            "(?is)(?:&#x27;|&#39;|&apos;|&quot;)([A-Za-z_$][A-Za-z0-9_$ .-]{0,80})" +
            "(?:&#x27;|&#39;|&apos;|&quot;)\\s*(?::|=|=&gt;|=>)\\s*" +
            "(?:&#x27;|&#39;|&apos;|&quot;)([^<\\r\\n]{1,2048}?)(?:&#x27;|&#39;|&apos;|&quot;)");
    /** A diagnostic/configuration HTML table frequently exposes a field in one cell and its
     * value in the next. Requiring a known sensitive field plus a real non-placeholder value
     * below makes this representation-based rather than framework-specific. */
    private static final Pattern HTML_TABLE_NAMED_CREDENTIAL = Pattern.compile(
            "(?is)<tr\\b[^>]*>\\s*<t[dh]\\b[^>]*>\\s*([A-Za-z_$][A-Za-z0-9_$ .-]{0,80})" +
            "\\s*</t[dh]>\\s*<t[dh]\\b[^>]*>\\s*([^<\\r\\n]{1,2048}?)\\s*</t[dh]>");

    private record Signature(String name, Pattern pattern, String reference) {}

    // The webhook patterns below use literal path separators, which JSON can escape.
    private static Signature webhookSignature(String name, String regex, String reference) {
        return new Signature(name, Pattern.compile(regex.replace("/", "(?:\\\\?/)")), reference);
    }

    /** A userinfo octet in an embedded URL: anything that is not a URL delimiter, whitespace, a
     * string-literal quote, or a template/escape metacharacter. Excluding ${}, backtick and
     * backslash keeps interpolated placeholders ({@code https://${u}:${p}@host}) and JSON/JS
     * escape sequences from being mistaken for a real user:password pair. */
    private static final String URI_USERINFO_OCTET = "[^\\s:/?#@\"'`<>${}\\\\]";

    private static final List<Signature> SIGNATURES = List.of(
            // AKIA and ASIA are the AWS prefixes for long-term and temporary access key IDs.
            // Other IAM identifiers must not inherit the severity or wording of an access key.
            new Signature("AWS access key ID", Pattern.compile("(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"), "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html"),
            // APKA identifies an IAM public key. It is not a credential that can authenticate on
            // its own, but preserving it as Information can help identify exposed AWS metadata.
            new Signature("AWS IAM public key identifier", Pattern.compile("(?<![A-Z0-9])APKA[A-Z0-9]{16}(?![A-Z0-9])"), "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html"),
            new Signature("Google API key", Pattern.compile("(?<![0-9A-Za-z_-])AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"), "https://cloud.google.com/docs/authentication/api-keys"),
            new Signature("Google OAuth access token", Pattern.compile("(?<![0-9A-Za-z_-])ya29\\.[0-9A-Za-z_-]{32,128}(?![0-9A-Za-z_-])"), "https://developers.google.com/identity/protocols/oauth2"),
            new Signature("GitHub token", Pattern.compile("(?<![0-9A-Za-z_])(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,255})(?![0-9A-Za-z_])"), "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github"),
            new Signature("Slack token", Pattern.compile("(?<![0-9A-Za-z-])x(?:ox[psboare]|app)(?:-[A-Za-z0-9]{1,128}){1,5}(?![0-9A-Za-z-])"), "https://api.slack.com/authentication/token-types"),
            webhookSignature("Slack incoming webhook", "https://hooks\\.(?:slack|slack-gov)\\.com/(?:services/)?[A-Za-z0-9_-]{6,}/[A-Za-z0-9_-]{6,}/[A-Za-z0-9_-]{16,}", "https://api.slack.com/messaging/webhooks"),
            new Signature("Stripe secret/restricted key", Pattern.compile("(?<![0-9A-Za-z_])[sr]k_(?:live|test)_[0-9A-Za-z]{24,128}(?![0-9A-Za-z])"), "https://docs.stripe.com/keys"),
            new Signature("SendGrid API key", Pattern.compile("(?<![0-9A-Za-z_-])SG\\.[0-9A-Za-z_-]{22}\\.[0-9A-Za-z_-]{43}(?![0-9A-Za-z_-])"), "https://www.twilio.com/docs/sendgrid/api-reference/how-to-use-the-sendgrid-v3-api/authentication"),
            new Signature("Google OAuth client secret", Pattern.compile("(?<![0-9A-Za-z_-])GOCSPX-[0-9A-Za-z_-]{28}(?![0-9A-Za-z_-])"), "https://developers.google.com/identity/protocols/oauth2"),
            new Signature("GitLab access/deploy/runner token", Pattern.compile("(?<![0-9A-Za-z])(?:glpat|gloas|gldt|glrt|glrtr|glcbt|glptt|glft|glimt|glagent|glwt)-[0-9A-Za-z_-]{16,255}(?![0-9A-Za-z])"), "https://docs.gitlab.com/security/tokens/#token-prefixes"),
            new Signature("Private key material", Pattern.compile("(?s)-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\\s\\\\rn]+[A-Za-z0-9+/=\\s\\\\rn]{80,8192}-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "https://docs.github.com/en/code-security/reference/secret-security/supported-secret-scanning-patterns"),
            new Signature("Credential-bearing database connection string", Pattern.compile("(?i)(?:mongodb(?:\\+srv)?|postgres(?:ql)?|mysql|mariadb)://[^\\s:/?#]+:[^\\s@/?#]{4,}@[^\\s/]+"), "https://docs.github.com/en/code-security/reference/secret-security/supported-secret-scanning-patterns"),
            // Require a non-trivial password in the URI userinfo. Redis and AMQP both formally
            // support this syntax, but their docs routinely show user:password@host examples;
            // isProviderPlaceholder() deliberately rejects those canonical examples below.
            new Signature("Redis credential-bearing connection URL", Pattern.compile("(?i)(?<![A-Za-z0-9+.-])rediss?://[A-Za-z0-9._~!$&'()*+,;=%-]*:[A-Za-z0-9._~!$&'()*+,;=%-]{12,}@[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~!$&'()*+,;=/%-]*)?"), "https://redis.io/docs/latest/manual/cli/"),
            new Signature("AMQP credential-bearing connection URL", Pattern.compile("(?i)(?<![A-Za-z0-9+.-])amqps?://[A-Za-z0-9._~!$&'()*+,;=%-]*:[A-Za-z0-9._~!$&'()*+,;=%-]{12,}@[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~!$&'()*+,;=/%-]*)?"), "https://www.rabbitmq.com/docs/uri-spec"),
            // scheme://user:password@host, HTTP Basic credentials carried in a URL's userinfo.
            // RFC 3986 §3.2.1 deprecates this form precisely because the secret leaks into server
            // and proxy logs, browser history and Referer headers. This shape is notoriously
            // false-positive prone, so it is deliberately narrow: the host must be a dotted domain
            // or IP (a bare "@host"/"@localhost" doc snippet is skipped), the userinfo cannot
            // contain template/escape characters (see URI_USERINFO_OCTET), and isProviderPlaceholder()
            // below drops the user:password@example.com examples documentation is full of.
            new Signature("HTTP URL with embedded basic-auth credentials",
                    // Lookbehind blocks a match mid-identifier (xhttps, foo.https) but allows a
                    // leading VCS/pip scheme (git+https://user:token@host), which is a real leak.
                    Pattern.compile("(?i)(?<![A-Za-z0-9.@-])https?://" + URI_USERINFO_OCTET + "{1,128}:"
                            + URI_USERINFO_OCTET + "{3,128}@[A-Za-z0-9-]{1,63}(?:\\.[A-Za-z0-9-]{1,63})+"),
                    "https://www.rfc-editor.org/rfc/rfc3986#section-3.2.1"),
            new Signature("Square OAuth/client secret", Pattern.compile("(?<![0-9A-Za-z_-])sq0[a-z]{3}-[0-9A-Za-z_-]{22,43}(?![0-9A-Za-z_-])"), "https://developer.squareup.com/docs/build-basics/access-tokens"),
            new Signature("Square access token", Pattern.compile("(?<![0-9A-Za-z])EAAA[0-9A-Za-z]{60}(?![0-9A-Za-z])"), "https://developer.squareup.com/docs/build-basics/access-tokens"),
            new Signature("Telegram bot token", Pattern.compile("(?<![0-9A-Za-z_-])[0-9]{6,12}:[0-9A-Za-z_-]{30,50}(?![0-9A-Za-z_-])"), "https://core.telegram.org/bots/api#authorizing-your-bot"),
            new Signature("Mailchimp API key", Pattern.compile("(?<![0-9a-f])[0-9a-f]{32}-us[0-9]{1,2}(?![0-9A-Za-z])", Pattern.CASE_INSENSITIVE), "https://mailchimp.com/developer/marketing/guides/quick-start/"),
            new Signature("New Relic API key", Pattern.compile("(?<![0-9A-Za-z-])NRAK-[0-9A-Z]{20,40}(?![0-9A-Za-z])"), "https://docs.newrelic.com/docs/apis/intro-apis/new-relic-api-keys/"),
            new Signature("Instagram access token", Pattern.compile("(?<![0-9A-Za-z])(?:IGQVJ|EAA)[0-9A-Za-z_-]{40,300}(?![0-9A-Za-z_-])"), "https://developers.facebook.com/docs/instagram-platform/instagram-api-with-instagram-login/business-login"),
            webhookSignature("Zapier catch-hook URL", "https://hooks\\.zapier\\.com/hooks/catch/[0-9A-Za-z_-]+/[0-9A-Za-z_-]+/?", "https://help.zapier.com/hc/en-us/articles/8496292548877"),
            webhookSignature("Microsoft Teams/Power Automate webhook", "(?i)https://[^\\s\"']{0,180}(?:webhook\\.office\\.com|outlook\\.office\\.com/webhook|logic\\.azure\\.com/workflows/)[^\\s\"']{16,1800}", "https://learn.microsoft.com/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook"),
            new Signature("Azure Storage SAS URL", Pattern.compile("https://[^\\s\"']{1,1800}[?&](?:sv|sp|sr|se)=[^\\s\"']{0,1000}[&]sig=[0-9A-Za-z%+/_=-]{16,}", Pattern.CASE_INSENSITIVE), "https://learn.microsoft.com/azure/storage/common/storage-sas-overview"),
            // Four providers already carried in CredentialProviderCatalog by field-name/context
            // only (a suggestively-named field like "twilioAuthToken" was needed to flag them);
            // these add the same high-specificity value-shape detection the other signatures
            // above already have, so the bare secret is caught even embedded in a minified
            // variable or error message with no helpful field name nearby. Formats confirmed
            // against each vendor's own docs, and all four are separately listed as recognised
            // partner secret types in GitHub's own secret-scanning reference (confirms these are
            // real, standardized shapes, not something only Quimera looks for).
            new Signature("Twilio Account SID", Pattern.compile("(?<![0-9A-Za-z])AC[0-9a-fA-F]{32}(?![0-9A-Za-z])"), "https://www.twilio.com/docs/glossary/what-is-a-sid"),
            new Signature("OpenAI project API key", Pattern.compile("(?<![0-9A-Za-z_-])sk-proj-[A-Za-z0-9_-]{74,200}(?![0-9A-Za-z_-])"), "https://platform.openai.com/docs/api-reference/authentication"),
            new Signature("Shopify access token", Pattern.compile("(?<![0-9A-Za-z_])shp(?:at|ss|ca|ua)_[0-9A-Za-z]{32,64}(?![0-9A-Za-z_])"), "https://shopify.dev/docs/apps/build/authentication-authorization/access-tokens"),
            new Signature("npm access token", Pattern.compile("(?<![0-9A-Za-z_])npm_[0-9A-Za-z]{36}(?![0-9A-Za-z_])"), "https://docs.npmjs.com/about-access-tokens/"),
            // Compared against TruffleHog's own detector list (884 providers, fetched from its
            // GitHub repo) at the user's request: these are the auth/identity-relevant and
            // commonly-web-embedded providers with a genuinely distinctive, safely-regexable
            // prefix that CredentialProviderCatalog didn't have at all before this pass. Each
            // format confirmed against the vendor's own docs (see individual reference URLs).
            new Signature("DigitalOcean personal access token", Pattern.compile("(?<![0-9A-Za-z_])dop_v1_[0-9a-f]{64}(?![0-9A-Za-z_])"), "https://docs.digitalocean.com/reference/api/create-personal-access-token/"),
            new Signature("Docker Hub access token", Pattern.compile("(?<![0-9A-Za-z_-])dckr_pat_[0-9A-Za-z_-]{20,80}(?![0-9A-Za-z_-])"), "https://docs.docker.com/security/access-tokens/"),
            new Signature("PlanetScale service token", Pattern.compile("(?<![0-9A-Za-z_-])pscale_tkn_[0-9A-Za-z]{40,60}(?![0-9A-Za-z_-])"), "https://planetscale.com/docs/concepts/planetscale-connect"),
            new Signature("Sentry auth token", Pattern.compile("(?<![0-9A-Za-z_-])sntrys_[0-9A-Za-z_-]{40,100}(?![0-9A-Za-z_-])"), "https://docs.sentry.io/account/auth-tokens/"),
            new Signature("Notion integration token", Pattern.compile("(?<![0-9A-Za-z_])(?:secret_[0-9A-Za-z]{43}|ntn_[0-9A-Za-z]{40,60})(?![0-9A-Za-z_])"), "https://developers.notion.com/docs/authorization"),
            new Signature("Figma personal access token", Pattern.compile("(?<![0-9A-Za-z_-])figd_[0-9A-Za-z_-]{35,50}(?![0-9A-Za-z_-])"), "https://developers.figma.com/docs/rest-api/personal-access-tokens/"),
            new Signature("Cloudinary API URL", Pattern.compile("cloudinary://[0-9]{10,20}:[0-9A-Za-z_-]{20,40}@[0-9a-z-]{2,60}"), "https://cloudinary.com/documentation/solution_overview"),
            // Anchored to the mandatory "SSWS " auth-scheme prefix (Okta's own documented
            // Authorization header format), not just the bare "00"+40-char token: without that
            // context, a value merely starting with "00" is far too common to safely flag alone.
            new Signature("Okta API token", Pattern.compile("(?<![0-9A-Za-z_-])SSWS\\s+00[0-9A-Za-z_-]{40}(?![0-9A-Za-z_-])"), "https://developer.okta.com/docs/guides/create-an-api-token/main/"),
            webhookSignature("Discord webhook URL", "https://discord(?:app)?\\.com/api/webhooks/[0-9]{17,20}/[0-9A-Za-z_-]{60,90}", "https://discord.com/developers/docs/topics/oauth2"),
            // Second verified pass, same bar as above: distinctive, documented prefixes only.
            new Signature("HashiCorp Vault token", Pattern.compile("(?<![0-9A-Za-z._-])hv[sbr]\\.[A-Za-z0-9]{20,100}(?![0-9A-Za-z])"), "https://developer.hashicorp.com/vault/docs/concepts/tokens"),
            new Signature("Doppler token", Pattern.compile("(?<![0-9A-Za-z._-])dp\\.(?:pt|st|ct|sa|scim|audit)\\.[A-Za-z0-9._-]{40,70}(?![0-9A-Za-z])"), "https://docs.doppler.com/docs/service-tokens"),
            new Signature("Grafana service account/cloud token", Pattern.compile("(?<![0-9A-Za-z_])(?:glsa_[A-Za-z0-9]{32}_[0-9A-Fa-f]{8}|glc_[A-Za-z0-9+/=]{32,160})(?![0-9A-Za-z])"), "https://grafana.com/docs/grafana/latest/administration/service-accounts/"),
            new Signature("Databricks personal access token", Pattern.compile("(?<![0-9A-Za-z_-])dapi[0-9a-f]{32}(?:-[0-9]{1,3})?(?![0-9A-Za-z_-])"), "https://docs.databricks.com/en/dev-tools/auth/pat.html"),
            new Signature("Atlassian API token", Pattern.compile("(?<![0-9A-Za-z_])ATATT3xFfGF0[A-Za-z0-9_=.-]{180,260}(?![0-9A-Za-z_=.-])"), "https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/"),
            new Signature("Hugging Face user access token", Pattern.compile("(?<![0-9A-Za-z_])hf_[A-Za-z0-9]{32,40}(?![0-9A-Za-z_])"), "https://huggingface.co/docs/hub/security-tokens"),
            new Signature("Supabase token", Pattern.compile("(?<![0-9A-Za-z_])(?:sbp_[0-9a-f]{40}|sb_secret_[A-Za-z0-9_-]{20,60})(?![0-9A-Za-z_-])"), "https://supabase.com/docs/guides/api/api-keys"),
            new Signature("Dynatrace API token", Pattern.compile("(?<![0-9A-Za-z_])dt0c01\\.[A-Za-z0-9]{24}\\.[A-Za-z0-9]{64}(?![0-9A-Za-z])"), "https://docs.dynatrace.com/docs/dynatrace-api/basics/dynatrace-api-authentication")
    );

    /** Query-parameter names that carry a credential when they appear in a URL. Kept to names that
     * are unambiguous in a URL context; a high-entropy value is still required so ordinary params
     * (page, q, callback, locale) and short ids never trigger. */
    private static final Set<String> SENSITIVE_QUERY_KEYS = Set.of(
            "apikey", "api_key", "key", "access_token", "accesstoken", "token", "auth_token",
            "authtoken", "id_token", "idtoken", "refresh_token", "refreshtoken", "secret",
            "client_secret", "clientsecret", "password", "passwd", "pwd", "apisecret",
            "session_token", "sessiontoken", "jwt", "sas_token", "x-api-key", "private_token",
            "personal_access_token", "auth");
    /** A URL with a query string embedded in body text (JS/HTML/JSON). */
    private static final Pattern URL_WITH_QUERY = Pattern.compile(
            "(?i)\\bhttps?:(?:\\\\?/){2}[^\\s\"'`<>]+\\?[^\\s\"'`<>]{3,2048}");
    private static final Pattern URL_QUERY_PAIR = Pattern.compile("(?:^|[&;])([^&;=]+)=([^&;]+)");

    public static List<HeaderFinding> analyze(String body, String contentType, String location,
                                               CookiesAndAuthConfig config) {
        return analyze(body, contentType, location, config, null);
    }

    public static List<HeaderFinding> analyze(String body, String contentType, String location,
                                               CookiesAndAuthConfig config, String sourceUrl) {
        if (body == null || body.isBlank()) return List.of();
        // Burp exposes a response body as a String even when its bytes are an image, font or
        // archive. Searching that lossy representation makes arbitrary binary runs look like a
        // token (for example a JPEG byte sequence matching a Telegram token). A declared binary
        // media type is enough to rule out this text-only detector. Keep SVG/XML out of this
        // exclusion: it is source text and can legitimately contain embedded credentials.
        if (isBinaryContentType(contentType)) return List.of();
        // Large minified SPA bundles routinely exceed a few MB and are the richest source of
        // client-side secrets. Rather than skipping an oversized body wholesale (which silently
        // missed real keys), scan a bounded prefix so credentials near the top are still caught.
        if (body.length() > MAX_BODY) body = body.substring(0, MAX_BODY);
        List<HeaderFinding> findings = new ArrayList<>();
        Set<String> structured = new LinkedHashSet<>();
        String ct = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        String trimmed = body.trim();
        if (ct.contains("json") || trimmed.startsWith("{") || trimmed.startsWith("[")) {
            try { walk(JsonUtil.parse(trimmed), "$", 0, new int[]{0}, structured, body); }
            catch (RuntimeException ignored) { }
        } else if (ct.contains("application/x-www-form-urlencoded")) {
            for (String pair : body.split("&")) {
                int eq = pair.indexOf('=');
                if (eq <= 0) continue;
                String key = decode(pair.substring(0, eq));
                String value = decode(pair.substring(eq + 1));
                if (CredentialProviderCatalog.isCredentialField(key, body)
                        && credentialValue(key, value, body)) structured.add(key);
            }
        }
        // A password/access-token field in an HTTPS request body is ordinary authentication
        // transport, not a vulnerability or leak. The old INFORMATION inventory flooded login
        // endpoints (e.g. {"password":"..."}) and exposed submitted passwords in findings.
        // Keep structured-field reporting response-only; provider-specific high-confidence
        // signatures below remain independently detectable in either direction.
        boolean localizationResource = isLocalizationResource(sourceUrl);
        // A token endpoint is supposed to return bearer/refresh tokens to its caller. Do not
        // mislabel that protocol response as a client-side hardcoded-secret leak. This requires
        // JSON plus an OAuth/OIDC response shape; a path containing "token" alone never qualifies.
        boolean oauthTokenResponse = location.equals("response")
                && isOAuthTokenResponse(body, sourceUrl);
        if (!structured.isEmpty() && location.equals("response") && !localizationResource) {
            findings.add(new HeaderFinding("Authentication material observed in structured " + location + " body",
                    "(" + location + " body)", String.join(", ", structured),
                    "The " + location + " body contains non-empty credential-shaped values under explicit " +
                            "authentication fields. This is passive inventory, not a vulnerability by itself.",
                    "Credential fields: " + String.join(", ", structured), Severity.INFORMATION,
                    Confidence.FIRM, HeaderFinding.Category.AUTH,
                    "https://github.com/CYS4srl/SensitiveDiscoverer"));
        }
        // The field name alone is not a deduplication key: a debug page can legitimately expose
        // DATABASE_PASSWORD and EMAIL_PASSWORD (or even two values under one repeated key).
        // Preserve every distinct value, while collapsing literal repeats.
        Set<String> reportedNamedValues = new LinkedHashSet<>();
        List<int[]> namedMatchRanges = new ArrayList<>();
        List<int[]> queryMatchRanges = new ArrayList<>();
        List<HeaderFinding> queryFindings = new ArrayList<>();
        scanUrlQueryCredentials(body, location, queryFindings, queryMatchRanges);
        if (location.equals("response") && !localizationResource) {
            String mediaType = ct.split(";", 2)[0].strip();
            boolean javascriptSource = JAVASCRIPT_MEDIA_TYPES.contains(mediaType);
            Matcher scripts = mediaType.equals("text/html") || mediaType.equals("application/xhtml+xml")
                    ? HTML_SCRIPT_START.matcher(body) : null;
            Matcher scriptEnds = scripts == null ? null : HTML_SCRIPT_END.matcher(body);
            int scriptStart = -1;
            int scriptEnd = -1;
            Matcher named = EMBEDDED_NAMED_CREDENTIAL.matcher(body);
            while (named.find() && reportedNamedValues.size() < 12) {
                String field = named.group(1) != null ? named.group(1) : named.group(2);
                String value = named.group(4).trim();
                if (oauthTokenResponse && isOAuthTokenField(field)) continue;
                if (isJsMethodDescriptor(field, value, body, named.end())) continue;
                if (named.group(2) != null && (isJsQueryTokenExpression(field, value, body, named)
                        || isJsTemplateNamespacePrefix(field, value, body, named.end()))) continue;
                if (isFrenchPasswordPrompt(field, value, body, named)) {
                    if (javascriptSource) continue;
                    while (scripts != null && scriptEnd < named.end()) {
                        if (!scripts.find()) {
                            scripts = null;
                            break;
                        }
                        if (scripts.start(1) < 0) continue; // HTML comment
                        String attributes = scripts.group(1);
                        if (attributes.stripTrailing().endsWith("/")) continue;
                        if (!scriptEnds.find(scripts.end())) {
                            scripts = null;
                            break;
                        }
                        if (isExecutableScript(attributes)) {
                            scriptStart = scripts.end();
                            scriptEnd = scriptEnds.start();
                        }
                        scripts.region(scriptEnds.end(), body.length());
                    }
                    if (scriptStart <= named.start() && named.end() <= scriptEnd) continue;
                }
                if (!reportableNamedCredential(field, value, body)
                        || !reportedNamedValues.add(namedValueKey(field, value))) continue;
                String completeMatch = named.group();
                namedMatchRanges.add(new int[]{named.start(), named.end()});
                findings.add(namedCredentialFinding(field, value, completeMatch, body));
            }
            for (Pattern escapedFormat : List.of(HTML_ESCAPED_NAMED_CREDENTIAL, HTML_TABLE_NAMED_CREDENTIAL)) {
                Matcher escapedNamed = escapedFormat.matcher(body);
                while (escapedNamed.find() && reportedNamedValues.size() < 12) {
                    String field = escapedNamed.group(1).trim();
                    String value = escapedNamed.group(2).trim();
                    if (oauthTokenResponse && isOAuthTokenField(field)) continue;
                    if (!reportableNamedCredential(field, value, body)
                            || !reportedNamedValues.add(namedValueKey(field, value))) continue;
                    String completeMatch = escapedNamed.group();
                    namedMatchRanges.add(new int[]{escapedNamed.start(), escapedNamed.end()});
                    findings.add(namedCredentialFinding(field, value, completeMatch, body));
                }
            }
            // Unquoted assignments (env/YAML/properties/INI dumps). Gated hard: the field name
            // must be an explicit secret on its own (not the loose provider+"key" rule) AND the
            // value must be high entropy, so a bare JS variable reference (authSecret: someVar) or
            // an ordinary unquoted setting (width=100, mode=production) never becomes a finding.
            Matcher unquoted = UNQUOTED_NAMED_CREDENTIAL.matcher(body);
            int queryIndex = 0;
            while (unquoted.find() && reportedNamedValues.size() < 12) {
                String field = unquoted.group(1);
                String value = unquoted.group(2).trim();
                if (oauthTokenResponse && isOAuthTokenField(field)) continue;
                if (!CredentialProviderCatalog.isExplicitSensitiveField(field) || !isHighEntropy(value)) continue;
                // Only a compound config-key name (contains _/-/., or a camelCase hump), never a
                // bare dictionary word like "token:"/"password:" that appears in ordinary prose
                // ("startup token: <value>"), where the bare word would steal a value that a
                // high-specificity signature should own.
                if (!looksLikeConfigKeyName(field)) continue;
                while (queryIndex < queryMatchRanges.size()
                        && queryMatchRanges.get(queryIndex)[1] <= unquoted.start()) queryIndex++;
                if (queryIndex < queryMatchRanges.size()
                        && queryMatchRanges.get(queryIndex)[0] < unquoted.end()) continue;
                if (overlapsMatch(unquoted.start(), unquoted.end(), namedMatchRanges)) continue;
                if (!reportableNamedCredential(field, value, body)
                        || !reportedNamedValues.add(namedValueKey(field, value))) continue;
                namedMatchRanges.add(new int[]{unquoted.start(), unquoted.end()});
                findings.add(namedCredentialFinding(field, value, unquoted.group(), body));
            }
        }
        // A JSON response is both structurally parsed and textually matched. Keep the actionable,
        // highlightable assignment finding, not a second informational row for the same material.
        if (!reportedNamedValues.isEmpty()) {
            findings.removeIf(f -> f.issueName.equals(
                    "Authentication material observed in structured response body"));
        }
        for (Signature signature : SIGNATURES) {
            Matcher matcher = signature.pattern.matcher(body);
            Set<String> distinctMatches = new LinkedHashSet<>();
            while (matcher.find() && distinctMatches.size() < MAX_DISTINCT_VALUES_PER_SIGNATURE) {
                if (overlapsMatch(matcher.start(), matcher.end(), namedMatchRanges)
                        || isProviderPlaceholder(matcher.group())) continue;
                String signatureMatch = matcher.group();
                String dedupValue = signatureMatch.regionMatches(true, 0, "https:", 0, 6)
                        ? signatureMatch.replace("\\/", "/") : signatureMatch;
                if (!distinctMatches.add(dedupValue)) continue;
                boolean publicKeyIdentifier = signature.name.equals("AWS IAM public key identifier");
                findings.add(new HeaderFinding(signature.name + " observed in " + location + " body",
                        "(" + location + " body)", signatureMatch,
                        publicKeyIdentifier
                                ? "An AWS IAM public key identifier was found in the " + location +
                                " body. This identifier is not an access key or authentication secret, but its " +
                                "exposure may reveal AWS IAM metadata."
                                : "A high-specificity credential format was found in the " + location + " body. Verify " +
                                "whether its presence is expected and whether the credential is scoped and rotatable.",
                        location.substring(0, 1).toUpperCase(Locale.ROOT) + location.substring(1)
                                + " body match: " + signatureMatch,
                        location.equals("response") && !signature.name.equals("Google API key") && !publicKeyIdentifier
                                ? Severity.LOW : Severity.INFORMATION,
                        Confidence.FIRM, HeaderFinding.Category.AUTH, signature.reference));
            }
        }
        findings.addAll(queryFindings);
        return findings;
    }

    /** Flags credentials carried in the query string of a URL embedded in the body, for example
     * {@code https://api.example.test/v1?api_key=<secret>}. Only a sensitive parameter name with a
     * high-entropy, non-identifier value qualifies, so ordinary params never trigger. */
    private static void scanUrlQueryCredentials(String body, String location, List<HeaderFinding> findings,
                                                List<int[]> queryMatchRanges) {
        Matcher urls = URL_WITH_QUERY.matcher(body);
        Matcher pairs = URL_QUERY_PAIR.matcher(body);
        Set<String> reported = new LinkedHashSet<>();
        while (urls.find() && reported.size() < 12) {
            int queryStart = body.indexOf('?', urls.start()) + 1;
            pairs.region(queryStart, urls.end());
            while (pairs.find() && reported.size() < 12) {
                String name = urlDecode(pairs.group(1)).toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9_-]", "");
                if (!SENSITIVE_QUERY_KEYS.contains(name)) continue;
                String value = urlDecode(pairs.group(2)).trim();
                if (!credentialValue(value) || !isHighEntropy(value) || isConfigIdentifierValue(value)) continue;
                // The query finding owns this literal assignment even when the value repeats.
                queryMatchRanges.add(new int[]{pairs.start(1), pairs.end()});
                if (!reported.add(name + "|" + value)) continue;
                findings.add(new HeaderFinding(
                        "Credential in URL query parameter: " + name, "(" + location + " body)", value,
                        "A credential-shaped value is carried in the '" + name + "' query parameter of a URL in the "
                        + location + " body. Secrets in URLs leak into browser history, proxy and server logs, "
                        + "Referer headers and analytics. Move it to a header or POST body and rotate it if it grants access.",
                        location.substring(0, 1).toUpperCase(Locale.ROOT) + location.substring(1)
                                + " body URL parameter: " + name + "=" + value,
                        Severity.LOW, Confidence.FIRM, HeaderFinding.Category.AUTH,
                        "https://community.owasp.org/vulnerabilities/Information_exposure_through_query_strings_in_url"));
            }
        }
    }

    private static String urlDecode(String value) {
        try { return java.net.URLDecoder.decode(value, java.nio.charset.StandardCharsets.UTF_8); }
        catch (RuntimeException ignored) { return value; }
    }

    private static boolean isOAuthTokenResponse(String body, String sourceUrl) {
        // Deliberately validate the payload rather than trusting its MIME type: reverse proxies
        // and legacy APIs often send a valid JSON token response as text/plain.
        try {
            Object parsed = JsonUtil.parse(body.trim());
            return isOAuthTokenResponseObject(parsed, sourceUrl, 0);
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    private static boolean isOAuthTokenResponseObject(Object value, String sourceUrl, int depth) {
        if (!(value instanceof Map<?, ?> map) || depth > 1) return false;
        Map<String, Object> fields = new LinkedHashMap<>();
        for (Map.Entry<?, ?> entry : map.entrySet())
            fields.put(normalizeField(String.valueOf(entry.getKey())), entry.getValue());

        boolean hasToken = nonBlank(fields.get("accesstoken")) || nonBlank(fields.get("refreshtoken"))
                || nonBlank(fields.get("idtoken"));
        if (hasToken) {
            int protocolSignals = 0;
            for (Map.Entry<String, Object> entry : fields.entrySet()) {
                String field = entry.getKey();
                Object fieldValue = entry.getValue();
                if ((OAUTH_EXPIRY_FIELDS.contains(field) && isExpiryValue(fieldValue))
                        || (OAUTH_PROTOCOL_FIELDS.contains(field) && isProtocolValue(fieldValue))) {
                    protocolSignals++;
                }
            }
            // Away from a recognised token endpoint, require two independent protocol markers.
            // At /token or /tokens, the endpoint plus one valid marker is sufficient. This keeps
            // a generic JSON field called refreshToken reportable when it lacks OAuth semantics.
            return protocolSignals >= 2 || (isTokenEndpointPath(sourceUrl) && protocolSignals >= 1);
        }
        for (Map.Entry<String, Object> entry : fields.entrySet()) {
            if (OAUTH_RESPONSE_WRAPPERS.contains(entry.getKey())
                    && isOAuthTokenResponseObject(entry.getValue(), sourceUrl, depth + 1)) return true;
        }
        return false;
    }

    private static boolean isOAuthTokenField(String field) {
        return Set.of("accesstoken", "refreshtoken", "idtoken").contains(normalizeField(field));
    }

    private static String normalizeField(String field) {
        return field.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
    }

    private static boolean nonBlank(Object value) {
        return value instanceof String string && !string.isBlank();
    }

    private static boolean isProtocolValue(Object value) {
        return nonBlank(value) || value instanceof Number;
    }

    /** Accept the duration/instant representations used by OAuth servers and JSON serializers,
     * but do not let an arbitrary text field such as {@code expires: "maybe"} qualify. */
    private static boolean isExpiryValue(Object value) {
        if (value instanceof Number number) return number.doubleValue() >= 0;
        if (!(value instanceof String string)) return false;
        String trimmed = string.trim();
        if (trimmed.matches("[0-9]{1,13}")) return true;
        try {
            java.time.Instant.parse(trimmed);
            return true;
        } catch (java.time.format.DateTimeParseException ignored) {
            return false;
        }
    }

    private static boolean isTokenEndpointPath(String sourceUrl) {
        if (sourceUrl == null || sourceUrl.isBlank()) return false;
        try {
            String path = java.net.URI.create(sourceUrl).getPath();
            if (path == null) return false;
            String lower = path.toLowerCase(Locale.ROOT).replaceAll("/+", "/");
            if (lower.length() > 1 && lower.endsWith("/")) lower = lower.substring(0, lower.length() - 1);
            return lower.endsWith("/token") || lower.endsWith("/tokens")
                    || lower.endsWith("/protocol/openid-connect/token");
        } catch (IllegalArgumentException ignored) {
            return false;
        }
    }

    private static boolean isBinaryContentType(String contentType) {
        if (contentType == null || contentType.isBlank()) return false;
        String mime = contentType.split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
        if (mime.equals("image/svg+xml")) return false;
        return mime.startsWith("image/") || mime.startsWith("audio/") || mime.startsWith("video/")
                || mime.startsWith("font/") || mime.equals("application/octet-stream")
                || mime.equals("application/pdf") || mime.equals("application/zip")
                || mime.equals("application/gzip") || mime.equals("application/x-gzip")
                || mime.equals("application/x-rar-compressed") || mime.equals("application/x-7z-compressed")
                || mime.equals("application/wasm") || mime.startsWith("application/font-")
                || mime.equals("application/x-font") || mime.equals("application/vnd.ms-fontobject");
    }

    /** Localization dictionaries routinely use credential-shaped source keys with translated UI
     * labels as values: {"Password":"Contraseña"}. Classify by resource purpose instead of trying
     * to enumerate every translation in every language. Provider-specific signatures are scanned
     * later regardless, so a real high-specificity secret in such a file remains visible. */
    private static boolean isLocalizationResource(String sourceUrl) {
        if (sourceUrl == null || sourceUrl.isBlank()) return false;
        String path;
        try {
            path = java.net.URI.create(sourceUrl).getPath();
        } catch (RuntimeException ignored) {
            path = sourceUrl.split("[?#]", 2)[0];
        }
        if (path == null) return false;
        String lower = path.toLowerCase(Locale.ROOT).replace('\\', '/');
        return lower.matches(".*/(?:i18n|l10n|locales?|translations?|languages?|lang)(?:/|$).*")
                || lower.matches(".*/(?:messages|strings|resources)(?:[._-][a-z]{2,}(?:-[a-z]{2,})?)?\\.json$");
    }

    private static void walk(Object node, String path, int depth, int[] visited, Set<String> out,
                             String body) {
        if (node == null || depth > 8 || visited[0]++ > MAX_NODES) return;
        if (node instanceof Map<?,?> map) {
            for (var entry : map.entrySet()) {
                String key = String.valueOf(entry.getKey());
                Object value = entry.getValue();
                String next = path + "." + key;
                if (CredentialProviderCatalog.isCredentialField(key, body) && value instanceof String s
                        && credentialValue(key, s, body)) out.add(next);
                walk(value, next, depth + 1, visited, out, body);
            }
        } else if (node instanceof List<?> list) {
            for (int i = 0; i < list.size(); i++)
                walk(list.get(i), path + "[" + i + "]", depth + 1, visited, out, body);
        }
    }

    private static boolean credentialValue(String value) {
        if (value == null) return false;
        String trimmed = value.trim();
        // Some responses are decoded with the wrong legacy charset before reaching an extension
        // (UTF-8 "Contraseña" becomes "ContraseÃ±a"). Canonicalize that common mojibake for
        // placeholder/UI-label comparison only; retain the original value for actual credential
        // checks and evidence.
        String v = repairUtf8Mojibake(trimmed).toLowerCase(Locale.ROOT);
        if (trimmed.length() < 8 || Set.of("null", "undefined", "false", "true", "password",
                "passwd", "contraseña", "contrasena", "contrasenya", "changeme", "redacted", "masked",
                "not-set", "not_set").contains(v)) return false;
        if (trimmed.matches("[*•xX]{4,}") || trimmed.matches("(?i)[<\\[]?(?:redacted|masked|hidden|secret|token|password)[>\\]]?")) return false;
        if (trimmed.matches("(?:\\$\\{[^}]+}|\\{\\{[^}]+}}|%[^%]+%|<%[^%]+%>)")) return false;
        // Code, not a literal secret: template interpolation (${...}), member/call expressions
        // (h.subjectPublicKey, this.#e.config, fn()), arrow functions and optional chaining appear
        // constantly in minified bundles under key-ish field names and are never credentials.
        if (trimmed.contains("${") || trimmed.indexOf('`') >= 0 || trimmed.contains("=>")
                || trimmed.contains("?.") || trimmed.contains("??") || trimmed.contains(".#")
                || trimmed.indexOf('(') >= 0 || trimmed.indexOf(')') >= 0) return false;
        if (trimmed.matches("[A-Za-z_$][A-Za-z0-9_$]*(?:\\.[A-Za-z_$#][A-Za-z0-9_$]*)+")) return false;
        String compact = trimmed.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
        if (compact.matches("0{8,}") || compact.matches("(?:abc|012|123){3,}.*")
                || compact.contains("abcdefghijklmnopqrstuvwxyz")
                || compact.contains("0123456789abcdef") || compact.contains("deadbeef")
                || compact.matches(".*(.)\\1{7,}.*")
                || (compact.length() >= 8 && compact.chars().distinct().count() < 3)) return false;
        return true;
    }

    private static String repairUtf8Mojibake(String value) {
        if (value == null || (!value.contains("Ã") && !value.contains("Â"))) return value;
        try {
            String repaired = new String(value.getBytes(StandardCharsets.ISO_8859_1),
                    StandardCharsets.UTF_8);
            // Only accept a repair that removed the tell-tale markers; arbitrary Unicode text
            // must not be transformed merely because it contains one of these characters.
            return !repaired.contains("Ã") && !repaired.contains("Â") ? repaired : value;
        } catch (RuntimeException ignored) {
            return value;
        }
    }
    private static boolean credentialValue(String field, String value, String context) {
        if (!credentialValue(value)) return false;
        if (isPasswordUiLabel(field, value) || isPasswordFeedbackPair(field, value)
                || isWebhookAddress(field, value)) return false;
        String normalizedField = field.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
        String normalizedValue = value.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
        boolean explicitSecretField = normalizedField.contains("password") || normalizedField.contains("passwd")
                || normalizedField.contains("pwd") || normalizedField.contains("secret")
                || normalizedField.contains("privatekey");
        // Error messages can mention authentication without containing a credential.
        // Require an error-labelled field and sentence-shaped feedback. Opaque values
        // remain candidates; provider signatures are scanned independently.
        if (!explicitSecretField && (normalizedField.startsWith("error") || normalizedField.endsWith("error"))
                && value.trim().matches("(?is)(?:error|unable|failed|cannot|could not)\\b"
                    + "[\\p{L}\\s,;:.'!?-]+")
                && value.trim().split("\\s+").length >= 4) return false;
        // Cloudflare Web Analytics deliberately embeds this 32-hex site identifier in the public
        // data-cf-beacon snippet. It is not a Cloudflare API bearer token. Require the complete
        // official beacon context so real API tokens elsewhere remain visible.
        String contextLower = context == null ? "" : context.toLowerCase(Locale.ROOT);
        if (normalizedField.equals("token") && value.trim().matches("(?i)[0-9a-f]{32}")
                && contextLower.contains("data-cf-beacon")
                && contextLower.contains("static.cloudflareinsights.com/beacon.min.js")) return false;
        // reCAPTCHA site keys are deliberately embedded in client-side HTML/JavaScript. Google
        // distinguishes them from the server-side secret key, which must remain confidential.
        // Keep this exclusion narrow: both a site-key field and reCAPTCHA context are required;
        // secretKey and high-specificity credential signatures remain reportable.
        String bodyLower = contextLower;
        boolean recaptchaSiteKeyField = normalizedField.equals("sitekey")
                || normalizedField.equals("datasitekey")
                || normalizedField.equals("recaptchasitekey")
                || normalizedField.equals("grecaptchasitekey")
                // Common JS configuration names, e.g. google_recaptcha_key. Do not match
                // recaptcha_secret_key: only 6L... browser site keys are public by design.
                || (normalizedField.contains("recaptcha") && normalizedField.endsWith("key")
                    && !normalizedField.contains("secret") && value.trim().matches("6L[0-9A-Za-z_-]{20,}"));
        if (recaptchaSiteKeyField && (normalizedField.contains("recaptcha")
                || bodyLower.contains("recaptcha"))) return false;
        // templateKey is a template/rendering identifier, not an authentication credential.
        // Minified expressions such as templateKey:"+this.qh.sh+" previously looked opaque
        // enough to pass the generic key heuristic and were incorrectly attributed to Google.
        // A real AIza/GOCSPX signature is still detected independently by SIGNATURES below.
        if (normalizedField.equals("templatekey")) return false;
        if (value.matches("(?is).*\\b(?:this|window|document)\\.[A-Za-z_$][A-Za-z0-9_$.]*.*"))
            return false;
        // Explicitly public browser credentials are identifiers/capability-limited publishable
        // keys, not secrets. Reporting them in Secrets/Credentials creates unactionable noise.
        String trimmed = value.trim();
        if (trimmed.matches("(?i)pk_(?:live|test)_[0-9a-z]+")
                || (normalizedField.contains("mapbox") && trimmed.startsWith("pk."))) return false;
        if (normalizedValue.equals(normalizedField) || isQualifiedFieldAlias(field, value)) return false;
        if (Set.of("authorizationcode", "accesstoken", "refreshtoken", "apikey", "clientsecret",
                "password", "passwd", "yourpassword", "yoursecret", "yourclientsecret", "example",
                "placeholder", "changeme", "replace", "replacehere", "xxxxxxxx").contains(normalizedValue)) return false;
        // Configuration/identifier values are not credentials: i18n/translation keys
        // (GENERAL.OPERATION_FAILED), storage-key NAMES (user_language, popup_status) and enum
        // constants routinely sit in fields that merely end in "key"/"token" (messageErrorKey,
        // USER_LANGUAGE_STORAGE_KEY). Exclude these identifier shapes, but never for explicit
        // password/secret/private-key fields where such a value could still be a real credential.
        if (!explicitSecretField && isConfigIdentifierValue(trimmed)) return false;
        return !normalizedValue.matches("(?:your|insert|enter|replace|example|sample|dummy|test).*(?:key|token|secret|password).*");
    }
    /**
     * True when the value is a human-readable configuration identifier rather than a secret: an
     * i18n/translation key or enum constant (SCREAMING_SNAKE, optionally dot-namespaced, e.g.
     * {@code GENERAL.OPERATION_FAILED}) or a storage-key / state identifier name (lowercase snake,
     * e.g. {@code user_language}, {@code popup_status}). Require an identifier separator and apply
     * this shape check only where a configuration label is a plausible explanation.
     */
    static boolean isConfigIdentifierValue(String value) {
        if (value == null) return false;
        String v = decodeUnicodeEscapes(repairUtf8Mojibake(value.trim()));
        if (v.isEmpty()) return false;
        v = Normalizer.normalize(v, Normalizer.Form.NFC);
        // SCREAMING_SNAKE, optionally dot-namespaced: GENERAL.OPERATION_FAILED, FOO_BAR, A.B_C
        if ((v.indexOf('_') >= 0 || v.indexOf('.') >= 0) && UPPER_CONFIG_IDENTIFIER.matcher(v).matches())
            return true;
        // lowercase word tokens joined by '_' or '.': user_language, popup_status, a.b.c
        return LOWER_CONFIG_IDENTIFIER.matcher(v).matches();
    }

    private static String decodeUnicodeEscapes(String text) {
        return text.contains("\\u") ? UNICODE_ESCAPE.matcher(text).replaceAll(match -> Matcher.quoteReplacement(
                String.valueOf((char) Integer.parseInt(match.group(1), 16)))) : text;
    }

    /** A UI-like field and an exact password-action label must both match. This does not classify
     * arbitrary prose, HTML, or values under ordinary password fields as safe. */
    private static boolean isPasswordUiLabel(String field, String value) {
        if (value.length() > 160 || field.toLowerCase(Locale.ROOT).indexOf("password") < 0) return false;
        int dot = field.lastIndexOf('.');
        String key = field.substring(dot + 1).toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
        // A bare "password" field qualifies too, not only verb-prefixed names such as
        // confirmPassword/resetPassword. A value that fully matches a known password-prompt phrase
        // is a UI label regardless of the field, and a real secret never matches that phrase, so a
        // real leaked value under a plain "password" field stays reportable.
        if (!key.equals("password") && !PASSWORD_UI_FIELD.matcher(key).matches()) return false;

        String text = decodeUnicodeEscapes(repairUtf8Mojibake(value.strip())).toLowerCase(Locale.ROOT)
                .replace("&ntilde;", "ñ").replace("&iquest;", "¿").replace("&nbsp;", " ");
        text = PASSWORD_UI_INLINE_TAG.matcher(text).replaceAll("");
        text = Normalizer.normalize(text, Normalizer.Form.NFD).replaceAll("\\p{M}+", "");
        text = text.replaceAll("(?U)\\s+", " ").strip().replaceAll("^[¿¡]+|[?!.]+$", "").strip();
        return PASSWORD_UI_TEXT.matcher(text).matches();
    }

    private static boolean isPasswordFeedbackPair(String field, String value) {
        return value.length() <= 160 && PASSWORD_FEEDBACK.matcher(field.strip()).matches()
                && PASSWORD_FEEDBACK.matcher(value.strip()).matches();
    }

    /** A descriptor's key names the method implemented by the adjacent function-valued member. */
    private static boolean isJsMethodDescriptor(String field, String value, String body, int end) {
        return field.equals("key") && JS_MEMBER_NAME.matcher(value).matches()
                && JS_DESCRIPTOR_FUNCTION.matcher(body).region(end, Math.min(body.length(), end + 180)).lookingAt();
    }

    /** The quotes around the expression close the query prefix and open the next parameter. */
    private static boolean isJsQueryTokenExpression(String field, String value, String body, Matcher match) {
        if (!field.equals("token") || match.start() == 0 || match.end() == body.length()) return false;
        char before = body.charAt(match.start() - 1);
        return (before == '?' || before == '&') && body.charAt(match.end()) == '&'
                && JS_QUERY_TOKEN_EXPRESSION.matcher(value).matches();
    }

    /** A qualified TemplateKey assembled from a namespace prefix and a runtime member. */
    private static boolean isJsTemplateNamespacePrefix(String field, String value, String body, int end) {
        int dot = field.lastIndexOf('.');
        return dot >= 0 && field.substring(dot + 1).equalsIgnoreCase("templateKey")
                && QUALIFIED_JS_FIELD.matcher(field).matches()
                && JS_TEMPLATE_NAMESPACE_PREFIX.matcher(value).matches()
                && JS_CONCATENATED_MEMBER.matcher(body).region(end, Math.min(body.length(), end + 180)).lookingAt();
    }

    /** Match the two validation prompts only in single-quoted browser source properties. */
    private static boolean isFrenchPasswordPrompt(String field, String value, String body, Matcher match) {
        boolean prompt = field.equals("password") && value.equalsIgnoreCase("Veuillez saisir un mot de passe")
                || field.equals("confirm_password") && value.equalsIgnoreCase("Veuillez confirmer le mot de passe");
        return prompt && match.group(1) != null && body.charAt(match.start()) == '\''
                && SINGLE_QUOTED_PROPERTY_SEPARATOR.matcher(body).region(match.end(1), match.start(3)).matches();
    }

    private static boolean isExecutableScript(String attributes) {
        Matcher types = HTML_SCRIPT_TYPE.matcher(attributes);
        while (types.find()) {
            String type = types.group(1);
            if (type == null) continue;
            char first = type.charAt(0);
            if (first == '\'' || first == '"') type = type.substring(1, type.length() - 1);
            type = type.strip().toLowerCase(Locale.ROOT);
            return type.isEmpty() || type.equals("module") || JAVASCRIPT_MEDIA_TYPES.contains(type);
        }
        return true;
    }

    /** A URL field name alone establishes no authentication material. Dedicated signatures and
     * query credential detection still run independently on the response. */
    private static boolean isWebhookAddress(String field, String value) {
        String normalized = field.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
        if (!normalized.endsWith("webhookurl") || value.length() > 2_048) return false;
        String url = value.strip().replace("\\/", "/");
        try {
            URI uri = URI.create(url);
            if (uri.getHost() == null || uri.getRawUserInfo() != null
                    || !("http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme()))) return false;
        } catch (IllegalArgumentException ignored) {
            return false;
        }
        return true;
    }

    /** A property can be initialized with the serialized name of that very same setting. */
    private static boolean isQualifiedFieldAlias(String field, String value) {
        int dot = field.lastIndexOf('.');
        if (dot < 0 || !QUALIFIED_JS_FIELD.matcher(field).matches()) return false;
        String leafName = field.substring(dot + 1).replace("_", "").replace("$", "");
        String literal = value.strip().replace("_", "").replace("$", "").replace("-", "");
        return !leafName.isEmpty() && leafName.equalsIgnoreCase(literal);
    }

    /** Remove old built-in rows only when their original evidence proves a known false positive. */
    static boolean retiredNamedCredentialNoise(HeaderFinding finding) {
        if (finding.isUserDefined() || finding.category != HeaderFinding.Category.AUTH || finding.issueName == null
                || !"(response body)".equals(finding.headerName) || finding.headerValue == null
                || !finding.issueName.startsWith(NAMED_RESPONSE_ISSUE_PREFIX)) return false;
        String field = finding.issueName.substring(NAMED_RESPONSE_ISSUE_PREFIX.length());
        if (finding.headerValue.startsWith(field)
                && finding.headerValue.substring(field.length()).stripLeading().startsWith("==")) return true;
        String value = suppressionValue(finding);
        return value != null && (isQualifiedFieldAlias(field, value) || isPasswordUiLabel(field, value)
                || isPasswordFeedbackPair(field, value)
                || isWebhookAddress(field, value) && !value.contains("?")
                && SIGNATURES.stream().noneMatch(signature -> signature.pattern.matcher(value).find()));
    }

    /** A compound configuration key name (contains '_', '-' or '.', or has a lowercase-to-uppercase
     * camelCase hump), as opposed to a bare dictionary word. Used to keep the unquoted-value path
     * from matching prose like "startup token: ...". */
    static boolean looksLikeConfigKeyName(String field) {
        if (field == null) return false;
        if (field.indexOf('_') >= 0 || field.indexOf('-') >= 0 || field.indexOf('.') >= 0) return true;
        for (int i = 1; i < field.length(); i++)
            if (Character.isUpperCase(field.charAt(i)) && Character.isLowerCase(field.charAt(i - 1))) return true;
        return false;
    }

    private static boolean isGenericField(String field) {
        String normalized = field.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
        return normalized.equals("secret") || normalized.equals("token");
    }
    private static boolean reportableNamedCredential(String field, String value, String body) {
        String normalizedField = field.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
        if (!CredentialProviderCatalog.isCredentialField(field, body) || !credentialValue(field, value, body))
            return false;
        // A field that qualifies only through the loose rule (a provider keyword is somewhere in the
        // body and the name merely ends in key/secret/token: key, labelKey, googleMapsDefaultKey)
        // needs a high-entropy value. A plain word like setDefaults or Colombia under "key" is not a
        // secret. Explicit secret fields (authSecret, apiKey, password, privateKey...) are exempt and
        // keep firing on any opaque value.
        if (!CredentialProviderCatalog.isExplicitSensitiveField(field) && !isHighEntropy(value)) return false;
        return (!isGenericField(field) || isHighEntropy(value))
                && (!normalizedField.equals("privatekey") || looksLikePrivateKey(value));
    }
    private static String namedValueKey(String field, String value) {
        return field.toLowerCase(Locale.ROOT) + '\u0000' + value;
    }

    /** Recover the exact value from live or restored findings without changing displayed evidence. */
    static String suppressionValue(HeaderFinding finding) {
        if (finding == null || finding.category != HeaderFinding.Category.AUTH || finding.isUserDefined()
                || !"(response body)".equals(finding.headerName) || finding.headerValue == null
                || finding.headerValue.isBlank() || finding.headerValue.length() > 8_192) return null;
        String observed = finding.headerValue;
        if (finding.issueName.startsWith(NAMED_RESPONSE_ISSUE_PREFIX)) {
            var named = EMBEDDED_NAMED_CREDENTIAL.matcher(observed);
            if (named.matches()) return named.group(4).trim();
            for (Pattern pattern : List.of(HTML_ESCAPED_NAMED_CREDENTIAL, HTML_TABLE_NAMED_CREDENTIAL,
                    UNQUOTED_NAMED_CREDENTIAL)) {
                var match = pattern.matcher(observed);
                if (match.matches()) return match.group(2).trim();
            }
            return null;
        }
        if (finding.issueName.startsWith("Client-delivered symmetric encryption key: ")
                || finding.issueName.startsWith("Credential in URL query parameter: ")
                || SIGNATURES.stream().anyMatch(s -> finding.issueName.equals(s.name + " observed in response body"))) {
            return observed;
        }
        return null;
    }

    private static HeaderFinding namedCredentialFinding(String field, String value, String completeMatch,
                                                        String body) {
        String technology = technologyHint(field, value, body);
        return new HeaderFinding(
                NAMED_RESPONSE_ISSUE_PREFIX + field,
                "(response body)", completeMatch,
                "Client-visible JavaScript/HTML contains a non-placeholder value assigned to the " +
                        "authentication field '" + field + "'. Browser-delivered code cannot keep a " +
                        "shared credential confidential. Confirm whether this is merely a public " +
                        "identifier or an authentication secret, and rotate it if it grants access. " +
                        "Technology hint: " + technology + ".",
                "Response body: " + completeMatch,
                value.matches("AIza[0-9A-Za-z_-]{35}") ? Severity.INFORMATION : Severity.LOW,
                Confidence.FIRM, HeaderFinding.Category.AUTH, referenceForTechnology(technology));
    }
    private static boolean isProviderPlaceholder(String match) {
        if (match.startsWith("-----BEGIN ")) return false;
        String lower = match.toLowerCase(Locale.ROOT);
        return lower.contains("placeholder") || lower.contains("example") || lower.contains("your_api")
                || lower.contains("your-token") || lower.contains("your_token")
                || lower.contains("yourdomain") || lower.contains("yourhost") || lower.contains("yourserver")
                || lower.matches(".*x{8,}.*")
                || lower.matches(".*([a-z0-9])\\1{11,}.*")
                // URI documentation commonly uses user:pass@host, user:password@host,
                // myuser:mypassword@localhost, username:pwd@yourhost, etc. Those are examples, not
                // credentials. The password-position words here are never plausible real secrets.
                || lower.matches(".*:(?:pass|password|passwd|pwd|secret|changeme|redacted|"
                        + "example|username|user|your[^@:/]*)@.*");
    }
    private static boolean overlapsMatch(int start, int end, List<int[]> ranges) {
        for (int[] range : ranges) if (start < range[1] && end > range[0]) return true;
        return false;
    }
    private static boolean looksLikePrivateKey(String value) {
        return Pattern.compile("(?s)-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----" +
                "[\\s\\\\rn]+[A-Za-z0-9+/=\\s\\\\rn]{80,8192}" +
                "-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----").matcher(value).find();
    }
    private static String technologyHint(String field, String value, String body) {
        String normalizedField = field.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
        for (Signature signature : SIGNATURES) {
            if (signature.pattern.matcher(value).find()) return technologyForSignature(signature.name);
        }
        Optional<CredentialProviderCatalog.Provider> provider =
                CredentialProviderCatalog.identify(field, body);
        if (provider.isPresent()) return provider.get().technology();
        if (normalizedField.equals("clientsecret")) return "OAuth/OIDC client credential";
        if (normalizedField.contains("password") || normalizedField.equals("passwd")
                || normalizedField.equals("pwd")) return "Application authentication";
        if (normalizedField.contains("privatekey")) return "Public-key authentication";
        return "Generic API/authentication credential (provider not identifiable from this match)";
    }
    private static String technologyForSignature(String signatureName) {
        if (signatureName.startsWith("AWS")) return "Amazon Web Services IAM";
        if (signatureName.startsWith("Google")) return "Google APIs / OAuth";
        if (signatureName.startsWith("GitHub")) return "GitHub";
        if (signatureName.startsWith("GitLab")) return "GitLab";
        if (signatureName.startsWith("Slack")) return "Slack";
        if (signatureName.startsWith("Stripe")) return "Stripe";
        if (signatureName.startsWith("SendGrid")) return "Twilio SendGrid";
        if (signatureName.startsWith("Private key")) return "Public-key authentication";
        if (signatureName.startsWith("Credential-bearing database")) return "Database client connection";
        if (signatureName.startsWith("Square")) return "Square";
        if (signatureName.startsWith("Telegram")) return "Telegram Bot API";
        if (signatureName.startsWith("Mailchimp")) return "Mailchimp";
        if (signatureName.startsWith("New Relic")) return "New Relic";
        if (signatureName.startsWith("Instagram")) return "Instagram";
        if (signatureName.startsWith("Zapier")) return "Zapier webhook";
        if (signatureName.startsWith("Microsoft Teams")) return "Microsoft Teams webhook";
        if (signatureName.startsWith("Azure Storage")) return "Microsoft Azure Storage SAS";
        if (signatureName.startsWith("Twilio")) return "Twilio";
        if (signatureName.startsWith("OpenAI")) return "OpenAI API";
        if (signatureName.startsWith("Shopify")) return "Shopify";
        if (signatureName.startsWith("npm")) return "npm registry";
        if (signatureName.startsWith("DigitalOcean")) return "Digital Ocean";
        if (signatureName.startsWith("Docker Hub")) return "Docker Hub";
        if (signatureName.startsWith("PlanetScale")) return "PlanetScale";
        if (signatureName.startsWith("Sentry")) return "Sentry";
        if (signatureName.startsWith("Notion")) return "Notion";
        if (signatureName.startsWith("Figma")) return "Figma";
        if (signatureName.startsWith("Cloudinary")) return "Cloudinary";
        if (signatureName.startsWith("Okta")) return "Okta";
        if (signatureName.startsWith("Discord")) return "Discord";
        return signatureName;
    }
    private static String referenceForTechnology(String technology) {
        Optional<String> providerReference = CredentialProviderCatalog.referenceForTechnology(technology);
        if (providerReference.isPresent()) return providerReference.get();
        if (technology.startsWith("OpenAI")) return "https://platform.openai.com/docs/api-reference/authentication";
        if (technology.equals("Twilio")) return "https://www.twilio.com/docs/usage/secure-credentials";
        if (technology.startsWith("npm")) return "https://docs.npmjs.com/about-access-tokens/";
        if (technology.equals("GitHub")) return "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github";
        if (technology.equals("GitLab")) return "https://docs.gitlab.com/security/tokens/";
        if (technology.equals("Stripe")) return "https://docs.stripe.com/keys";
        if (technology.equals("Slack")) return "https://api.slack.com/authentication/token-types";
        if (technology.startsWith("Twilio SendGrid")) return "https://www.twilio.com/docs/sendgrid/api-reference/how-to-use-the-sendgrid-v3-api/authentication";
        if (technology.startsWith("Google Cloud")) return "https://cloud.google.com/iam/docs/keys-create-delete";
        if (technology.startsWith("Google")) return "https://cloud.google.com/docs/authentication/api-keys";
        if (technology.startsWith("Amazon")) return "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html";
        return "https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1";
    }
    /** Shannon entropy is only a gate for ambiguous generic field names. Explicit authentication
     * fields retain context authority, so a valid low-entropy value such as clientSecret=changeme
     * is not incorrectly discarded. */
    private static boolean isHighEntropy(String value) {
        if (value == null || value.length() < 16) return false;
        Map<Character, Integer> frequencies = new HashMap<>();
        for (int i = 0; i < value.length(); i++) frequencies.merge(value.charAt(i), 1, Integer::sum);
        double entropy = 0.0;
        for (int count : frequencies.values()) {
            double probability = (double) count / value.length();
            entropy -= probability * (Math.log(probability) / Math.log(2));
        }
        return entropy >= 3.5;
    }
    private static String decode(String value) {
        try { return URLDecoder.decode(value, StandardCharsets.UTF_8); }
        catch (IllegalArgumentException ex) { return value; }
    }
}
