# Changelog

## 1.1.1 - 2026-12-28

- New: detects HTTP Basic credentials carried in a URL's userinfo (`scheme://user:password@host`),
  flagging the secret that leaks into logs, history and referrers, with a reference to RFC 3986
  section 3.2.1. Documentation-style placeholders (`user:password@example.com`, interpolated
  template or escape characters) are not flagged.
- Changed: reflecting an arbitrary made-up subdomain over HTTPS is now reported as informational
  (its impact depends on an attacker actually controlling a matching HTTPS subdomain), while the
  plaintext-HTTP and credentialed variants keep their higher severity.
- Fixed: a response reflecting the site's own origin back (a same-origin request) no longer raises
  the "Missing Vary: Origin" finding; only a genuinely different reflected origin (such as a
  plaintext-HTTP downgrade of the same host) does.
- Fixed: further reduced credential false positives on JavaScript token expressions, qualified
  template/namespace member names and localized password prompts.

## 1.1.0 - 2026-12-12

- New: insecure-deserialization support. Passively detects serialized objects hidden in cookies,
  Java (`ac ed 00 05`), Ruby Marshal (`04 08`) and PHP serialized text, through any nesting of
  Base64/Base64URL/URL/hex/gzip transport layers, and records the exact unwrap chain and any
  HMAC-style signature envelope alongside the finding.
- New: opt-in serialized-cookie exploitation dialog. Builds a real gadget chain for the detected
  language (Java via bundled ysoserial, PHP via bundled phpggc with `php` on PATH, Ruby via
  pre-generated Marshal blobs), rewraps it in the cookie's original transport layers and re-signs
  it when a keyed envelope was present (auto-detecting the HMAC algorithm), and can confirm a
  working chain out-of-band through a Burp Collaborator monitor that raises a native Issue. Gadgets
  are only serialized, never executed locally, and nothing is sent without an explicit action.
- New: retest history and workflow. A finding keeps a per-attempt record so a fixed/reintroduced
  issue is visible over time instead of a single latest state.
- New: passive CORS observations surfaced in Burp's Issues tab, with a retest path, independent of
  the active CORS battery.
- New: PASETO token recognition, and a passive subdomain inventory built from observed traffic.
- Fixed: an empty-value cookie such as `session=; Secure; HttpOnly; SameSite=None` is now treated
  as a session clear and no longer reported.
- Fixed: a forged deserialization payload is now rewrapped losslessly through every transport layer
  regardless of layer order, so gzipped gadgets stay byte-exact and round-trip on the target.
- Fixed: reduced credential false positives on token-shaped values inside error messages.
- Changed: trimmed the deserialization feature's console/log output; build failures for inapplicable
  gadgets no longer fill the payloads window.
- Fixed: the rCeChAiN Intruder payload generator no longer throws a NullPointerException when an
  attack is re-run; each attack now walks its own snapshot of the payload set from the start.
- Changed: the forced-HTTP subdomain CORS probe now also seeds subdomains from Burp's own Site map
  (not only hosts Quimera proxied), and a newly discovered subdomain, from any traffic, is replayed
  against the previously captured endpoints to test whether they trust it over plaintext HTTP.
- Added: the active CORS battery now also sends an arbitrary made-up subdomain over plaintext HTTP
  (`http://random-quimera.<host>`), catching apps that trust any subdomain regardless of protocol
  without needing to first discover a real subdomain.
- Fixed: unattended active probes (including the subdomain CORS probe) wrongly required Burp scope
  even when "restrict to scope" was turned off; they now honor that setting.

## 1.0.5 - 2026-11-20

- Broadened client-side credential detection: named assignments delimited by backticks (JS template
  literals), bare unquoted values in env/YAML/properties-style dumps (gated to an explicit compound
  secret key name with a high-entropy value), credentials carried in the query string of URLs
  embedded in the body, and a generic "...secret" field name treated as a credential field.
- Oversized response bodies are now scanned up to a bounded prefix instead of being skipped whole,
  so a secret near the top of a large bundle is still found.
- Added distinctive-prefix provider signatures: HashiCorp Vault, Doppler, Grafana, Databricks,
  Atlassian, Hugging Face, Supabase and Dynatrace, each with value-shape false-positive guards.
- Added static detection of literal symmetric encryption keys shipped in client code (CryptoJS,
  Node crypto, SJCL, node-forge, Web Crypto importKey): a key delivered to every browser cannot
  keep client-side encrypted data confidential.
- Added passive input-influence tracking: when the complete value of a request parameter later
  appears in a Set-Cookie, a response header, or (via the companion browser extension) a browser
  cookie or Web Storage entry, it is reported, including across the steps of a multi-request flow
  within a short window. Arbitrary-value control remains a separate opt-in active probe.
- Reduced credential false positives: configuration-identifier values (i18n/translation keys,
  storage-key names), code expressions (template interpolation, member/call expressions) and plain
  words under loosely-matched key fields are no longer reported as secrets.
- Missing HSTS is no longer reported on static asset responses (scripts, styles, images, fonts),
  where a host-level transport policy is noise; it is still reported on documents, API and redirects.

## 1.0.4 - 2026-10-30

- Added an opt-in active cookie-influence probe. It mutates one non-session cookie's value with a
  marker to detect reflection or reproducible response control (a cookie behaving like a hidden
  parameter), using the same control/confirmation sequence as the header-influence probe. Session,
  authentication, CSRF, `__Host-`/`__Secure-`, infrastructure and credential-shaped cookies are
  never touched, and every probe request is derived from the original template so excluded cookies
  always travel unchanged. Runs on the same serialized, rate-limited lane as header influence, only
  under Auto Active Scan.
- Fixed the "Seen on N of M analyzed requests" prevalence counter for headers whose value differs
  per response (Last-Modified, ETag, Date): prevalence is now summed across every distinct value, so
  a header present on every response is no longer shown as seen once.
- Reduced credential false positives: configuration-identifier values (i18n/translation keys such
  as `GENERAL.OPERATION_FAILED`, storage-key names such as `user_language`) assigned to fields that
  merely end in "key"/"token" are no longer reported as authentication secrets. Explicit
  password/secret/private-key fields are unaffected.
- CSP development/internal hostname disclosure is reported as a CSP-header information-disclosure
  finding. The Cookies & Auth logger groups by severity as well as issue/header, so a contextual
  lower-severity observation of the same issue is no longer hidden under a higher-severity row.
- Automatic CORS/TRACE/HSTS probing is considered for every new in-scope URL from an enabled
  source, and Burp AI traffic no longer looks analysed while silently skipping the active battery.

## 1.0.3 - 2026-10-16

- Added detection and grouping of personal data (PII) carried inside JWT claims. Identity values
  are surfaced as grouped evidence in the advisory (with line breaks preserved and claim types
  listed one per line), while the OIDC `sub` subject is deliberately kept out of the PII evidence.
  Request-side JWT findings now also appear in the advisory.
- Added a client-visible identity-metadata inventory: response headers that expose user or account
  identity to the browser are reported as low-noise informational findings.
- Added detection of confirmed public JavaScript source maps (reachable `.map` files), which can
  disclose original source and internal structure.
- Improved OAuth handling: recognizes token-issuance responses, hardens token-response
  classification and accepts camelCase expiry metadata (e.g. `expiresIn`).
- AWS public key identifiers (`AKIA...` access key IDs, which are not secrets on their own) are now
  classified as informational rather than as credential leaks.
- Stabilized the shared search and host filters across views, and guarded UI scope filtering during
  Burp project/scope transitions to avoid transient inconsistencies.
- Reduced log noise: expected out-of-scope responses are silenced and their diagnostics rate-limited.

## 1.0.2 - 2026-10-09

- Automatic analysis is now scope-aware by default: out-of-scope passive traffic and unattended
  probes are ignored, while analyst-requested active actions remain independently configurable.
  Automatic probes accept only in-scope dynamic Proxy/Target GET/HEAD responses; Scanner,
  extensions, static assets and telemetry are not amplified.
- Hardened runtime resource controls: bounded auto-cache coverage and retries, serialized bulk
  scans, bounded persistence/UI batches, browser/context queue rejection handling, and a Montoya
  API circuit-breaker prevent reload-time HTTP/logger NPE cascades from freezing Burp.
- All diagnostics now route through Burp's logging API (`logToError`/`logToOutput`); the two
  remaining `System.err` writes in the regex-cache failure paths were removed, so the extension
  no longer touches the standard error stream (BApp Store requirement).
- Added low-noise passive inventory for encoded cookie material only when decoded URL/Base64/
  Base64URL/hex data contains explicit credentials or secrets. Public reCAPTCHA site keys,
  including `google_recaptcha_key`, are excluded from leaks while server secret keys remain found.
- CSP now reports QA/staging/development/internal/localhost-shaped hostnames as informational
  topology disclosure. X-Frame-Options ALLOW-FROM produces one precise deprecated/syntax-invalid
  diagnostic recommending CSP frame-ancestors rather than a duplicate generic finding.

- A further review preserves empty first HSTS fields through collection, fixes HTML
  attribute/tag interpretation and Vary/HEAD cache context, and prevents long version
  labels from overflowing the stack. Aggregates retain distinct evidence, the strongest
  observation and query-specific TRACE identity. Custom rule provenance survives context
  filters and persistence; invalid regex evaluation cannot trigger a NO_MATCH finding.
  Added 20 tests; all 227 pass with the Apache integration enabled.

- Follow-up header review fixes probe re-analysis, skipped custom HSTS checks,
  quoted-directive parser stack overflow, first-field HSTS handling, and contextual
  framing/MIME/referrer false positives. Explicit Retest/Analyze remains analyzable.
  Added 14 regression tests; all 207 tests pass with the local Apache integration enabled.

- Applied the selected header-report noise review: independent document/transport/cache
  context, first-field HSTS parsing, CSP/XFO interplay, Report-Only monitoring, exact
  nosniff parsing, contextual referrer policy and inventory-only diagnostic headers.
- TRACE echo confirmation is LOW; HTTP exposure requires matching HTTPS application
  content. Quimera-generated requests carry a marker excluded by passive listeners.
- Assets receive bounded response context for sensitive-cache checks; authentication
  headers and login paths alone no longer establish confidential response content.

- Header influence now scans the complete eligible catalogue individually in the background,
  with no per-context/origin request quota or finding/evidence-total cutoff. Confirmed results
  stream immediately; 429/503 and transport failures pause and retry the current request.
  Removed the obsolete budget setting and the observed-header 128-entry cutoff.

- Expanded header recipes to 216 entries / 132 typed names (1,155 names with discovery).
  Reviewed Apache/nginx, CMS, framework and browser sources; added Magento, ASP.NET,
  Apache forwarding and trace templates, plus WordPress/LiteMage disclosure outputs.
- Fixed typed variants being starved by discovery, header influence hidden by dynamic bodies,
  origin-budget aliases, custom context deduplication and double-encoded native issue URLs.
  Added strict charset and bounded stacked-compression parsing and a real Apache integration test.
- Fixed header-influence confirmation treating unreadable or incomplete bodies as response changes.
  Body comparison now requires all six observations to be readable; verified status/header changes
  remain detectable. Added regression tests for malformed gzip and header-only confirmation.
- Added a dedicated, serialized header-influence worker with independent settings, real delay,
  per-page and per-origin request budgets, and response-status/recursion guards.
- Existing and new header reflection and reproducible response control produce Info findings;
  causally triggered disclosure remains a separate finding type. Evidence includes controls,
  individual probes, native request/response highlighting and focused retests.
- Added 216 typed header recipes and a pinned supplemental discovery corpus: 1,155 unique
  names combined, sourced from MDN/browser/vendor/CMS documentation, Param Miner and
  known-http-header-db. Licenses and an offline corpus builder are included.
- Added local HTTP integration and regression tests for causal controls, error suppression,
  disclosure, batching, bounded decompression, cancellation and request budgets.
- Docs only, no source changes: README's Contributing section now points at `CONTRIBUTING.md`
  instead of duplicating a stale one-line summary of it, and the GitHub Pages site got an actual
  landing page at the docs root (it previously 404'd).
- README rewrite: a detection-map diagram, real product screenshots woven into the feature list,
  and a dedicated section pairing with the browser extension.

## 1.0.1 - unreleased

- Evidence navigation and disclosure-aggregation improvements across the Logger and Cookie views,
  including new domain-level disclosure inventory and per-URL analysis results.
- Cache diagnostics: shared-cache evidence detection, cache-key disclosure probing and
  cache miss/hit transition tracking in the active scanner.
- Confirmed active-probe findings (cache-key disclosure, CORS reflection, TRACE, HSTS) now also
  publish to Burp's native Issues tab, not only Quimera's own Logger. Previously only Category.AUTH
  findings reached native Issues, so an active probe result (real diagnostic traffic sent, real
  response verified, Confidence.CERTAIN) was invisible outside Quimera's own UI even though it is
  exactly the kind of high-confidence finding native Issues is for. Uses its own dedup namespace so
  a same-titled but weaker passive sighting (HeaderPassiveScanner, fires synchronously on ordinary
  traffic) can no longer claim the slot first and silently block the probe's own, stronger evidence
  for a different URL from ever reaching native Issues.
- Fixed: the active-probe native-Issues dedup key above was still keyed by host only, not by URL.
  Once one URL on a host published a cache-key disclosure (or MISS-to-HIT transition) finding
  under a given title, every other URL on that same host with the same finding title was silently
  dropped, e.g. a cache-key probe that fired successfully across ten different endpoints on one
  host but only ever surfaced one native Issue. Quimera's own Logger already showed every affected
  URL correctly; only the native Issues publishing path collapsed them. Now keyed by the full URL,
  so each distinct affected endpoint gets its own native Issue.
- Cache-key disclosure is now also detected passively on every observed response (not only on
  the active scanner's own replay), so a key already echoed in ordinary traffic is reported even
  when auto active scan is off and no explicit probe ran.
- Cache-key active probe now sends each debug Pragma token in its own isolated request, beginning
  with the exact `Pragma: x-get-cache-key` value used by strict implementations and PortSwigger
  Academy. It replaces a captured browser `Pragma: no-cache` instead of merging it, and detects
  disclosed cache-key headers on redirects/errors as well as 2xx responses.
- Automatic cache-key probing now has its own high-capacity queue, runs before the slower CORS/
  TRACE/HSTS battery, and covers every observed URL even when normal content-type/extension
  filters skip that response. Mutating and WebSocket-shaped captures are sanitized into safe GET
  probes while retaining authentication headers and cookies.
- Cache-key coverage follows the general Auto Active Scan toggle and runs once per URL, gated on
  cache evidence at the HOST level: once any response on a host shows a real cache signal, every
  other URL on that host becomes eligible too, not only the individual response that showed it.
  The general auto-scan dedup now logs a one-time `auto active scan: N probe(s) for <url>` line
  the first time each URL is actually probed, so "ran and found nothing" is distinguishable from
  "never ran" in Output/Errors; later duplicate sightings of an already-scanned URL are silent, not
  one log line per repeat request on a busy or dynamic site.
- Fixed a real root cause of cache-key (and other) findings appearing to vanish or get replaced by
  an unrelated request: UrlAnalysisResult.path (and therefore the Logger row/IssueGroup identity)
  came from a helper that strips the query string, so /post?postId=4, /post?postId=5, and even an
  unrelated 404 to bare /post all collapsed onto the exact same row, each later sighting silently
  overwriting the previous one's stored request/response and findings. Row identity now includes
  the query string.
- Fixed Burp's final scanner consolidation callback, which still returned KEEP_EXISTING solely
  when issue titles matched. The first cache-key issue (commonly the 404 academyLabHeader probe)
  therefore suppressed every later 200 issue even after publisher deduplication was corrected.
  Consolidation now requires both the issue title and exact affected URL to match.
- Infrastructure cookie catalog and filtering (F5, and related infra cookies) added to
  CookieAnalyzer to reduce noise from non-application tracking cookies.
- Expanded unit test coverage for the above (cache probes, cookie catalog, evidence search,
  domain disclosure inventory).
- Added a WebDAV probe (OPTIONS request checking for `DAV`/`MS-Author-Via`) to the active scanner
  battery, alongside cache-key, CORS, TRACE and HSTS.
- Cache-key transition evidence now shows a clean before/after pair: a genuine cache MISS request
  first, then an identical clean replay confirming the HIT, instead of the internal cache-busting
  and debug-Pragma probe traffic used to detect the behavior in the first place. The replay only
  reuses a captured request verbatim when it is a GET, otherwise it falls back to a synthetic GET
  so a mutating request is never resent.
- Findings and their evidence requests now persist in the Burp project and survive closing and
  reopening it, instead of resetting to empty. Capped per host and finding type (200 stored
  request/response pairs) so a header seen on thousands of URLs does not bloat the project file;
  the finding count itself is not capped, only how many request/response pairs are kept as
  evidence.
- Moved that persistence work off the HTTP handler and UI thread onto its own background queue,
  and reviewed the extension end to end against Burp's official BApp Store acceptance criteria.
- Removed verbose per-attempt debug logging from the cache-key and cache-buster probes, keeping
  only the essential startup and outcome log lines.
- Expanded credential/secret detection after a gap analysis against TruffleHog's public detector
  set: added recognition for Auth0, Okta, OneLogin, Discord, Digital Ocean, Docker Hub, Figma,
  Notion, PlanetScale, Sentry, Shopify, Supabase and Cloudinary, plus new value-shape signatures
  for Twilio Account SIDs, OpenAI project keys and npm tokens. Scope stays detection-only (regex
  and context matching), no active third-party verification calls.
- Fixed a host-wide view's Cookies section never matching the header finding actually selected in
  the Logger; host-wide cookie aggregation now mirrors the same pattern already used for header
  disclosure findings.
- Fixed a small number of header disclosure checks being skipped entirely on responses excluded by
  the content-type/extension filter; that filter now only skips the (expensive) body-parsing
  pipeline, header-only disclosure checks still run.
- Fixed `TechFingerprinter` asserting a fixed vendor (Fastly) for generically-named headers like
  `X-Served-By`/`X-Timer` regardless of the actual value shape, which produced wrong technology
  attributions on non-Fastly infrastructure.
- Fixed a duplicate finding for the same Akamai/Fastly cache-debug headers being raised from two
  separate rule sources at once.
- Fixed `JScrollPane` mouse-wheel scrolling being uncomfortably slow across most of the UI (Logger,
  Cookies, Detail/Advisory, Rules and several dialogs), Swing's default unit increment is only a
  few pixels per notch.
- Investigated routing every request Quimera itself sends through Burp's own project-configured
  resource pool (Project options / Resource Pool / Default) via Montoya's
  `RequestExecutionEngine`, so a slow/careful request rate set for a sensitive target would apply
  to Quimera's probes too. Two different, independently documented usage patterns were tried and
  both confirmed live to hang forever: "streaming" (a custom `RequestSource`) and "reactive"
  (seed + `RequestExecution.queue()`, no `RequestSource` at all). Every active-probe request paid
  a 60s timeout before falling back on the second attempt, which made an entire probe battery take
  minutes instead of being instant. Two structurally different patterns failing identically is
  strong evidence the problem is in `RequestExecutionEngine` itself on the tested Burp install (a
  brand new API, introduced 2026.7), not in how this was being called. Disabled again; every
  request sends directly, exactly as before any of this existed. Worth reporting to PortSwigger;
  the groundwork and its tests stay in the codebase for if that ever gets resolved.
- Fixed a real, live-confirmed performance regression: passive analysis for every response
  (header-only for filtered/static content types, the full body-based pipeline otherwise,
  including every probe it can trigger: Google key verification, the non-cache active battery,
  JWT active probe, session invalidation) ran synchronously on Burp's own response-handling
  thread, delaying the browser from getting the response it was waiting on. Confirmed live on an
  asset-heavy page (dozens of JS/CSS/font requests) that loaded instantly with Quimera unloaded
  and visibly stalled with it enabled. Both paths now run on a dedicated background executor
  (`Quimera-Analysis`); the response is handed back to the browser immediately regardless of how
  long Quimera's own analysis takes.
- Fixed roughly two dozen call sites across the extension calling `api.logging()` directly instead
  of through the existing `SafeLogging` helper, found live via an uncaught `NullPointerException`
  when Burp's own logger became briefly unavailable. `SafeLogging` already existed specifically to
  guard against this; these call sites had simply never been switched over to it.
- Split credential/leak body scanning (`CredentialBodyAnalyzer`, by far the most CPU-expensive
  check in the whole pipeline: around two dozen regex signatures plus provider/context matching
  over the full request+response body, run on every JS/CSS response, not only HTML) out of the
  main per-response analysis and onto its own dedicated, single-threaded queue
  (`Quimera-Leaks`). The rest of the passive analysis (headers, cookies, JWT recognition, tech
  fingerprinting) stays on its own faster, multi-threaded queue and is never held up waiting for
  leak-scanning to keep up with traffic; a busy asset-heavy page can no longer make Quimera
  consume more CPU than a single core's worth of leak-scanning at a time. Leak findings still
  reach the same Logger/Cookies row and native Issues, just a little behind live traffic on a busy
  site, which is expected and fine. The bulk "Analyze" action runs it inline instead (it was
  already fully backgrounded before this change).
- Fixed "Missing X-Content-Type-Options" firing on every image/font/media/archive response once
  those started being header-analyzed at all (see the content-type/extension filter fix above):
  the existing Sec-Fetch-Dest/URL-extension/MIME-aware relevance check for that finding only ran
  from the body-based analyze() overload, not the header-only one those responses actually use.
  Real disclosures (Server/X-Varnish-*/etc) on the same responses are unaffected, confirmed by
  test; nosniff still fires normally on genuine script/style responses.
- Fixed `ThrottledRequestSender`'s own direct-send fallback calls being unprotected: confirmed
  live that `api.http().sendRequest(...)` can itself throw an uncaught `NullPointerException`
  (Burp's own HTTP accessor transiently returning null), which previously killed whichever probe
  task happened to call it. Now routed through the same defensive catch-and-log shape as
  `SafeLogging`.
- Fixed the cache-key disclosure probe showing the wrong request/response as its default PoC:
  when more than one debug Pragma token disclosed something (a literal cache key from the first
  token, then also an unrelated Akamai extracted-values dump from a later one), the displayed
  evidence kept getting overwritten by whichever token happened to run last instead of staying on
  the first one that actually disclosed anything. Every exchange is still recorded and selectable
  as before; only which one is shown by default was wrong. Found and audited the same shape across
  every other active probe with a multi-attempt loop: `JwtActiveProbe` had the identical bug (and
  worse, no exchange selector to fall back on, an analyst could be shown the REJECTED bad-signature
  attempt as "proof" of a successful alg:none bypass a different request actually demonstrated),
  now fixed the same way. CORS, session-invalidation and the Google API key probe were already
  correct.
- Fixed a second, related instance of the same evidence-overwrite bug, found live on an actual
  cache-key disclosure (evidence text correctly referenced the leaked key from a busted/Pragma
  request, but the displayed request/response was an unrelated clean exchange): the clean
  MISS-to-HIT confirmation pair unconditionally claimed the default displayed evidence whenever it
  also fired, even when the debug-Pragma battery just above it had already found the actual
  disclosure. Now only claims it when nothing more specific was already found; both exchanges are
  still recorded and selectable either way.

## 1.0.0 - unreleased

- Initial store-readiness baseline.
- Updated to Montoya API 2026.7 and added reproducible Gradle wrapper/CI builds.
- Added unit tests, bounded background queues and bounded JSON/browser payload parsing.
- Made the browser bridge disabled and authenticated by default, versioned its API and restricted
  CORS to recognized browser-extension origins.
- Documented privacy, security, contribution and BApp review evidence.
