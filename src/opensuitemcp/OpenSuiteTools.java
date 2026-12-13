package opensuitemcp;

import opensuite.clickjack.ClickjackPoc;
import opensuite.core.*;
import opensuite.csrf.CsrfPoc;
import opensuite.discovery.ContentDiscovery;
import opensuite.engagement.ContentFinder;
import opensuite.engagement.SiteMapCompare;
import opensuite.engagement.TargetAnalysis;
import opensuite.engine.LoginStore;
import opensuite.engine.ScanConfigStore;
import opensuite.intruder.lists.PredefinedLists;
import opensuite.locator.LocatorSearch;
import opensuite.locator.LocatorWatcher;
import opensuite.locator.Watch;
import opensuite.oast.Collaborator;
import opensuite.oast.Interaction;
import opensuite.organizer.OrganizerItem;
import opensuite.proxy.InterceptQueue;
import opensuite.proxy.MatchReplaceRule;
import opensuite.proxy.ProxyListener;
import opensuite.proxy.ProxyServer;
import opensuite.proxy.ProxyTool;
import opensuite.proxy.TlsPassThrough;
import opensuite.race.Outcome;
import opensuite.race.RaceAnalysis;
import opensuite.race.RaceReport;
import opensuite.race.RaceRequest;
import opensuite.race.RaceRunner;
import opensuite.race.ReleaseStrategy;
import opensuite.race.Round;
import opensuite.race.Sender;
import opensuite.race.Signature;
import opensuite.race.SinglePacketH2;
import opensuite.report.Export;
import opensuite.script.RunResult;
import opensuite.script.ScanChecks;
import opensuite.session.Cookie;
import opensuite.session.Macro;
import opensuite.session.SessionManager;
import opensuite.session.SessionRule;
import opensuite.target.LinkFinder;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

/**
 * Defines and executes all MCP tools covering the full Open Suite feature set.
 */
public final class OpenSuiteTools {

    private final SuiteContext ctx;
    private final HttpClient httpClient = new HttpClient();
    private final Map<String, Watch> watches = new LinkedHashMap<>();
    private LocatorWatcher watcher;

    public OpenSuiteTools(SuiteContext ctx) {
        this.ctx = ctx;
    }

    public synchronized void shutdown() {
        if (watcher != null) {
            watcher.stop(ctx.store());
            watcher = null;
        }
        watches.clear();
    }

    public List<Map<String, Object>> listTools() {
        List<Map<String, Object>> tools = new ArrayList<>();

        // ---- 1. Suite & System ----
        tools.add(tool(
                "get_suite_info",
                "Get an overview of the current Open Suite session: proxy port, project file, history/issues/WebSocket/organizer/task counts, collaborator status, and available Send-to tool sinks.",
                schema(Json.obj())
        ));

        tools.add(tool(
                "get_alerts",
                "Read Open Suite's Event Log alerts or raise/clear alerts.",
                schema(Json.obj(
                        "action", prop("string", "Action: list (default), add, or clear"),
                        "tool", prop("string", "Tool name when action=add (default 'mcp')"),
                        "message", prop("string", "Alert message when action=add"),
                        "limit", prop("integer", "Max alerts to return when action=list (default 50)")
                ))
        ));

        tools.add(tool(
                "manage_settings",
                "Read or update Open Suite settings and inspect configured upstream proxy rules.",
                schema(Json.obj(
                        "action", prop("string", "Action: get, set, or list_upstream_proxies"),
                        "key", prop("string", "Setting key (required for get/set)"),
                        "value", prop("string", "Setting value (required for set)"),
                        "default_value", prop("string", "Default value if key is unset (for get)")
                ), "action")
        ));

        // ---- 2. Proxy & HTTP / WebSocket History ----
        tools.add(tool(
                "get_proxy_history",
                "List recorded HTTP requests/responses from Open Suite history with optional filters.",
                schema(Json.obj(
                        "host", prop("string", "Filter by host substring (case-insensitive)"),
                        "method", prop("string", "Filter by HTTP method (e.g. GET, POST)"),
                        "status_code", prop("integer", "Filter by exact HTTP response status code"),
                        "search", prop("string", "Substring filter matched against URL, request headers, or response headers"),
                        "in_scope_only", prop("boolean", "If true, return only entries matching Target Scope"),
                        "limit", prop("integer", "Maximum number of entries to return (default 50, max 500)"),
                        "offset", prop("integer", "Number of matching entries to skip from newest first (default 0)")
                ))
        ));

        tools.add(tool(
                "get_http_message",
                "Get the full HTTP request, parsed parameters, and response (headers and body) for a specific history entry number.",
                schema(Json.obj(
                        "entry_number", prop("integer", "The LogEntry number from get_proxy_history"),
                        "max_body_bytes", prop("integer", "Max bytes of request/response body to include (default 32768)")
                ), "entry_number")
        ));

        tools.add(tool(
                "search_http_history",
                "Search across all recorded HTTP requests and responses (headers and bodies) using a case-insensitive regex or substring.",
                schema(Json.obj(
                        "query", prop("string", "Regex or text to search for"),
                        "regex", prop("boolean", "Treat query as regex (default false = literal substring)"),
                        "in_scope_only", prop("boolean", "Only search in-scope items (default false)"),
                        "limit", prop("integer", "Max matching entries to return (default 30, max 200)")
                ), "query")
        ));

        tools.add(tool(
                "annotate_entry",
                "Add or update notes and highlight color on a recorded HTTP history entry.",
                schema(Json.obj(
                        "entry_number", prop("integer", "The LogEntry number to annotate"),
                        "notes", prop("string", "Notes/comment text to set"),
                        "highlight", prop("string", "Highlight color name (e.g. red, orange, yellow, green, cyan, blue, pink, magenta, gray, or empty to clear)")
                ), "entry_number")
        ));

        tools.add(tool(
                "get_websocket_history",
                "List recorded WebSocket messages from Open Suite.",
                schema(Json.obj(
                        "host", prop("string", "Filter by host substring (case-insensitive)"),
                        "direction", prop("string", "Filter by direction: C2S or S2C"),
                        "limit", prop("integer", "Max messages to return (default 50, max 300)")
                ))
        ));

        // ---- 3. Target, Site Map & Engagement Tools ----
        tools.add(tool(
                "get_site_map",
                "Build a structured Site Map summary grouped by host and path from Open Suite's recorded traffic.",
                schema(Json.obj(
                        "host", prop("string", "Optional host substring filter"),
                        "in_scope_only", prop("boolean", "Only include in-scope entries (default false)"),
                        "max_paths_per_host", prop("integer", "Max paths to list per host (default 50)")
                ))
        ));

        tools.add(tool(
                "get_scope",
                "Get the current Target Scope include and exclude rules.",
                schema(Json.obj())
        ));

        tools.add(tool(
                "update_scope",
                "Modify Open Suite's Target Scope by including or excluding a URL or whole site.",
                schema(Json.obj(
                        "action", prop("string", "One of: include_url, include_site, exclude_url, remove_url"),
                        "url", prop("string", "Target URL (e.g. https://example.com/api)")
                ), "action", "url")
        ));

        tools.add(tool(
                "analyze_target",
                "Run Open Suite's Target Analyzer on recorded traffic to enumerate dynamic URLs, static URLs, and all parameters with their types.",
                schema(Json.obj(
                        "host", prop("string", "Optional host substring filter"),
                        "in_scope_only", prop("boolean", "Analyze only in-scope entries (default false)"),
                        "limit", prop("integer", "Max URLs/parameters to return per section (default 100)")
                ))
        ));

        tools.add(tool(
                "find_content",
                "Run Open Suite's Engagement ContentFinder to extract HTML/JS comments, scripts, or references across recorded responses.",
                schema(Json.obj(
                        "mode", prop("string", "One of: comments, scripts, references"),
                        "host", prop("string", "Optional host substring filter"),
                        "entry_number", prop("integer", "Optional single history entry number to inspect"),
                        "target_url", prop("string", "Required when mode=references: target URL/path to find references to"),
                        "limit", prop("integer", "Max results to return (default 100)")
                ), "mode")
        ));

        // ---- 4. Repeater & Intruder ----
        tools.add(tool(
                "send_http_request",
                "Send an HTTP/HTTPS request through Open Suite's HttpClient and return the response.",
                schema(Json.obj(
                        "url", prop("string", "Target URL (e.g. https://example.com/api/v1/users)"),
                        "method", prop("string", "HTTP method when not using raw_request (default GET)"),
                        "headers", prop("object", "Map of header name -> value when not using raw_request"),
                        "body", prop("string", "Request body string when not using raw_request"),
                        "raw_request", prop("string", "Optional full raw HTTP request (overrides method/headers/body)"),
                        "follow_redirects", prop("boolean", "Follow HTTP redirects (default false)"),
                        "update_content_length", prop("boolean", "Automatically update Content-Length header (default true)"),
                        "use_session_jar", prop("boolean", "Apply Open Suite SessionManager / CookieJar rules (default false)"),
                        "http_mode", prop("string", "HTTP protocol mode: HTTP_1 (default), HTTP_2, HTTP_2_IGNORE_ALPN, or AUTO"),
                        "record", prop("boolean", "Record the request/response in Open Suite history (default true)")
                ), "url")
        ));

        tools.add(tool(
                "run_intruder_batch",
                "Intruder-style Sniper batch sender: substitutes a marker (default '§PAYLOAD§') in a raw HTTP request with each payload and returns status, length, timing, and optional grep match.",
                schema(Json.obj(
                        "url", prop("string", "Target base URL (for host, port, TLS)"),
                        "raw_request", prop("string", "Raw HTTP request template containing the marker"),
                        "payloads", Json.obj("type", "array", "items", Json.obj("type", "string"), "description", "List of payload strings to test (max 100)"),
                        "marker", prop("string", "Placeholder string to replace (default '§PAYLOAD§')"),
                        "grep", prop("string", "Optional substring to check in each response"),
                        "follow_redirects", prop("boolean", "Follow redirects (default false)"),
                        "record", prop("boolean", "Record each probe in history (default false)")
                ), "url", "raw_request", "payloads")
        ));

        tools.add(tool(
                "send_to_tool",
                "Send an HTTP request to another Open Suite tool (such as 'repeater', 'intruder', 'comparer', 'decoder', 'organizer', 'sequencer').",
                schema(Json.obj(
                        "tool", prop("string", "Destination tool sink name. Use get_suite_info to list available sinks."),
                        "entry_number", prop("integer", "Send an existing entry from history by number"),
                        "url", prop("string", "Target URL (used if entry_number is not given)"),
                        "raw_request", prop("string", "Raw HTTP request (used if entry_number is not given)"),
                        "caption", prop("string", "Optional tab/item caption")
                ), "tool")
        ));

        // ---- 5. Scanner, Dashboard Tasks & Issues ----
        tools.add(tool(
                "get_scan_tasks",
                "List current and finished scan tasks on the Open Suite Dashboard.",
                schema(Json.obj())
        ));

        tools.add(tool(
                "start_scan",
                "Launch a crawl (and optional active audit) scan on a target URL via Open Suite's scan engine.",
                schema(Json.obj(
                        "url", prop("string", "Target URL to scan (e.g. https://example.com)"),
                        "audit", prop("boolean", "If true, run crawl + active audit; if false, crawl only (default true)")
                ), "url")
        ));

        tools.add(tool(
                "control_scan_tasks",
                "Pause or resume all running scan tasks on the Open Suite Dashboard.",
                schema(Json.obj(
                        "action", prop("string", "One of: pause_all, resume_all")
                ), "action")
        ));

        tools.add(tool(
                "get_issues",
                "List security issues/vulnerabilities found in the current Open Suite project.",
                schema(Json.obj(
                        "severity", prop("string", "Filter by severity: high, medium, low, information"),
                        "host", prop("string", "Filter by host substring (case-insensitive)"),
                        "include_false_positives", prop("boolean", "Include issues marked as false positive (default false)"),
                        "limit", prop("integer", "Maximum issues to return (default 100)")
                ))
        ));

        tools.add(tool(
                "create_issue",
                "Add a security issue/finding to Open Suite's Dashboard and Site Map.",
                schema(Json.obj(
                        "title", prop("string", "Issue title"),
                        "severity", prop("string", "Severity: high, medium, low, or information (default medium)"),
                        "confidence", prop("string", "Confidence: certain, firm, or tentative (default firm)"),
                        "url", prop("string", "Affected URL (e.g. https://example.com/login)"),
                        "param", prop("string", "Affected parameter name (optional)"),
                        "detail", prop("string", "Detailed HTML or text description"),
                        "remediation", prop("string", "Remediation advice (optional)"),
                        "evidence", prop("string", "Evidence snippet (optional)"),
                        "entry_number", prop("integer", "Optional history entry number to attach as request/response evidence")
                ), "title", "url")
        ));

        tools.add(tool(
                "update_issue",
                "Mark matching issues as false positive, add a comment, or delete matching issues.",
                schema(Json.obj(
                        "action", prop("string", "One of: update, delete"),
                        "title", prop("string", "Match issue title (exact, case-insensitive)"),
                        "host", prop("string", "Optional host filter (case-insensitive substring)"),
                        "path", prop("string", "Optional path filter (substring)"),
                        "false_positive", prop("boolean", "Set false positive flag (for action=update)"),
                        "comment", prop("string", "Set comment text (for action=update)")
                ), "action", "title")
        ));

        // ---- 6. Collaborator / OAST ----
        tools.add(tool(
                "collaborator_control",
                "Control Open Suite's built-in OAST Collaborator client (status, start, stop, generate_payload, poll, clear).",
                schema(Json.obj(
                        "action", prop("string", "One of: status, start, stop, generate_payload, poll, clear")
                ), "action")
        ));

        tools.add(tool(
                "collaborator_interactions",
                "List out-of-band DNS/HTTP/SMTP interactions captured by Open Suite's Collaborator.",
                schema(Json.obj(
                        "nonce", prop("string", "Optional payload nonce/correlation substring filter"),
                        "protocol", prop("string", "Optional protocol filter (dns, http, smtp)"),
                        "limit", prop("integer", "Max interactions to return (default 50)")
                ))
        ));

        // ---- 7. Organizer ----
        tools.add(tool(
                "get_organizer_items",
                "List items stored in Open Suite's Organizer.",
                schema(Json.obj(
                        "status", prop("string", "Optional status filter (e.g. New, In progress, Done, Postponed, Ignored)"),
                        "collection", prop("string", "Optional collection filter"),
                        "limit", prop("integer", "Max items to return (default 100)")
                ))
        ));

        tools.add(tool(
                "manage_organizer",
                "Add, update, or remove items in Open Suite's Organizer.",
                schema(Json.obj(
                        "action", prop("string", "One of: add, update, remove"),
                        "index", prop("integer", "0-based item index from get_organizer_items (for update/remove)"),
                        "entry_number", prop("integer", "History entry number to copy into Organizer (for add)"),
                        "caption", prop("string", "Item caption"),
                        "collection", prop("string", "Collection name"),
                        "status", prop("string", "Status label (New, In progress, Postponed, Done, Ignored)"),
                        "notes", prop("string", "Notes text")
                ), "action")
        ));

        // ---- 8. Session, Cookie Jar & Macros ----
        tools.add(tool(
                "manage_cookie_jar",
                "Inspect or modify Open Suite's Session Cookie Jar.",
                schema(Json.obj(
                        "action", prop("string", "One of: list, set, remove, clear"),
                        "name", prop("string", "Cookie name (for set/remove)"),
                        "value", prop("string", "Cookie value (for set)"),
                        "domain", prop("string", "Cookie domain (for set/remove)"),
                        "path", prop("string", "Cookie path (default '/')"),
                        "secure", prop("boolean", "Secure flag (default false)")
                ), "action")
        ));

        tools.add(tool(
                "manage_macros",
                "List configured Session Macros or execute a macro by name.",
                schema(Json.obj(
                        "action", prop("string", "One of: list, run"),
                        "name", prop("string", "Macro name (required when action=run)")
                ), "action")
        ));

        // ---- 9. Decoder, Comparer & Sequencer ----
        tools.add(tool(
                "decode_encode",
                "Decoder utility: encode, decode, or hash strings (URL, Base64, Base64URL, Hex, HTML, JWT, MD5, SHA1, SHA256, SHA512).",
                schema(Json.obj(
                        "operation", prop("string", "One of: url_encode, url_decode, base64_encode, base64_decode, base64url_encode, base64url_decode, hex_encode, hex_decode, html_encode, html_decode, jwt_decode, md5, sha1, sha256, sha512"),
                        "input", prop("string", "Input string to transform")
                ), "operation", "input")
        ));

        tools.add(tool(
                "compare_messages",
                "Comparer utility: line-by-line diff between two raw texts or two HTTP history entries, with optional regex masks for dynamic fields (timestamps, UUIDs, CSRF tokens).",
                schema(Json.obj(
                        "entry_a", prop("integer", "First history entry number (optional if text_a provided)"),
                        "entry_b", prop("integer", "Second history entry number (optional if text_b provided)"),
                        "part", prop("string", "When comparing entries: 'request' or 'response' (default 'response')"),
                        "text_a", prop("string", "First raw text to compare"),
                        "text_b", prop("string", "Second raw text to compare"),
                        "masks", Json.obj("type", "array", "items", Json.obj("type", "string"), "description", "Optional list of regex patterns replaced with <MASKED> before comparing"),
                        "ignore_whitespace", prop("boolean", "Collapse runs of spaces/tabs before comparing (default false)")
                ))
        ));

        tools.add(tool(
                "analyze_tokens",
                "Sequencer utility: analyze randomness and Shannon entropy of a sample of session tokens / CSRF tokens / IDs.",
                schema(Json.obj(
                        "tokens", Json.obj("type", "array", "items", Json.obj("type", "string"), "description", "List of token strings to analyze")
                ), "tokens")
        ));

        // ---- 10. PoC Generators & Reports / Export ----
        tools.add(tool(
                "generate_poc",
                "Generate a CSRF or Clickjacking HTML Proof-of-Concept using Open Suite's built-in generators.",
                schema(Json.obj(
                        "type", prop("string", "One of: csrf, clickjacking"),
                        "entry_number", prop("integer", "History entry number (required for csrf; optional for clickjacking)"),
                        "url", prop("string", "Target URL (for clickjacking if entry_number not given)"),
                        "width", prop("integer", "Iframe width for clickjacking (default 800)"),
                        "height", prop("integer", "Iframe height for clickjacking (default 600)"),
                        "opacity", prop("integer", "Iframe opacity 0-100 for clickjacking (default 50)"),
                        "decoy_text", prop("string", "Decoy button label for clickjacking (default 'Click here')")
                ), "type")
        ));

        tools.add(tool(
                "export_data",
                "Export Open Suite issues or HTTP traffic in HTML, XML, CSV, or HAR format (returned directly or saved to a file).",
                schema(Json.obj(
                        "format", prop("string", "One of: issues_html, issues_xml, traffic_csv, traffic_har, items_xml"),
                        "host", prop("string", "Optional host substring filter"),
                        "in_scope_only", prop("boolean", "Export only in-scope items (default false)"),
                        "save_to_path", prop("string", "Optional absolute file path to write the export to instead of returning huge text"),
                        "limit", prop("integer", "Max traffic entries to export (default 200)")
                ), "format")
        ));

        // ---- 11. Discovery, Link Finder, Site Map Compare, TLS Pass-Through, Session Trace, Scripts & Memory ----
        tools.add(tool(
                "extract_links",
                "Extract links and hidden endpoints from recorded HTML/JS responses using Open Suite's LinkFinder.",
                schema(Json.obj(
                        "entry_number", prop("integer", "Optional single history entry number to scan"),
                        "host", prop("string", "Optional host substring filter when scanning history"),
                        "limit", prop("integer", "Max unique links to return (default 200)")
                ))
        ));

        tools.add(tool(
                "content_discovery",
                "Run Open Suite's ContentDiscovery path enumeration against a target URL using a wordlist.",
                schema(Json.obj(
                        "url", prop("string", "Base target URL (e.g. https://example.com)"),
                        "wordlist", Json.obj("type", "array", "items", Json.obj("type", "string"), "description", "List of paths to probe (e.g. ['/admin', '/robots.txt', '/.env']). Max 200 paths; uses a small built-in default list if omitted."),
                        "threads", prop("integer", "Concurrent threads (default 4, max 16)"),
                        "delay_ms", prop("integer", "Delay between requests in ms (default 0)"),
                        "timeout_seconds", prop("integer", "Max time to wait before stopping discovery (default 30, max 120)")
                ), "url")
        ));

        tools.add(tool(
                "manage_tls_passthrough",
                "Inspect or modify Open Suite's Proxy TLS Pass-Through host list (hosts bypassed from TLS interception).",
                schema(Json.obj(
                        "action", prop("string", "One of: list, add, remove, set_auto_add"),
                        "host", prop("string", "Host or host:port entry (for add/remove)"),
                        "auto_add", prop("boolean", "Enable/disable auto-add on TLS failure (for set_auto_add)")
                ), "action")
        ));

        tools.add(tool(
                "compare_site_maps",
                "Compare two site maps (by host or URL prefix) using Open Suite's SiteMapCompare to spot differences and access-control concerns.",
                schema(Json.obj(
                        "first_host", prop("string", "Host substring for the first site map"),
                        "second_host", prop("string", "Host substring for the second site map"),
                        "first_prefix", prop("string", "Optional path prefix filter for first site map"),
                        "second_prefix", prop("string", "Optional path prefix filter for second site map"),
                        "length_tolerance", prop("number", "Relative response-length tolerance (0.0-1.0, default 0.1)"),
                        "only_concerns", prop("boolean", "If true, return only rows flagged as accessControlConcern (default false)"),
                        "limit", prop("integer", "Max comparison rows to return (default 100)")
                ), "first_host", "second_host")
        ));

        tools.add(tool(
                "manage_session_rules",
                "Inspect configured Session Handling rules and control/read Open Suite's Session Tracer.",
                schema(Json.obj(
                        "action", prop("string", "One of: list_rules, trace_status, start_trace, stop_trace, get_trace, clear_trace"),
                        "limit", prop("integer", "Max trace entries to return when action=get_trace (default 100)")
                ), "action")
        ));

        tools.add(tool(
                "run_custom_action",
                "Compile and execute a Java Custom Action script via Open Suite's ScriptEngine against a recorded history entry.",
                schema(Json.obj(
                        "source", prop("string", "Java source code for the custom action"),
                        "entry_number", prop("integer", "History entry number to pass as request/response context")
                ), "source", "entry_number")
        ));

        tools.add(tool(
                "get_memory_usage",
                "Get Open Suite's live memory usage breakdown (app, ZAP engine, browsers/others, data, machine RAM).",
                schema(Json.obj())
        ));

        // ---- 12. Proxy Intercept, Match & Replace, Listeners, Options & Core Utilities ----
        tools.add(tool(
                "proxy_intercept",
                "Control Open Suite's Proxy Intercept (toggle on/off, inspect pending intercepted message, forward/edit, drop, or release all).",
                schema(Json.obj(
                        "action", prop("string", "One of: status, set, get_pending, forward, drop, release_all"),
                        "enabled", prop("boolean", "Master intercept on/off (for action=set)"),
                        "intercept_requests", prop("boolean", "Intercept client requests (for action=set)"),
                        "intercept_responses", prop("boolean", "Intercept server responses (for action=set)"),
                        "edited_raw", prop("string", "Optional edited raw HTTP message when action=forward")
                ), "action")
        ));

        tools.add(tool(
                "manage_match_replace",
                "Manage Open Suite Proxy Match & Replace rules for HTTP or WebSocket traffic.",
                schema(Json.obj(
                        "action", prop("string", "One of: list, add, toggle, remove, clear, set_in_scope_only"),
                        "scope", prop("string", "Rule list: 'http' (default) or 'websocket'"),
                        "index", prop("integer", "0-based rule index (for toggle/remove)"),
                        "type", prop("string", "HTTP types: 'Request header', 'Request body', 'Response header', 'Response body', 'Request first line'. WS types: 'Client to server', 'Server to client', 'Both'"),
                        "match", prop("string", "Regex or literal pattern to match (for add)"),
                        "replace", prop("string", "Replacement string (for add)"),
                        "comment", prop("string", "Optional rule comment/name"),
                        "literal", prop("boolean", "Treat match as literal string instead of regex (default false)"),
                        "enabled", prop("boolean", "Rule enabled state (default true)"),
                        "in_scope_only", prop("boolean", "Apply match/replace only to in-scope traffic (for set_in_scope_only)")
                ), "action")
        ));

        tools.add(tool(
                "manage_proxy_listeners",
                "Inspect or control Open Suite Proxy listeners and retrieve the Proxy CA certificate.",
                schema(Json.obj(
                        "action", prop("string", "One of: list, start, stop, start_all, stop_all, get_ca_cert"),
                        "port", prop("integer", "Listener port to start or stop (for start/stop)")
                ), "action")
        ));

        tools.add(tool(
                "manage_proxy_options",
                "Get or update ProxyServer response modification and transport flags (e.g. unhide hidden fields, strip security headers, unpack gzip, log out of scope).",
                schema(Json.obj(
                        "action", prop("string", "One of: get, set"),
                        "unhide_hidden_fields", prop("boolean", "Convert hidden form fields to visible"),
                        "enable_disabled_fields", prop("boolean", "Enable disabled form fields"),
                        "remove_length_limits", prop("boolean", "Remove maxlength attributes"),
                        "remove_js_validation", prop("boolean", "Remove client-side JS form validation"),
                        "strip_security_headers", prop("boolean", "Strip CSP/X-Frame-Options/etc. from responses"),
                        "unpack_gzip", prop("boolean", "Unpack gzipped responses"),
                        "log_out_of_scope", prop("boolean", "Log out-of-scope proxy traffic"),
                        "remove_secure_flag", prop("boolean", "Remove Secure flag from Set-Cookie"),
                        "https_links_to_http", prop("boolean", "Rewrite https:// links to http://")
                ), "action")
        ));

        tools.add(tool(
                "convert_body_encoding",
                "Convert an HTTP request's body encoding between FORM (urlencoded), MULTIPART, and JSON using Open Suite's BodyEncoding.",
                schema(Json.obj(
                        "target_kind", prop("string", "Target format: FORM, MULTIPART, or JSON"),
                        "entry_number", prop("integer", "History entry number to convert (optional if raw_request given)"),
                        "raw_request", prop("string", "Raw HTTP request to convert"),
                        "send_to", prop("string", "Optional sink name (e.g. 'repeater') to forward the converted request to")
                ), "target_kind")
        ));

        tools.add(tool(
                "manage_history",
                "Delete a specific HTTP history entry or clear HTTP / WebSocket history stores.",
                schema(Json.obj(
                        "action", prop("string", "One of: delete_entry, clear_http_history, clear_websocket_history"),
                        "entry_number", prop("integer", "History entry number (required for delete_entry)")
                ), "action")
        ));

        tools.add(tool(
                "manage_drop_streaming_scope",
                "Inspect or modify Open Suite's Drop Out-of-Scope or Streaming Scope rules.",
                schema(Json.obj(
                        "scope_type", prop("string", "One of: drop, streaming"),
                        "action", prop("string", "One of: get, include_url, include_site, exclude_url, remove_url"),
                        "url", prop("string", "Target URL (required for include/exclude/remove)")
                ), "scope_type", "action")
        ));

        tools.add(tool(
                "get_saved_configs",
                "List saved Scan Configurations and saved Login Flows stored in Open Suite.",
                schema(Json.obj())
        ));

        tools.add(tool(
                "manage_task_schedule",
                "List, add, remove, or clear scheduled automatic Pause/Resume task entries.",
                schema(Json.obj(
                        "action", prop("string", "One of: list, add, remove, clear"),
                        "time", prop("string", "Schedule time (e.g. '23:00' or '2026-12-06 23:00', for add)"),
                        "repeat", prop("string", "Repeat mode: 'Once' or 'Daily' (default 'Once', for add)"),
                        "task", prop("string", "Task action: 'Pause' or 'Resume' (default 'Pause', for add)"),
                        "index", prop("integer", "0-based schedule index (for remove)")
                ), "action")
        ));

        tools.add(tool(
                "manage_rest_api",
                "Check status or start/stop Open Suite's built-in REST API service.",
                schema(Json.obj(
                        "action", prop("string", "One of: status, start, stop"),
                        "url", prop("string", "Optional bind URL when starting (default http://127.0.0.1:1337)")
                ), "action")
        ));

        // ---- 13. Race Condition, Locator Search & Watches, Crypto/JWT, DNS Cache & Payload Lists ----
        tools.add(tool(
                "run_race_test",
                "Run a synchronized parallel race-condition test using Open Suite's RaceRunner (Single-Packet HTTP/2, Last-Byte Sync, or Start-Together) and return grouped response analysis.",
                schema(Json.obj(
                        "action", prop("string", "One of: run (default), list_strategies"),
                        "url", prop("string", "Target URL (required if entry_number not provided)"),
                        "raw_request", prop("string", "Raw HTTP request to race (required if entry_number not provided)"),
                        "entry_number", prop("integer", "Optional history entry number to clone and race"),
                        "count", prop("integer", "Number of parallel requests per round (2-30, default 10)"),
                        "rounds", prop("integer", "Number of rounds to run (1-5, default 1)"),
                        "strategy", prop("string", "Release strategy id (use action=list_strategies to see ids; default auto-picks first available)"),
                        "http_mode", prop("string", "HTTP_1, HTTP_2, or AUTO (default AUTO)"),
                        "timeout_ms", prop("integer", "Per-round timeout in milliseconds (default 15000)")
                ))
        ));

        tools.add(tool(
                "locator_search",
                "Run Open Suite's LocatorSearch across recorded HTTP history (supports TEXT, COMMENTS, SCRIPTS, REFERENCES, PARAMETERS with part filters).",
                schema(Json.obj(
                        "type", prop("string", "One of: TEXT (default), COMMENTS, SCRIPTS, REFERENCES, PARAMETERS"),
                        "query", prop("string", "Search text or regex pattern"),
                        "regex", prop("boolean", "Treat query as regex (default false)"),
                        "match_case", prop("boolean", "Case-sensitive match (default false)"),
                        "invert", prop("boolean", "Return entries that do NOT match (default false)"),
                        "in_scope_only", prop("boolean", "Search only in-scope entries (default false)"),
                        "request_headers", prop("boolean", "Search request headers (default true)"),
                        "request_body", prop("boolean", "Search request body (default true)"),
                        "response_headers", prop("boolean", "Search response headers (default true)"),
                        "response_body", prop("boolean", "Search response body (default true)"),
                        "limit", prop("integer", "Max hits to return (default 50, max 200)")
                ))
        ));

        tools.add(tool(
                "manage_watches",
                "Manage live traffic Locator Watches that continuously monitor incoming proxy traffic for matching patterns.",
                schema(Json.obj(
                        "action", prop("string", "One of: list, add, toggle, hits, clear_hits, remove"),
                        "name", prop("string", "Unique watch name (required for add/toggle/hits/clear_hits/remove)"),
                        "type", prop("string", "Watch search type: TEXT (default), COMMENTS, SCRIPTS, REFERENCES, PARAMETERS"),
                        "query", prop("string", "Pattern to watch for (for add)"),
                        "regex", prop("boolean", "Treat query as regex (default false)"),
                        "match_case", prop("boolean", "Case-sensitive match (default false)"),
                        "enabled", prop("boolean", "Enable/disable watch (for toggle)"),
                        "mark_read", prop("boolean", "Mark hits as read when fetching hits (default true)"),
                        "limit", prop("integer", "Max hits to return (default 50)")
                ), "action")
        ));

        tools.add(tool(
                "crypto_jwt",
                "Decoder crypto & JWT operations: HMAC (SHA256/384/512), AES-GCM / AES-CBC encrypt & decrypt, and JWT sign & verify.",
                schema(Json.obj(
                        "action", prop("string", "One of: hmac, aes_encrypt, aes_decrypt, jwt_sign, jwt_verify"),
                        "algorithm", prop("string", "For hmac/jwt_sign: HS256 (default), HS384, HS512"),
                        "mode", prop("string", "For AES: GCM (default) or CBC"),
                        "key", prop("string", "Secret key string (for hmac/jwt) or Base64-encoded AES key (16/24/32 bytes)"),
                        "iv", prop("string", "Base64-encoded IV/nonce (optional for aes_encrypt; required for aes_decrypt)"),
                        "input", prop("string", "Input plaintext, ciphertext (Base64 for aes_decrypt), JWT token (for jwt_verify), or JSON payload (for jwt_sign)"),
                        "header", prop("string", "Optional custom JWT header JSON (for jwt_sign)"),
                        "format", prop("string", "HMAC output format: hex (default), base64, base64url")
                ), "action")
        ));

        tools.add(tool(
                "manage_dns_cache",
                "Inspect or clear Open Suite's internal DNS cache (NetworkConfig).",
                schema(Json.obj(
                        "action", prop("string", "One of: status, clear")
                ), "action")
        ));

        tools.add(tool(
                "get_payload_lists",
                "Browse or retrieve items from Open Suite's built-in Intruder & SecLists predefined payload lists.",
                schema(Json.obj(
                        "action", prop("string", "One of: list, get"),
                        "id", prop("string", "Payload list id from action=list (required for action=get)"),
                        "limit", prop("integer", "Max items to return (default 100, max 1000)"),
                        "offset", prop("integer", "Starting offset (default 0)")
                ), "action")
        ));

        tools.add(tool(
                "manage_scan_checks",
                "Control Open Suite's Custom Scan Checks engine (check live status, toggle live mode, inspect check stats, run a check across history, or remove its findings).",
                schema(Json.obj(
                        "action", prop("string", "One of: status, set_live, run_on_history, remove_findings"),
                        "name", prop("string", "Custom scan check name (optional for status; required for run_on_history and remove_findings)"),
                        "live", prop("boolean", "Enable/disable live custom scan checks (for action=set_live)")
                ), "action")
        ));

        return tools;
    }

    public Object callTool(String name, Map<String, Object> args) throws Exception {
        if (args == null) args = Map.of();
        return switch (name) {
            case "get_suite_info" -> getSuiteInfo();
            case "get_alerts" -> getAlerts(args);
            case "manage_settings" -> manageSettings(args);
            case "get_proxy_history" -> getProxyHistory(args);
            case "get_http_message" -> getHttpMessage(args);
            case "search_http_history" -> searchHttpHistory(args);
            case "annotate_entry" -> annotateEntry(args);
            case "get_websocket_history" -> getWebSocketHistory(args);
            case "get_site_map" -> getSiteMap(args);
            case "get_scope" -> getScope();
            case "update_scope" -> updateScope(args);
            case "analyze_target" -> analyzeTarget(args);
            case "find_content" -> findContent(args);
            case "send_http_request" -> sendHttpRequest(args);
            case "run_intruder_batch" -> runIntruderBatch(args);
            case "send_to_tool" -> sendToTool(args);
            case "get_scan_tasks" -> getScanTasks();
            case "start_scan" -> startScan(args);
            case "control_scan_tasks" -> controlScanTasks(args);
            case "get_issues" -> getIssues(args);
            case "create_issue" -> createIssue(args);
            case "update_issue" -> updateIssue(args);
            case "collaborator_control" -> collaboratorControl(args);
            case "collaborator_interactions" -> collaboratorInteractions(args);
            case "get_organizer_items" -> getOrganizerItems(args);
            case "manage_organizer" -> manageOrganizer(args);
            case "manage_cookie_jar" -> manageCookieJar(args);
            case "manage_macros" -> manageMacros(args);
            case "decode_encode" -> decodeEncode(args);
            case "compare_messages" -> compareMessages(args);
            case "analyze_tokens" -> analyzeTokens(args);
            case "generate_poc" -> generatePoc(args);
            case "export_data" -> exportData(args);
            case "extract_links" -> extractLinks(args);
            case "content_discovery" -> runContentDiscovery(args);
            case "manage_tls_passthrough" -> manageTlsPassthrough(args);
            case "compare_site_maps" -> compareSiteMaps(args);
            case "manage_session_rules" -> manageSessionRules(args);
            case "run_custom_action" -> runCustomAction(args);
            case "get_memory_usage" -> getMemoryUsage();
            case "proxy_intercept" -> proxyIntercept(args);
            case "manage_match_replace" -> manageMatchReplace(args);
            case "manage_proxy_listeners" -> manageProxyListeners(args);
            case "manage_proxy_options" -> manageProxyOptions(args);
            case "convert_body_encoding" -> convertBodyEncoding(args);
            case "manage_history" -> manageHistory(args);
            case "manage_drop_streaming_scope" -> manageDropStreamingScope(args);
            case "get_saved_configs" -> getSavedConfigs();
            case "manage_task_schedule" -> manageTaskSchedule(args);
            case "manage_rest_api" -> manageRestApi(args);
            case "run_race_test" -> runRaceTest(args);
            case "locator_search" -> locatorSearch(args);
            case "manage_watches" -> manageWatches(args);
            case "crypto_jwt" -> cryptoJwt(args);
            case "manage_dns_cache" -> manageDnsCache(args);
            case "get_payload_lists" -> getPayloadLists(args);
            case "manage_scan_checks" -> manageScanChecks(args);
            default -> throw new IllegalArgumentException("Unknown tool: " + name);
        };
    }

    // ---- 1. Suite & System ----

    private Map<String, Object> getSuiteInfo() {
        Collaborator collab = ctx.collaborator();
        return Json.obj(
                "suite", "Open Suite",
                "proxy_port", ctx.proxyPort(),
                "project_file", ctx.projectFile() == null ? "(temporary project)" : ctx.projectFile().getAbsolutePath(),
                "history_count", ctx.store().size(),
                "websocket_count", ctx.wsStore().size(),
                "issues_count", ctx.issues().size(),
                "tasks_count", ctx.tasks().size(),
                "organizer_count", ctx.organizer().all().size(),
                "cookies_count", ctx.sessions().jar().size(),
                "macros_count", ctx.sessions().macros().size(),
                "alerts_count", ctx.alerts().size(),
                "collaborator_running", collab != null && collab.isRunning(),
                "collaborator_status", collab != null ? collab.status() : "unavailable",
                "can_scan", ctx.canScan(),
                "scope_empty", ctx.scope().isEmpty(),
                "available_sinks", ctx.sinkNames()
        );
    }

    private Map<String, Object> getAlerts(Map<String, Object> args) {
        String action = lower(str(args, "action", "list"));
        return switch (action) {
            case "add" -> {
                String tool = str(args, "tool", "mcp");
                String msg = reqStr(args, "message");
                ctx.alert(tool, msg);
                yield Json.obj("added", true, "tool", tool, "message", msg);
            }
            case "clear" -> {
                ctx.clearAlerts();
                yield Json.obj("cleared", true);
            }
            default -> {
                int limit = clamp(intVal(args, "limit", 50), 1, 500);
                List<Alert> all = ctx.alerts();
                List<Map<String, Object>> out = new ArrayList<>();
                for (int i = all.size() - 1; i >= 0 && out.size() < limit; i--) {
                    Alert a = all.get(i);
                    out.add(Json.obj(
                            "time", a.time != null ? a.time.toInstant().toString() : "",
                            "tool", a.tool,
                            "message", a.message,
                            "repeats", a.repeats
                    ));
                }
                yield Json.obj("total", all.size(), "returned", out.size(), "alerts", out);
            }
        };
    }

    private Map<String, Object> manageSettings(Map<String, Object> args) {
        String action = lower(reqStr(args, "action"));
        return switch (action) {
            case "get" -> {
                String key = reqStr(args, "key");
                String def = str(args, "default_value", "");
                yield Json.obj("key", key, "value", ctx.settings().get(key, def));
            }
            case "set" -> {
                String key = reqStr(args, "key");
                String value = str(args, "value", "");
                ctx.settings().set(key, value);
                yield Json.obj("updated", true, "key", key, "value", value);
            }
            case "list_upstream_proxies" -> {
                List<Map<String, Object>> rules = new ArrayList<>();
                for (UpstreamProxy p : ctx.upstreamProxies().rules()) {
                    rules.add(Json.obj(
                            "enabled", p.enabled,
                            "type", p.type != null ? p.type.name() : "",
                            "host_pattern", p.hostPattern,
                            "host", p.host,
                            "port", p.port
                    ));
                }
                yield Json.obj("count", rules.size(), "rules", rules);
            }
            default -> throw new IllegalArgumentException("Unknown action: " + action);
        };
    }

    // ---- 2. Proxy & History ----

    private Map<String, Object> getProxyHistory(Map<String, Object> args) {
        String hostFilter = lower(str(args, "host", ""));
        String methodFilter = str(args, "method", "").toUpperCase(Locale.ROOT);
        Integer statusFilter = optInt(args, "status_code");
        String search = lower(str(args, "search", ""));
        boolean inScopeOnly = bool(args, "in_scope_only", false);
        int limit = clamp(intVal(args, "limit", 50), 1, 500);
        int offset = Math.max(0, intVal(args, "offset", 0));

        List<LogEntry> all = ctx.store().all();
        List<Map<String, Object>> matched = new ArrayList<>();
        int totalMatched = 0;

        for (int i = all.size() - 1; i >= 0; i--) {
            LogEntry e = all.get(i);
            if (inScopeOnly && !ctx.scope().isInScope(e)) continue;
            HttpService svc = e.service();
            HttpMessage req = e.request();
            HttpMessage resp = e.response();

            if (!hostFilter.isEmpty() && (svc == null || !svc.host().toLowerCase(Locale.ROOT).contains(hostFilter))) continue;
            if (!methodFilter.isEmpty() && (req == null || !methodFilter.equalsIgnoreCase(req.method()))) continue;
            if (statusFilter != null && (resp == null || resp.statusCode() != statusFilter)) continue;
            if (!search.isEmpty()) {
                String url = buildFullUrl(svc, req).toLowerCase(Locale.ROOT);
                String reqH = req != null ? req.headerText().toLowerCase(Locale.ROOT) : "";
                String respH = resp != null ? resp.headerText().toLowerCase(Locale.ROOT) : "";
                if (!url.contains(search) && !reqH.contains(search) && !respH.contains(search)) continue;
            }

            if (totalMatched >= offset && matched.size() < limit) {
                matched.add(summarizeEntry(e));
            }
            totalMatched++;
        }

        return Json.obj(
                "total_in_store", all.size(),
                "total_matched", totalMatched,
                "returned", matched.size(),
                "offset", offset,
                "entries", matched
        );
    }

    private Map<String, Object> getHttpMessage(Map<String, Object> args) {
        int num = reqInt(args, "entry_number");
        int maxBody = clamp(intVal(args, "max_body_bytes", 32768), 0, 1_048_576);

        LogEntry entry = findEntryByNumber(num);
        if (entry == null) throw new IllegalArgumentException("No history entry found with number " + num);

        HttpService svc = entry.service();
        HttpMessage req = entry.request();
        HttpMessage resp = entry.response();

        List<Map<String, Object>> params = new ArrayList<>();
        if (req != null) {
            for (Param p : req.parameters()) {
                params.add(Json.obj("name", p.name(), "value", p.value(), "type", p.typeLabel()));
            }
        }

        return Json.obj(
                "number", entry.number(),
                "tool", entry.tool(),
                "url", buildFullUrl(svc, req),
                "host", svc != null ? svc.host() : "",
                "port", svc != null ? svc.port() : 0,
                "secure", svc != null && svc.secure(),
                "time", entry.time() != null ? entry.time().toInstant().toString() : "",
                "duration_ms", entry.durationMillis(),
                "remote_ip", entry.remoteIp(),
                "notes", entry.notes(),
                "highlight", entry.highlight(),
                "error", entry.error(),
                "parameters", params,
                "request", formatMessage(req, maxBody),
                "response", formatMessage(resp, maxBody)
        );
    }

    private Map<String, Object> searchHttpHistory(Map<String, Object> args) {
        String query = reqStr(args, "query");
        boolean useRegex = bool(args, "regex", false);
        boolean inScopeOnly = bool(args, "in_scope_only", false);
        int limit = clamp(intVal(args, "limit", 30), 1, 200);

        Pattern pattern = Pattern.compile(useRegex ? query : Pattern.quote(query), Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
        List<LogEntry> all = ctx.store().all();
        List<Map<String, Object>> results = new ArrayList<>();

        for (int i = all.size() - 1; i >= 0 && results.size() < limit; i--) {
            LogEntry e = all.get(i);
            if (inScopeOnly && !ctx.scope().isInScope(e)) continue;
            HttpMessage req = e.request();
            HttpMessage resp = e.response();
            boolean inReq = req != null && pattern.matcher(new String(req.raw(), StandardCharsets.ISO_8859_1)).find();
            boolean inResp = resp != null && pattern.matcher(new String(resp.raw(), StandardCharsets.ISO_8859_1)).find();
            if (inReq || inResp) {
                Map<String, Object> item = summarizeEntry(e);
                item.put("matched_in_request", inReq);
                item.put("matched_in_response", inResp);
                results.add(item);
            }
        }

        return Json.obj("query", query, "returned", results.size(), "matches", results);
    }

    private Map<String, Object> annotateEntry(Map<String, Object> args) {
        int num = reqInt(args, "entry_number");
        LogEntry e = findEntryByNumber(num);
        if (e == null) throw new IllegalArgumentException("No history entry found with number " + num);
        if (args.containsKey("notes")) e.setNotes(str(args, "notes", ""));
        if (args.containsKey("highlight")) e.setHighlight(str(args, "highlight", ""));
        ctx.store().updated(e);
        return Json.obj("updated", true, "entry_number", num, "notes", e.notes(), "highlight", e.highlight());
    }

    private Map<String, Object> getWebSocketHistory(Map<String, Object> args) {
        String hostFilter = lower(str(args, "host", ""));
        String dirFilter = str(args, "direction", "").toUpperCase(Locale.ROOT);
        int limit = clamp(intVal(args, "limit", 50), 1, 300);

        List<WebSocketMessage> all = ctx.wsStore().all();
        List<Map<String, Object>> out = new ArrayList<>();
        for (int i = all.size() - 1; i >= 0 && out.size() < limit; i--) {
            WebSocketMessage m = all.get(i);
            if (!hostFilter.isEmpty() && (m.host == null || !m.host.toLowerCase(Locale.ROOT).contains(hostFilter))) continue;
            if (!dirFilter.isEmpty() && !dirFilter.equals(m.direction.name())) continue;
            out.add(Json.obj(
                    "connection_id", m.connectionId,
                    "host", m.host,
                    "direction", m.direction.name(),
                    "op", m.op.name(),
                    "length", m.length(),
                    "time", m.time,
                    "text", truncate(m.text(), 8192)
            ));
        }
        return Json.obj("total", all.size(), "returned", out.size(), "messages", out);
    }

    // ---- 3. Target, Site Map & Engagement ----

    private Map<String, Object> getSiteMap(Map<String, Object> args) {
        String hostFilter = lower(str(args, "host", ""));
        boolean inScopeOnly = bool(args, "in_scope_only", false);
        int maxPaths = clamp(intVal(args, "max_paths_per_host", 50), 1, 500);

        Map<String, Map<String, Set<String>>> siteMap = new LinkedHashMap<>();
        for (LogEntry e : ctx.store().all()) {
            if (e.offSiteMap()) continue;
            if (inScopeOnly && !ctx.scope().isInScope(e)) continue;
            HttpService svc = e.service();
            HttpMessage req = e.request();
            if (svc == null || req == null) continue;
            if (!hostFilter.isEmpty() && !svc.host().toLowerCase(Locale.ROOT).contains(hostFilter)) continue;

            String origin = svc.url();
            String path = req.path();
            if (path == null || path.isEmpty()) path = "/";
            siteMap.computeIfAbsent(origin, k -> new LinkedHashMap<>())
                    .computeIfAbsent(path, k -> new LinkedHashSet<>())
                    .add(req.method());
        }

        List<Map<String, Object>> hosts = new ArrayList<>();
        for (Map.Entry<String, Map<String, Set<String>>> h : siteMap.entrySet()) {
            List<Map<String, Object>> paths = new ArrayList<>();
            int totalPaths = h.getValue().size();
            for (Map.Entry<String, Set<String>> p : h.getValue().entrySet()) {
                if (paths.size() >= maxPaths) break;
                paths.add(Json.obj("path", p.getKey(), "methods", new ArrayList<>(p.getValue())));
            }
            hosts.add(Json.obj("origin", h.getKey(), "total_paths", totalPaths, "paths", paths));
        }

        return Json.obj("host_count", hosts.size(), "hosts", hosts);
    }

    private Map<String, Object> getScope() {
        Scope scope = ctx.scope();
        List<Map<String, Object>> inc = new ArrayList<>();
        for (Scope.Rule r : scope.include()) inc.add(formatRule(r));
        List<Map<String, Object>> exc = new ArrayList<>();
        for (Scope.Rule r : scope.exclude()) exc.add(formatRule(r));
        return Json.obj("empty", scope.isEmpty(), "include", inc, "exclude", exc);
    }

    private Map<String, Object> updateScope(Map<String, Object> args) {
        String action = lower(reqStr(args, "action"));
        String url = reqStr(args, "url");
        HttpService svc = HttpService.parse(url);
        if (svc == null) throw new IllegalArgumentException("Invalid URL: " + url);
        String path = extractPathAndQuery(url);

        switch (action) {
            case "include_url" -> ctx.scope().includeUrl(svc, path, false);
            case "include_site" -> ctx.scope().includeSite(svc);
            case "exclude_url" -> ctx.scope().excludeUrl(svc, path, false);
            case "remove_url" -> ctx.scope().removeUrl(svc, path, false);
            default -> throw new IllegalArgumentException("Unknown action: " + action);
        }
        ctx.scopeChanged();
        return Json.obj("updated", true, "action", action, "url", url);
    }

    private Map<String, Object> analyzeTarget(Map<String, Object> args) {
        String hostFilter = lower(str(args, "host", ""));
        boolean inScopeOnly = bool(args, "in_scope_only", false);
        int limit = clamp(intVal(args, "limit", 100), 1, 500);

        List<LogEntry> filtered = filterEntries(hostFilter, inScopeOnly);
        TargetAnalysis ta = TargetAnalysis.of(filtered);

        List<Map<String, Object>> dynUrls = new ArrayList<>();
        for (TargetAnalysis.Url u : ta.dynamicUrls()) {
            if (dynUrls.size() >= limit) break;
            dynUrls.add(Json.obj("method", u.method, "url", u.url, "parameters", new ArrayList<>(u.parameters)));
        }
        List<Map<String, Object>> staticUrls = new ArrayList<>();
        for (TargetAnalysis.Url u : ta.staticUrls()) {
            if (staticUrls.size() >= limit) break;
            staticUrls.add(Json.obj("method", u.method, "url", u.url));
        }
        List<Map<String, Object>> params = new ArrayList<>();
        for (TargetAnalysis.Parameter p : ta.parameters()) {
            if (params.size() >= limit) break;
            params.add(Json.obj("name", p.name, "types", new ArrayList<>(p.types), "url_count", p.urls.size()));
        }

        return Json.obj(
                "entries_analyzed", filtered.size(),
                "total_urls", ta.urlCount(),
                "dynamic_url_count", ta.dynamicUrls().size(),
                "static_url_count", ta.staticUrls().size(),
                "unique_parameters", ta.parameters().size(),
                "parameter_instances", ta.parameterInstances(),
                "dynamic_urls", dynUrls,
                "static_urls", staticUrls,
                "parameters", params
        );
    }

    private Map<String, Object> findContent(Map<String, Object> args) {
        String mode = lower(reqStr(args, "mode"));
        String hostFilter = lower(str(args, "host", ""));
        Integer entryNum = optInt(args, "entry_number");
        int limit = clamp(intVal(args, "limit", 100), 1, 500);

        List<LogEntry> entries;
        if (entryNum != null) {
            LogEntry e = findEntryByNumber(entryNum);
            if (e == null) throw new IllegalArgumentException("No history entry #" + entryNum);
            entries = List.of(e);
        } else {
            entries = filterEntries(hostFilter, false);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        switch (mode) {
            case "comments" -> {
                for (int i = entries.size() - 1; i >= 0 && results.size() < limit; i--) {
                    LogEntry e = entries.get(i);
                    if (e.response() == null) continue;
                    List<String> cmts = ContentFinder.comments(e.response());
                    if (!cmts.isEmpty()) {
                        results.add(Json.obj(
                                "entry_number", e.number(),
                                "url", buildFullUrl(e.service(), e.request()),
                                "comments", cmts.size() > 20 ? cmts.subList(0, 20) : cmts
                        ));
                    }
                }
            }
            case "scripts" -> {
                for (int i = entries.size() - 1; i >= 0 && results.size() < limit; i--) {
                    LogEntry e = entries.get(i);
                    if (e.response() == null) continue;
                    List<ContentFinder.Script> scripts = ContentFinder.scripts(e.response());
                    if (!scripts.isEmpty()) {
                        List<Map<String, Object>> sList = new ArrayList<>();
                        for (ContentFinder.Script s : scripts) {
                            if (sList.size() >= 25) break;
                            sList.add(Json.obj("external", s.external(), "src", s.src(), "summary", truncate(s.summary(), 200)));
                        }
                        results.add(Json.obj(
                                "entry_number", e.number(),
                                "url", buildFullUrl(e.service(), e.request()),
                                "script_count", scripts.size(),
                                "scripts", sList
                        ));
                    }
                }
            }
            case "references" -> {
                String targetUrl = reqStr(args, "target_url");
                HttpService targetSvc = HttpService.parse(targetUrl);
                String targetHost = targetSvc != null ? targetSvc.host() : "";
                String targetPath = targetSvc != null ? extractPathAndQuery(targetUrl) : targetUrl;
                for (int i = entries.size() - 1; i >= 0 && results.size() < limit; i--) {
                    LogEntry e = entries.get(i);
                    if (e.response() == null) continue;
                    boolean sameHost = e.service() != null && e.service().host().equalsIgnoreCase(targetHost);
                    if (ContentFinder.refersTo(e.response(), sameHost, targetHost, targetPath)) {
                        results.add(summarizeEntry(e));
                    }
                }
            }
            default -> throw new IllegalArgumentException("Unknown mode: " + mode + " (use comments, scripts, or references)");
        }

        return Json.obj("mode", mode, "returned", results.size(), "results", results);
    }

    // ---- 4. Repeater & Intruder ----

    private Map<String, Object> sendHttpRequest(Map<String, Object> args) {
        String url = reqStr(args, "url");
        HttpService svc = HttpService.parse(url);
        if (svc == null) throw new IllegalArgumentException("Invalid URL: " + url);

        String rawReq = str(args, "raw_request", "");
        HttpMessage reqMsg;
        if (!rawReq.isEmpty()) {
            reqMsg = new HttpMessage(HttpClient.normaliseLineEndings(rawReq.getBytes(StandardCharsets.ISO_8859_1)));
        } else {
            String method = str(args, "method", "GET").toUpperCase(Locale.ROOT);
            String path = extractPathAndQuery(url);
            String body = str(args, "body", "");
            StringBuilder sb = new StringBuilder();
            sb.append(method).append(' ').append(path).append(" HTTP/1.1\r\n");
            boolean hasHost = false;
            Object headersObj = args.get("headers");
            if (headersObj instanceof Map<?, ?> hdrs) {
                for (Map.Entry<?, ?> h : hdrs.entrySet()) {
                    String k = String.valueOf(h.getKey());
                    if ("host".equalsIgnoreCase(k)) hasHost = true;
                    sb.append(k).append(": ").append(h.getValue()).append("\r\n");
                }
            }
            if (!hasHost) {
                String hostHeader = svc.defaultPort() ? svc.host() : svc.host() + ":" + svc.port();
                sb.append("Host: ").append(hostHeader).append("\r\n");
            }
            if (!body.isEmpty()) {
                byte[] bodyBytes = body.getBytes(StandardCharsets.UTF_8);
                sb.append("Content-Length: ").append(bodyBytes.length).append("\r\n");
                sb.append("\r\n").append(body);
            } else {
                sb.append("\r\n");
            }
            reqMsg = new HttpMessage(sb.toString().getBytes(StandardCharsets.UTF_8));
        }

        HttpClient.Options opt = new HttpClient.Options();
        opt.followRedirects = bool(args, "follow_redirects", false);
        opt.updateContentLength = bool(args, "update_content_length", true);
        opt.unpackGzip = true;
        String modeStr = str(args, "http_mode", "HTTP_1").toUpperCase(Locale.ROOT);
        try {
            opt.mode = HttpMode.valueOf(modeStr);
        } catch (IllegalArgumentException ignored) {
            opt.mode = HttpMode.HTTP_1;
        }
        if (bool(args, "use_session_jar", false)) {
            opt.session = ctx.sessions();
            opt.sessionTool = "repeater";
        }

        boolean record = bool(args, "record", true);
        LogEntry entry = record ? ctx.record("mcp", svc, reqMsg) : null;

        HttpClient.Result res = httpClient.send(svc, reqMsg, opt);
        if (entry != null) {
            if (res.response != null) entry.setResponse(res.response);
            entry.setDurationMillis(res.millis);
            entry.setRemoteIp(res.remoteIp);
            if (!res.error.isEmpty()) entry.setError(res.error);
            ctx.store().updated(entry);
            ctx.siteMapChanged(entry);
        }

        return Json.obj(
                "ok", res.ok(),
                "error", res.error,
                "duration_ms", res.millis,
                "remote_ip", res.remoteIp,
                "redirects_followed", res.redirectsFollowed,
                "recorded_entry_number", entry != null ? entry.number() : null,
                "response", formatMessage(res.response, 65536)
        );
    }

    private Map<String, Object> runIntruderBatch(Map<String, Object> args) {
        String url = reqStr(args, "url");
        String template = reqStr(args, "raw_request");
        String marker = str(args, "marker", "§PAYLOAD§");
        String grep = str(args, "grep", "");
        boolean followRedirects = bool(args, "follow_redirects", false);
        boolean record = bool(args, "record", false);

        HttpService svc = HttpService.parse(url);
        if (svc == null) throw new IllegalArgumentException("Invalid URL: " + url);

        List<String> payloads = strList(args, "payloads");
        if (payloads.isEmpty()) throw new IllegalArgumentException("payloads list cannot be empty");
        if (payloads.size() > 100) payloads = payloads.subList(0, 100);

        List<Map<String, Object>> results = new ArrayList<>();
        for (int i = 0; i < payloads.size(); i++) {
            String payload = payloads.get(i);
            String rendered = template.replace(marker, payload);
            HttpMessage reqMsg = new HttpMessage(HttpClient.normaliseLineEndings(rendered.getBytes(StandardCharsets.ISO_8859_1)));

            HttpClient.Options opt = new HttpClient.Options();
            opt.followRedirects = followRedirects;
            opt.updateContentLength = true;
            opt.unpackGzip = true;

            LogEntry entry = record ? ctx.record("intruder", svc, reqMsg) : null;
            HttpClient.Result res = httpClient.send(svc, reqMsg, opt);
            if (entry != null) {
                if (res.response != null) entry.setResponse(res.response);
                entry.setDurationMillis(res.millis);
                entry.setRemoteIp(res.remoteIp);
                if (!res.error.isEmpty()) entry.setError(res.error);
                ctx.store().updated(entry);
            }

            boolean grepMatch = false;
            if (!grep.isEmpty() && res.response != null) {
                grepMatch = new String(res.response.raw(), StandardCharsets.ISO_8859_1).contains(grep);
            }
            results.add(Json.obj(
                    "index", i,
                    "payload", payload,
                    "ok", res.ok(),
                    "error", res.error,
                    "status_code", res.response != null ? res.response.statusCode() : 0,
                    "response_length", res.response != null ? res.response.length() : 0,
                    "duration_ms", res.millis,
                    "grep_match", grepMatch,
                    "entry_number", entry != null ? entry.number() : null
            ));
        }

        return Json.obj("count", results.size(), "url", url, "results", results);
    }

    private Map<String, Object> sendToTool(Map<String, Object> args) {
        String tool = reqStr(args, "tool");
        String matchedSink = null;
        for (String s : ctx.sinkNames()) {
            if (s.equalsIgnoreCase(tool)) { matchedSink = s; break; }
        }
        if (matchedSink == null) {
            throw new IllegalArgumentException("Unknown sink '" + tool + "'. Available sinks: " + ctx.sinkNames());
        }
        String caption = str(args, "caption", "from mcp");

        Integer entryNum = optInt(args, "entry_number");
        HttpService svc;
        HttpMessage req;
        HttpMessage resp = null;

        if (entryNum != null) {
            LogEntry e = findEntryByNumber(entryNum);
            if (e == null) throw new IllegalArgumentException("No history entry #" + entryNum);
            svc = e.service();
            req = e.request();
            resp = e.response();
        } else {
            String url = reqStr(args, "url");
            String rawReq = reqStr(args, "raw_request");
            svc = HttpService.parse(url);
            if (svc == null) throw new IllegalArgumentException("Invalid URL: " + url);
            req = new HttpMessage(HttpClient.normaliseLineEndings(rawReq.getBytes(StandardCharsets.ISO_8859_1)));
        }

        ctx.sendTo(matchedSink, svc, req, resp, caption);
        return Json.obj("sent", true, "tool", matchedSink, "url", buildFullUrl(svc, req), "caption", caption);
    }

    // ---- 5. Scanner, Tasks & Issues ----

    private Map<String, Object> getScanTasks() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (ScanTask t : ctx.tasks()) {
            out.add(Json.obj(
                    "number", t.number,
                    "type", t.type().name(),
                    "title", t.title(),
                    "state", t.state().name(),
                    "requests", t.requests(),
                    "items_done", t.itemsDone(),
                    "items_total", t.itemsTotal(),
                    "progress", t.progress(),
                    "high", t.high(),
                    "medium", t.medium(),
                    "low", t.low(),
                    "info", t.info()
            ));
        }
        return Json.obj("count", out.size(), "tasks", out);
    }

    private Map<String, Object> startScan(Map<String, Object> args) {
        if (!ctx.canScan()) throw new IllegalStateException("Scan engine is not available yet.");
        String url = reqStr(args, "url");
        boolean audit = bool(args, "audit", true);
        ctx.launchScan(url, audit);
        return Json.obj("launched", true, "url", url, "audit", audit);
    }

    private Map<String, Object> controlScanTasks(Map<String, Object> args) {
        String action = lower(reqStr(args, "action"));
        return switch (action) {
            case "pause_all" -> Json.obj("action", "pause_all", "changed", ctx.pauseAllTasks());
            case "resume_all" -> Json.obj("action", "resume_all", "changed", ctx.resumeAllTasks());
            default -> throw new IllegalArgumentException("Unknown action: " + action);
        };
    }

    private Map<String, Object> getIssues(Map<String, Object> args) {
        String sevFilter = lower(str(args, "severity", ""));
        String hostFilter = lower(str(args, "host", ""));
        boolean includeFp = bool(args, "include_false_positives", false);
        int limit = clamp(intVal(args, "limit", 100), 1, 500);

        List<Map<String, Object>> out = new ArrayList<>();
        for (Issue i : ctx.issues()) {
            if (!includeFp && i.falsePositive()) continue;
            if (!sevFilter.isEmpty() && !i.severity().label().equalsIgnoreCase(sevFilter)) continue;
            if (!hostFilter.isEmpty() && !i.host().toLowerCase(Locale.ROOT).contains(hostFilter)) continue;
            if (out.size() >= limit) break;

            out.add(Json.obj(
                    "title", i.title(),
                    "severity", i.severity().label(),
                    "confidence", i.confidence().label(),
                    "false_positive", i.falsePositive(),
                    "host", i.host(),
                    "origin", i.service() != null ? i.service().url() : "",
                    "path", i.path(),
                    "param", i.param(),
                    "cwe", i.cwe(),
                    "source", i.source(),
                    "evidence", i.evidence(),
                    "detail", i.detail(),
                    "remediation", i.remediation(),
                    "comment", i.comment()
            ));
        }

        return Json.obj("total_issues", ctx.issues().size(), "returned", out.size(), "issues", out);
    }

    private Map<String, Object> createIssue(Map<String, Object> args) {
        String title = reqStr(args, "title");
        String url = reqStr(args, "url");
        HttpService svc = HttpService.parse(url);
        if (svc == null) throw new IllegalArgumentException("Invalid URL: " + url);

        Issue.Builder b = Issue.builder(title)
                .severity(parseSeverity(str(args, "severity", "medium")))
                .confidence(parseConfidence(str(args, "confidence", "firm")))
                .service(svc)
                .path(extractPathAndQuery(url))
                .param(str(args, "param", ""))
                .detail(str(args, "detail", ""))
                .remediation(str(args, "remediation", ""))
                .evidence(str(args, "evidence", ""));

        Integer entryNum = optInt(args, "entry_number");
        if (entryNum != null) {
            LogEntry e = findEntryByNumber(entryNum);
            if (e != null) {
                if (e.request() != null) b.request(e.request());
                if (e.response() != null) b.response(e.response());
            }
        }

        Issue issue = b.build();
        issue.setSource("mcp");
        boolean added = ctx.addIssue(issue);
        return Json.obj("added", added, "title", issue.title(), "severity", issue.severity().label(), "url", url);
    }

    private Map<String, Object> updateIssue(Map<String, Object> args) {
        String action = lower(reqStr(args, "action"));
        String title = reqStr(args, "title");
        String hostFilter = lower(str(args, "host", ""));
        String pathFilter = str(args, "path", "");

        if ("delete".equals(action)) {
            int removed = ctx.removeIssuesWhere(i ->
                    i.title().equalsIgnoreCase(title)
                            && (hostFilter.isEmpty() || i.host().toLowerCase(Locale.ROOT).contains(hostFilter))
                            && (pathFilter.isEmpty() || (i.path() != null && i.path().contains(pathFilter))));
            return Json.obj("deleted", removed);
        } else if ("update".equals(action)) {
            int updated = 0;
            for (Issue i : ctx.issues()) {
                if (!i.title().equalsIgnoreCase(title)) continue;
                if (!hostFilter.isEmpty() && !i.host().toLowerCase(Locale.ROOT).contains(hostFilter)) continue;
                if (!pathFilter.isEmpty() && (i.path() == null || !i.path().contains(pathFilter))) continue;
                if (args.containsKey("false_positive")) i.setFalsePositive(bool(args, "false_positive", false));
                if (args.containsKey("comment")) i.setComment(str(args, "comment", ""));
                updated++;
            }
            if (updated > 0) ctx.issuesChanged();
            return Json.obj("updated", updated);
        }
        throw new IllegalArgumentException("Unknown action: " + action);
    }

    // ---- 6. Collaborator / OAST ----

    private Map<String, Object> collaboratorControl(Map<String, Object> args) {
        Collaborator c = ctx.collaborator();
        if (c == null) throw new IllegalStateException("Collaborator is not available.");
        String action = lower(reqStr(args, "action"));

        return switch (action) {
            case "status" -> Json.obj(
                    "running", c.isRunning(),
                    "status", c.status(),
                    "server_url", c.serverUrl(),
                    "correlation_id", c.correlationId(),
                    "interaction_count", c.interactions().size()
            );
            case "start" -> {
                String res = c.start();
                yield Json.obj("running", c.isRunning(), "status", c.status(), "result", res, "correlation_id", c.correlationId());
            }
            case "stop" -> {
                c.stop();
                yield Json.obj("running", c.isRunning(), "status", c.status());
            }
            case "generate_payload" -> {
                if (!c.isRunning()) c.start();
                yield Json.obj(
                        "running", c.isRunning(),
                        "payload_host", c.payloadHost(),
                        "payload_url", c.payloadUrl(),
                        "correlation_id", c.correlationId()
                );
            }
            case "poll" -> {
                c.pollNow();
                yield Json.obj("polled", true, "interaction_count", c.interactions().size());
            }
            case "clear" -> {
                c.clear();
                yield Json.obj("cleared", true);
            }
            default -> throw new IllegalArgumentException("Unknown collaborator action: " + action);
        };
    }

    private Map<String, Object> collaboratorInteractions(Map<String, Object> args) {
        Collaborator c = ctx.collaborator();
        if (c == null) throw new IllegalStateException("Collaborator is not available.");
        String nonce = str(args, "nonce", "");
        String protoFilter = lower(str(args, "protocol", ""));
        int limit = clamp(intVal(args, "limit", 50), 1, 500);

        List<Interaction> list = nonce.isEmpty() ? c.interactions() : c.interactionsFor(nonce);
        List<Map<String, Object>> out = new ArrayList<>();
        for (int i = list.size() - 1; i >= 0 && out.size() < limit; i--) {
            Interaction in = list.get(i);
            if (!protoFilter.isEmpty() && !lower(in.protocol()).contains(protoFilter)) continue;
            out.add(Json.obj(
                    "protocol", in.protocol(),
                    "full_id", in.fullId(),
                    "remote_address", in.remoteAddress(),
                    "timestamp", in.timestamp(),
                    "query_type", in.queryType(),
                    "raw_request", truncate(in.rawRequest(), 8192),
                    "raw_response", truncate(in.rawResponse(), 4096)
            ));
        }
        return Json.obj("total", list.size(), "returned", out.size(), "interactions", out);
    }

    // ---- 7. Organizer ----

    private Map<String, Object> getOrganizerItems(Map<String, Object> args) {
        String statusFilter = lower(str(args, "status", ""));
        String colFilter = lower(str(args, "collection", ""));
        int limit = clamp(intVal(args, "limit", 100), 1, 500);

        List<OrganizerItem> all = ctx.organizer().all();
        List<Map<String, Object>> out = new ArrayList<>();
        for (int i = 0; i < all.size() && out.size() < limit; i++) {
            OrganizerItem item = all.get(i);
            if (!statusFilter.isEmpty() && !lower(item.statusLabel()).equals(statusFilter)) continue;
            if (!colFilter.isEmpty() && !lower(item.collection()).contains(colFilter)) continue;
            out.add(Json.obj(
                    "index", i,
                    "caption", item.caption,
                    "collection", item.collection(),
                    "status", item.statusLabel(),
                    "source_tool", item.sourceTool,
                    "host", item.host(),
                    "path", item.path(),
                    "query", item.query(),
                    "notes", item.notes,
                    "response_ms", item.responseMillis,
                    "time", item.time
            ));
        }
        return Json.obj("total", all.size(), "returned", out.size(), "items", out);
    }

    private Map<String, Object> manageOrganizer(Map<String, Object> args) {
        String action = lower(reqStr(args, "action"));
        List<OrganizerItem> all = ctx.organizer().all();

        return switch (action) {
            case "add" -> {
                int entryNum = reqInt(args, "entry_number");
                LogEntry e = findEntryByNumber(entryNum);
                if (e == null) throw new IllegalArgumentException("No history entry #" + entryNum);
                String caption = str(args, "caption", buildFullUrl(e.service(), e.request()));
                OrganizerItem item = new OrganizerItem(e.service(), e.request(), e.response(), caption, "mcp");
                if (args.containsKey("collection")) item.collection = str(args, "collection", "");
                if (args.containsKey("status")) item.status = str(args, "status", "New");
                if (args.containsKey("notes")) item.notes = str(args, "notes", "");
                ctx.organizer().add(item);
                yield Json.obj("added", true, "total", ctx.organizer().all().size(), "caption", item.caption);
            }
            case "update" -> {
                int idx = reqInt(args, "index");
                if (idx < 0 || idx >= all.size()) throw new IllegalArgumentException("Invalid organizer index: " + idx);
                OrganizerItem item = all.get(idx);
                if (args.containsKey("caption")) item.caption = str(args, "caption", item.caption);
                if (args.containsKey("collection")) item.collection = str(args, "collection", item.collection);
                if (args.containsKey("status")) item.status = str(args, "status", item.status);
                if (args.containsKey("notes")) item.notes = str(args, "notes", item.notes);
                ctx.organizer().changed();
                yield Json.obj("updated", true, "index", idx, "status", item.statusLabel());
            }
            case "remove" -> {
                int idx = reqInt(args, "index");
                if (idx < 0 || idx >= all.size()) throw new IllegalArgumentException("Invalid organizer index: " + idx);
                ctx.organizer().remove(all.get(idx));
                yield Json.obj("removed", true, "total", ctx.organizer().all().size());
            }
            default -> throw new IllegalArgumentException("Unknown organizer action: " + action);
        };
    }

    // ---- 8. Session, Cookie Jar & Macros ----

    private Map<String, Object> manageCookieJar(Map<String, Object> args) {
        String action = lower(reqStr(args, "action"));
        var jar = ctx.sessions().jar();
        return switch (action) {
            case "list" -> {
                List<Map<String, Object>> out = new ArrayList<>();
                for (Cookie c : jar.all()) {
                    out.add(Json.obj(
                            "name", c.name,
                            "value", c.value,
                            "domain", c.domain,
                            "path", c.path,
                            "secure", c.secure,
                            "expires", c.expires
                    ));
                }
                yield Json.obj("count", out.size(), "cookies", out);
            }
            case "set" -> {
                Cookie c = new Cookie(
                        reqStr(args, "name"),
                        str(args, "value", ""),
                        reqStr(args, "domain"),
                        str(args, "path", "/"),
                        bool(args, "secure", false),
                        0L
                );
                jar.set(c);
                yield Json.obj("set", true, "name", c.name, "domain", c.domain);
            }
            case "remove" -> {
                String name = reqStr(args, "name");
                String domain = str(args, "domain", "");
                int removed = 0;
                for (Cookie c : new ArrayList<>(jar.all())) {
                    if (name.equals(c.name) && (domain.isEmpty() || domain.equalsIgnoreCase(c.domain))) {
                        jar.remove(c);
                        removed++;
                    }
                }
                yield Json.obj("removed", removed);
            }
            case "clear" -> {
                jar.clear();
                yield Json.obj("cleared", true);
            }
            default -> throw new IllegalArgumentException("Unknown cookie jar action: " + action);
        };
    }

    private Map<String, Object> manageMacros(Map<String, Object> args) {
        String action = lower(reqStr(args, "action"));
        return switch (action) {
            case "list" -> {
                List<Map<String, Object>> out = new ArrayList<>();
                for (Macro m : ctx.sessions().macros()) {
                    out.add(Json.obj("name", m.name, "steps", m.items.size(), "extractions", m.extractions.size()));
                }
                yield Json.obj("count", out.size(), "macros", out);
            }
            case "run" -> {
                String name = reqStr(args, "name");
                Macro m = ctx.sessions().macro(name);
                if (m == null) throw new IllegalArgumentException("Macro not found: " + name);
                Map<String, String> extracted = ctx.sessions().runMacro(m);
                yield Json.obj("ran", true, "name", m.name, "extracted", extracted);
            }
            default -> throw new IllegalArgumentException("Unknown macro action: " + action);
        };
    }

    // ---- 9. Decoder, Comparer & Sequencer ----

    private Map<String, Object> decodeEncode(Map<String, Object> args) throws Exception {
        String op = reqStr(args, "operation");
        String input = str(args, "input", "");
        String output = SuiteUtilities.transform(op, input);
        return Json.obj("operation", op, "output", output);
    }

    private Map<String, Object> compareMessages(Map<String, Object> args) {
        String a = str(args, "text_a", null);
        String b = str(args, "text_b", null);
        String part = lower(str(args, "part", "response"));

        if (a == null) {
            int entryA = reqInt(args, "entry_a");
            LogEntry ea = findEntryByNumber(entryA);
            if (ea == null) throw new IllegalArgumentException("No history entry #" + entryA);
            HttpMessage ma = "request".equals(part) ? ea.request() : ea.response();
            a = ma == null ? "" : new String(ma.raw(), StandardCharsets.UTF_8);
        }
        if (b == null) {
            int entryB = reqInt(args, "entry_b");
            LogEntry eb = findEntryByNumber(entryB);
            if (eb == null) throw new IllegalArgumentException("No history entry #" + entryB);
            HttpMessage mb = "request".equals(part) ? eb.request() : eb.response();
            b = mb == null ? "" : new String(mb.raw(), StandardCharsets.UTF_8);
        }
        return SuiteUtilities.diffLines(a, b, strList(args, "masks"), bool(args, "ignore_whitespace", false));
    }

    private Map<String, Object> analyzeTokens(Map<String, Object> args) {
        return SuiteUtilities.analyzeTokens(strList(args, "tokens"));
    }

    // ---- 10. PoC Generators & Reports / Export ----

    private Map<String, Object> generatePoc(Map<String, Object> args) {
        String type = lower(reqStr(args, "type"));
        return switch (type) {
            case "csrf" -> {
                int entryNum = reqInt(args, "entry_number");
                LogEntry e = findEntryByNumber(entryNum);
                if (e == null) throw new IllegalArgumentException("No history entry #" + entryNum);
                String html = CsrfPoc.generate(e.service(), e.request());
                yield Json.obj("type", "csrf", "entry_number", entryNum, "html", html);
            }
            case "clickjacking" -> {
                String url = str(args, "url", "");
                Integer entryNum = optInt(args, "entry_number");
                if (url.isEmpty() && entryNum != null) {
                    LogEntry e = findEntryByNumber(entryNum);
                    if (e == null) throw new IllegalArgumentException("No history entry #" + entryNum);
                    url = buildFullUrl(e.service(), e.request());
                }
                if (url.isEmpty()) throw new IllegalArgumentException("Provide either 'url' or 'entry_number'");
                int width = intVal(args, "width", 800);
                int height = intVal(args, "height", 600);
                int opacity = clamp(intVal(args, "opacity", 50), ClickjackPoc.MIN_OPACITY, ClickjackPoc.MAX_OPACITY);
                String decoy = str(args, "decoy_text", "Click here");
                String html = ClickjackPoc.generate(url, width, height, opacity, decoy);
                yield Json.obj("type", "clickjacking", "url", url, "html", html);
            }
            default -> throw new IllegalArgumentException("Unknown PoC type: " + type + " (use csrf or clickjacking)");
        };
    }

    private Map<String, Object> exportData(Map<String, Object> args) throws Exception {
        String format = lower(reqStr(args, "format"));
        String hostFilter = lower(str(args, "host", ""));
        boolean inScopeOnly = bool(args, "in_scope_only", false);
        int limit = clamp(intVal(args, "limit", 200), 1, 2000);
        String savePath = str(args, "save_to_path", "");

        String content;
        switch (format) {
            case "issues_html" -> content = Export.issuesHtml(filterIssues(hostFilter));
            case "issues_xml" -> content = Export.issuesXml(filterIssues(hostFilter));
            case "traffic_csv" -> content = Export.trafficCsv(limitTail(filterEntries(hostFilter, inScopeOnly), limit));
            case "traffic_har" -> content = Export.trafficHar(limitTail(filterEntries(hostFilter, inScopeOnly), limit));
            case "items_xml" -> content = Export.itemsXml(limitTail(filterEntries(hostFilter, inScopeOnly), limit), true);
            default -> throw new IllegalArgumentException("Unknown format: " + format);
        }

        if (!savePath.isEmpty()) {
            Path p = Path.of(savePath);
            if (p.getParent() != null) Files.createDirectories(p.getParent());
            Files.writeString(p, content, StandardCharsets.UTF_8);
            return Json.obj("format", format, "saved_to", p.toAbsolutePath().toString(), "bytes", content.getBytes(StandardCharsets.UTF_8).length);
        }

        boolean truncated = content.length() > 65536;
        return Json.obj(
                "format", format,
                "length", content.length(),
                "truncated", truncated,
                "content", truncated ? content.substring(0, 65536) + "\n...(truncated; pass save_to_path to export full file)" : content
        );
    }

    // ---- 11. Discovery, Link Finder, Site Map Compare, TLS Pass-Through, Session Trace, Scripts & Memory ----

    private Map<String, Object> extractLinks(Map<String, Object> args) {
        Integer entryNum = optInt(args, "entry_number");
        String hostFilter = lower(str(args, "host", ""));
        int limit = clamp(intVal(args, "limit", 200), 1, 1000);

        List<LogEntry> entries;
        if (entryNum != null) {
            LogEntry e = findEntryByNumber(entryNum);
            if (e == null) throw new IllegalArgumentException("No history entry #" + entryNum);
            entries = List.of(e);
        } else {
            entries = filterEntries(hostFilter, false);
        }

        LinkedHashSet<String> links = new LinkedHashSet<>();
        int scanned = 0;
        for (int i = entries.size() - 1; i >= 0 && links.size() < limit; i--) {
            LogEntry e = entries.get(i);
            HttpMessage resp = e.response();
            if (resp == null) continue;
            scanned++;
            String baseUrl = buildFullUrl(e.service(), e.request());
            for (String link : LinkFinder.links(resp.bodyText(), baseUrl)) {
                links.add(link);
                if (links.size() >= limit) break;
            }
        }
        return Json.obj("entries_scanned", scanned, "link_count", links.size(), "links", new ArrayList<>(links));
    }

    private Map<String, Object> runContentDiscovery(Map<String, Object> args) throws Exception {
        String url = reqStr(args, "url");
        HttpService svc = HttpService.parse(url);
        if (svc == null) throw new IllegalArgumentException("Invalid URL: " + url);

        List<String> wordlist = strList(args, "wordlist");
        if (wordlist.isEmpty()) {
            wordlist = List.of(
                    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/.env", "/.git/HEAD",
                    "/admin", "/login", "/api", "/api/v1", "/swagger", "/swagger-ui.html", "/openapi.json",
                    "/graphql", "/health", "/status", "/metrics", "/backup", "/config", "/phpinfo.php"
            );
        } else if (wordlist.size() > 200) {
            wordlist = wordlist.subList(0, 200);
        }

        int threads = clamp(intVal(args, "threads", 4), 1, 16);
        long delayMs = Math.max(0, intVal(args, "delay_ms", 0));
        int timeoutSec = clamp(intVal(args, "timeout_seconds", 30), 5, 120);

        List<Map<String, Object>> hits = new CopyOnWriteArrayList<>();
        int[] lastProgress = {0, wordlist.size()};
        CountDownLatch done = new CountDownLatch(1);
        ContentDiscovery cd = new ContentDiscovery(ctx);

        cd.start(svc, wordlist, threads, delayMs, new ContentDiscovery.Listener() {
            @Override public void hit(String path, int status, int length) {
                hits.add(Json.obj("path", path, "status", status, "length", length));
            }
            @Override public void progress(int completed, int total) {
                lastProgress[0] = completed;
                lastProgress[1] = total;
            }
            @Override public void finished() {
                done.countDown();
            }
        });

        boolean completedAll = done.await(timeoutSec, TimeUnit.SECONDS);
        if (!completedAll) cd.stop();

        return Json.obj(
                "url", svc.url(),
                "completed", completedAll,
                "probed", lastProgress[0],
                "total", lastProgress[1],
                "hit_count", hits.size(),
                "hits", hits
        );
    }

    private Map<String, Object> manageTlsPassthrough(Map<String, Object> args) {
        String action = lower(reqStr(args, "action"));
        return switch (action) {
            case "list" -> Json.obj(
                    "auto_add", TlsPassThrough.autoAdd(ctx.settings()),
                    "entries", TlsPassThrough.entries(ctx.settings())
            );
            case "add" -> {
                String host = reqStr(args, "host");
                boolean added = TlsPassThrough.add(ctx.settings(), host);
                yield Json.obj("added", added, "host", TlsPassThrough.normalise(host), "entries", TlsPassThrough.entries(ctx.settings()));
            }
            case "remove" -> {
                String host = TlsPassThrough.normalise(reqStr(args, "host"));
                List<String> list = new ArrayList<>(TlsPassThrough.entries(ctx.settings()));
                boolean removed = list.removeIf(e -> e.equalsIgnoreCase(host));
                if (removed) TlsPassThrough.setEntries(ctx.settings(), list);
                yield Json.obj("removed", removed, "host", host, "entries", list);
            }
            case "set_auto_add" -> {
                boolean v = bool(args, "auto_add", false);
                ctx.settings().setBool(TlsPassThrough.AUTO_ADD_KEY, v);
                yield Json.obj("auto_add", TlsPassThrough.autoAdd(ctx.settings()));
            }
            default -> throw new IllegalArgumentException("Unknown TLS pass-through action: " + action);
        };
    }

    private Map<String, Object> compareSiteMaps(Map<String, Object> args) {
        String firstHost = lower(reqStr(args, "first_host"));
        String secondHost = lower(reqStr(args, "second_host"));
        String firstPrefix = str(args, "first_prefix", "");
        String secondPrefix = str(args, "second_prefix", "");
        double tol = args.get("length_tolerance") instanceof Number n ? n.doubleValue() : 0.1;
        boolean onlyConcerns = bool(args, "only_concerns", false);
        int limit = clamp(intVal(args, "limit", 100), 1, 500);

        List<SiteMapCompare.Item> first = collectCompareItems(firstHost, firstPrefix);
        List<SiteMapCompare.Item> second = collectCompareItems(secondHost, secondPrefix);
        List<SiteMapCompare.Row> rows = SiteMapCompare.compare(first, second, tol);

        List<Map<String, Object>> out = new ArrayList<>();
        int concerns = 0;
        for (SiteMapCompare.Row r : rows) {
            if (r.accessControlConcern()) concerns++;
            if (onlyConcerns && !r.accessControlConcern()) continue;
            if (out.size() >= limit) continue;
            out.add(Json.obj(
                    "method", r.method(),
                    "url", r.url(),
                    "verdict", r.verdict().name(),
                    "access_control_concern", r.accessControlConcern(),
                    "first", Json.obj("present", r.first().present(), "status", r.first().status(), "length", r.first().length()),
                    "second", Json.obj("present", r.second().present(), "status", r.second().status(), "length", r.second().length())
            ));
        }

        return Json.obj(
                "first_items", first.size(),
                "second_items", second.size(),
                "total_rows", rows.size(),
                "access_control_concerns", concerns,
                "returned", out.size(),
                "rows", out
        );
    }

    private List<SiteMapCompare.Item> collectCompareItems(String hostFilter, String pathPrefix) {
        List<SiteMapCompare.Item> items = new ArrayList<>();
        for (LogEntry e : ctx.store().all()) {
            if (e.service() == null || e.request() == null || e.response() == null) continue;
            if (!e.service().host().toLowerCase(Locale.ROOT).contains(hostFilter)) continue;
            String path = e.request().path();
            if (path == null) path = "/";
            if (!pathPrefix.isEmpty() && !path.startsWith(pathPrefix)) continue;
            items.add(new SiteMapCompare.Item(e.request().method(), path, e.response().statusCode(), e.response().length()));
        }
        return items;
    }

    private Map<String, Object> manageSessionRules(Map<String, Object> args) {
        String action = lower(reqStr(args, "action"));
        SessionManager sm = ctx.sessions();
        return switch (action) {
            case "list_rules" -> {
                List<Map<String, Object>> rules = new ArrayList<>();
                for (SessionRule r : sm.rules()) {
                    rules.add(Json.obj(
                            "name", r.name,
                            "enabled", r.enabled,
                            "host_pattern", r.hostPattern,
                            "tools", new ArrayList<>(r.tools),
                            "use_cookie_jar", r.useCookieJar,
                            "macro_name", r.macroName,
                            "trigger", r.trigger != null ? r.trigger.name() : "",
                            "trigger_value", r.triggerValue
                    ));
                }
                yield Json.obj("count", rules.size(), "tracing", sm.tracing(), "rules", rules);
            }
            case "trace_status" -> Json.obj("tracing", sm.tracing(), "trace_count", sm.trace().size());
            case "start_trace" -> { sm.setTracing(true); yield Json.obj("tracing", true); }
            case "stop_trace" -> { sm.setTracing(false); yield Json.obj("tracing", false); }
            case "clear_trace" -> { sm.clearTrace(); yield Json.obj("cleared", true); }
            case "get_trace" -> {
                int limit = clamp(intVal(args, "limit", 100), 1, 500);
                List<SessionManager.Trace> all = sm.trace();
                List<Map<String, Object>> out = new ArrayList<>();
                for (int i = all.size() - 1; i >= 0 && out.size() < limit; i--) {
                    SessionManager.Trace t = all.get(i);
                    out.add(Json.obj(
                            "time", t.time(),
                            "tool", t.tool(),
                            "url", t.url(),
                            "rule", t.rule(),
                            "action", t.action()
                    ));
                }
                yield Json.obj("tracing", sm.tracing(), "total", all.size(), "returned", out.size(), "traces", out);
            }
            default -> throw new IllegalArgumentException("Unknown session rule action: " + action);
        };
    }

    private Map<String, Object> runCustomAction(Map<String, Object> args) {
        String source = reqStr(args, "source");
        int entryNum = reqInt(args, "entry_number");
        LogEntry e = findEntryByNumber(entryNum);
        if (e == null) throw new IllegalArgumentException("No history entry #" + entryNum);

        List<String> liveLog = new ArrayList<>();
        RunResult res = ctx.scripts().runCustomAction(
                source, e.service(), e.request(), e.response(), liveLog::add, new AtomicBoolean(false));

        return Json.obj(
                "status", res.status().name(),
                "millis", res.millis(),
                "error", res.error(),
                "log_cut", res.logCut(),
                "log", res.log(),
                "new_request", formatMessage(res.newRequest(), 32768)
        );
    }

    private Map<String, Object> getMemoryUsage() {
        MemoryUse.Reading r = MemoryUse.latest();
        if (r == null) return Json.obj("available", false);
        return Json.obj(
                "total_mb", toMb(r.total()),
                "app_mb", toMb(r.app()),
                "engine_mb", toMb(r.engine()),
                "others_mb", toMb(r.others()),
                "data_mb", toMb(r.data()),
                "machine_mb", toMb(r.machine()),
                "available_mb", toMb(r.available()),
                "whole", r.whole()
        );
    }

    private static double toMb(long bytes) {
        return Math.round((bytes / (1024.0 * 1024.0)) * 10.0) / 10.0;
    }

    // ---- 12. Proxy Intercept, Match & Replace, Listeners, Options & Core Utilities ----

    private ProxyServer requireProxyServer() {
        for (ToolModule t : ctx.tools()) {
            if (t instanceof ProxyTool pt && pt.server() != null) {
                return pt.server();
            }
        }
        throw new IllegalStateException("ProxyServer is not available in this Open Suite session.");
    }

    private Map<String, Object> proxyIntercept(Map<String, Object> args) {
        ProxyServer ps = requireProxyServer();
        InterceptQueue q = ps.interceptQueue();
        String action = lower(reqStr(args, "action"));

        return switch (action) {
            case "status" -> Json.obj(
                    "enabled", ps.interceptingEnabled,
                    "intercept_requests", ps.interceptRequests,
                    "intercept_responses", ps.interceptResponses,
                    "pending_count", q.pendingCount(),
                    "has_current", q.current() != null
            );
            case "set" -> {
                if (args.containsKey("enabled")) ps.interceptingEnabled = bool(args, "enabled", ps.interceptingEnabled);
                if (args.containsKey("intercept_requests")) ps.interceptRequests = bool(args, "intercept_requests", ps.interceptRequests);
                if (args.containsKey("intercept_responses")) ps.interceptResponses = bool(args, "intercept_responses", ps.interceptResponses);
                if (!ps.interceptingEnabled) q.releaseAll();
                yield Json.obj(
                        "enabled", ps.interceptingEnabled,
                        "intercept_requests", ps.interceptRequests,
                        "intercept_responses", ps.interceptResponses,
                        "pending_count", q.pendingCount()
                );
            }
            case "get_pending" -> {
                InterceptQueue.Pending p = q.current();
                if (p == null) yield Json.obj("pending", false, "pending_count", q.pendingCount());
                yield Json.obj(
                        "pending", true,
                        "pending_count", q.pendingCount(),
                        "is_request", p.isRequest,
                        "url", buildFullUrl(p.service, p.isRequest ? p.message : p.relatedRequest),
                        "host", p.service != null ? p.service.host() : "",
                        "message", formatMessage(p.message, 65536),
                        "related_request", p.isRequest ? null : formatMessage(p.relatedRequest, 16384)
                );
            }
            case "forward" -> {
                InterceptQueue.Pending p = q.current();
                if (p == null) throw new IllegalStateException("No intercepted message is currently pending.");
                String edited = str(args, "edited_raw", null);
                byte[] bytes = edited != null
                        ? HttpClient.normaliseLineEndings(edited.getBytes(StandardCharsets.ISO_8859_1))
                        : null;
                p.resolve(InterceptQueue.Action.FORWARD, bytes);
                yield Json.obj("action", "forwarded", "edited", bytes != null, "remaining_pending", q.pendingCount());
            }
            case "drop" -> {
                InterceptQueue.Pending p = q.current();
                if (p == null) throw new IllegalStateException("No intercepted message is currently pending.");
                p.resolve(InterceptQueue.Action.DROP, null);
                yield Json.obj("action", "dropped", "remaining_pending", q.pendingCount());
            }
            case "release_all" -> {
                q.releaseAll();
                yield Json.obj("released", true, "pending_count", q.pendingCount());
            }
            default -> throw new IllegalArgumentException("Unknown proxy_intercept action: " + action);
        };
    }

    private Map<String, Object> manageMatchReplace(Map<String, Object> args) {
        ProxyServer ps = requireProxyServer();
        String action = lower(reqStr(args, "action"));
        boolean ws = "websocket".equalsIgnoreCase(str(args, "scope", "http"));
        List<MatchReplaceRule> list = ws ? ps.wsMatchReplace : ps.matchReplace;

        return switch (action) {
            case "list" -> {
                List<Map<String, Object>> out = new ArrayList<>();
                for (int i = 0; i < list.size(); i++) {
                    MatchReplaceRule r = list.get(i);
                    out.add(Json.obj(
                            "index", i,
                            "enabled", r.enabled,
                            "type", r.type,
                            "match", r.match,
                            "replace", r.replace,
                            "literal", r.literal,
                            "comment", r.comment
                    ));
                }
                yield Json.obj(
                        "scope", ws ? "websocket" : "http",
                        "in_scope_only", ws ? ps.wsMatchReplaceInScopeOnly : ps.matchReplaceInScopeOnly,
                        "count", out.size(),
                        "rules", out
                );
            }
            case "add" -> {
                String type = str(args, "type", ws ? MatchReplaceRule.WS_BOTH : MatchReplaceRule.REQ_HEADER);
                String match = reqStr(args, "match");
                String replace = str(args, "replace", "");
                String comment = str(args, "comment", "added via mcp");
                boolean enabled = bool(args, "enabled", true);
                MatchReplaceRule r = new MatchReplaceRule(enabled, type, match, replace, comment);
                r.literal = bool(args, "literal", false);
                list.add(r);
                yield Json.obj("added", true, "index", list.size() - 1, "scope", ws ? "websocket" : "http", "type", r.type);
            }
            case "toggle" -> {
                int idx = reqInt(args, "index");
                if (idx < 0 || idx >= list.size()) throw new IllegalArgumentException("Invalid rule index: " + idx);
                MatchReplaceRule r = list.get(idx);
                r.enabled = args.containsKey("enabled") ? bool(args, "enabled", !r.enabled) : !r.enabled;
                yield Json.obj("index", idx, "enabled", r.enabled);
            }
            case "remove" -> {
                int idx = reqInt(args, "index");
                if (idx < 0 || idx >= list.size()) throw new IllegalArgumentException("Invalid rule index: " + idx);
                list.remove(idx);
                yield Json.obj("removed", true, "count", list.size());
            }
            case "clear" -> {
                list.clear();
                yield Json.obj("cleared", true);
            }
            case "set_in_scope_only" -> {
                boolean v = bool(args, "in_scope_only", false);
                if (ws) ps.wsMatchReplaceInScopeOnly = v; else ps.matchReplaceInScopeOnly = v;
                yield Json.obj("scope", ws ? "websocket" : "http", "in_scope_only", v);
            }
            default -> throw new IllegalArgumentException("Unknown match_replace action: " + action);
        };
    }

    private Map<String, Object> manageProxyListeners(Map<String, Object> args) throws Exception {
        ProxyServer ps = requireProxyServer();
        String action = lower(reqStr(args, "action"));

        return switch (action) {
            case "list" -> {
                List<Map<String, Object>> out = new ArrayList<>();
                for (ProxyListener l : ps.listeners()) {
                    out.add(Json.obj(
                            "running", l.running,
                            "port", l.port,
                            "bind_host", l.bindHost(),
                            "interface", l.interfaceLabel(),
                            "invisible", l.invisible,
                            "http2", l.http2,
                            "force_tls", l.forceTls,
                            "redirect", l.redirectLabel()
                    ));
                }
                yield Json.obj("summary", ps.listeningSummary(), "any_running", ps.anyRunning(), "listeners", out);
            }
            case "start" -> {
                int port = reqInt(args, "port");
                ProxyListener l = findListener(ps, port);
                yield Json.obj("port", port, "started", ps.start(l), "running", l.running);
            }
            case "stop" -> {
                int port = reqInt(args, "port");
                ProxyListener l = findListener(ps, port);
                ps.stop(l);
                yield Json.obj("port", port, "stopped", true, "running", l.running);
            }
            case "start_all" -> {
                ps.startAll();
                yield Json.obj("any_running", ps.anyRunning(), "summary", ps.listeningSummary());
            }
            case "stop_all" -> {
                ps.stopAll();
                yield Json.obj("any_running", ps.anyRunning(), "summary", ps.listeningSummary());
            }
            case "get_ca_cert" -> {
                var ca = ps.ca();
                if (ca == null) throw new IllegalStateException("CA is not initialized.");
                yield Json.obj("spki_fingerprint", ca.spkiFingerprint(), "pem", ca.caCertificatePem());
            }
            default -> throw new IllegalArgumentException("Unknown proxy_listeners action: " + action);
        };
    }

    private static ProxyListener findListener(ProxyServer ps, int port) {
        for (ProxyListener l : ps.listeners()) {
            if (l.port == port) return l;
        }
        throw new IllegalArgumentException("No proxy listener found on port " + port);
    }

    private Map<String, Object> manageProxyOptions(Map<String, Object> args) {
        ProxyServer ps = requireProxyServer();
        String action = lower(reqStr(args, "action"));
        if ("set".equals(action)) {
            if (args.containsKey("unhide_hidden_fields")) ps.unhideHiddenFields = bool(args, "unhide_hidden_fields", ps.unhideHiddenFields);
            if (args.containsKey("enable_disabled_fields")) ps.enableDisabledFields = bool(args, "enable_disabled_fields", ps.enableDisabledFields);
            if (args.containsKey("remove_length_limits")) ps.removeLengthLimits = bool(args, "remove_length_limits", ps.removeLengthLimits);
            if (args.containsKey("remove_js_validation")) ps.removeJsValidation = bool(args, "remove_js_validation", ps.removeJsValidation);
            if (args.containsKey("strip_security_headers")) ps.stripSecurityHeaders = bool(args, "strip_security_headers", ps.stripSecurityHeaders);
            if (args.containsKey("unpack_gzip")) ps.unpackGzip = bool(args, "unpack_gzip", ps.unpackGzip);
            if (args.containsKey("log_out_of_scope")) ps.logOutOfScope = bool(args, "log_out_of_scope", ps.logOutOfScope);
            if (args.containsKey("remove_secure_flag")) ps.removeSecureFlag = bool(args, "remove_secure_flag", ps.removeSecureFlag);
            if (args.containsKey("https_links_to_http")) ps.httpsLinksToHttp = bool(args, "https_links_to_http", ps.httpsLinksToHttp);
        } else if (!"get".equals(action)) {
            throw new IllegalArgumentException("Unknown proxy_options action: " + action);
        }
        return Json.obj(
                "unhide_hidden_fields", ps.unhideHiddenFields,
                "enable_disabled_fields", ps.enableDisabledFields,
                "remove_length_limits", ps.removeLengthLimits,
                "remove_js_validation", ps.removeJsValidation,
                "strip_security_headers", ps.stripSecurityHeaders,
                "unpack_gzip", ps.unpackGzip,
                "log_out_of_scope", ps.logOutOfScope,
                "remove_secure_flag", ps.removeSecureFlag,
                "https_links_to_http", ps.httpsLinksToHttp
        );
    }

    private Map<String, Object> convertBodyEncoding(Map<String, Object> args) {
        BodyEncoding.Kind target = BodyEncoding.Kind.valueOf(reqStr(args, "target_kind").toUpperCase(Locale.ROOT));
        HttpService svc = null;
        HttpMessage msg;

        Integer entryNum = optInt(args, "entry_number");
        if (entryNum != null) {
            LogEntry e = findEntryByNumber(entryNum);
            if (e == null) throw new IllegalArgumentException("No history entry #" + entryNum);
            svc = e.service();
            msg = e.request().copy();
        } else {
            String raw = reqStr(args, "raw_request");
            msg = new HttpMessage(HttpClient.normaliseLineEndings(raw.getBytes(StandardCharsets.ISO_8859_1)));
        }

        BodyEncoding.Kind before = BodyEncoding.kindOf(msg);
        boolean converted = BodyEncoding.convert(msg, target, BodyEncoding.newBoundary());
        String sendTo = str(args, "send_to", "");
        if (!sendTo.isEmpty() && svc != null && ctx.hasSink(sendTo)) {
            ctx.sendTo(sendTo, svc, msg, null, "converted to " + target.name());
        }

        return Json.obj(
                "converted", converted,
                "from", before != null ? before.name() : "UNKNOWN",
                "to", target.name(),
                "raw_request", new String(msg.raw(), StandardCharsets.UTF_8)
        );
    }

    private Map<String, Object> manageHistory(Map<String, Object> args) {
        String action = lower(reqStr(args, "action"));
        return switch (action) {
            case "delete_entry" -> {
                int num = reqInt(args, "entry_number");
                LogEntry e = findEntryByNumber(num);
                if (e == null) throw new IllegalArgumentException("No history entry #" + num);
                ctx.store().remove(e);
                yield Json.obj("deleted", true, "entry_number", num, "remaining", ctx.store().size());
            }
            case "clear_http_history" -> {
                ctx.store().clear();
                yield Json.obj("cleared", true, "remaining", ctx.store().size());
            }
            case "clear_websocket_history" -> {
                ctx.wsStore().clear();
                yield Json.obj("cleared", true, "remaining", ctx.wsStore().size());
            }
            default -> throw new IllegalArgumentException("Unknown manage_history action: " + action);
        };
    }

    private Map<String, Object> manageDropStreamingScope(Map<String, Object> args) {
        String type = lower(reqStr(args, "scope_type"));
        Scope scope = switch (type) {
            case "drop" -> ctx.dropScope();
            case "streaming" -> ctx.streamingScope();
            default -> throw new IllegalArgumentException("scope_type must be 'drop' or 'streaming'");
        };
        String action = lower(reqStr(args, "action"));
        if ("get".equals(action)) {
            List<Map<String, Object>> inc = new ArrayList<>();
            for (Scope.Rule r : scope.include()) inc.add(formatRule(r));
            List<Map<String, Object>> exc = new ArrayList<>();
            for (Scope.Rule r : scope.exclude()) exc.add(formatRule(r));
            return Json.obj("scope_type", type, "empty", scope.isEmpty(), "include", inc, "exclude", exc);
        }

        String url = reqStr(args, "url");
        HttpService svc = HttpService.parse(url);
        if (svc == null) throw new IllegalArgumentException("Invalid URL: " + url);
        String path = extractPathAndQuery(url);
        switch (action) {
            case "include_url" -> scope.includeUrl(svc, path, false);
            case "include_site" -> scope.includeSite(svc);
            case "exclude_url" -> scope.excludeUrl(svc, path, false);
            case "remove_url" -> scope.removeUrl(svc, path, false);
            default -> throw new IllegalArgumentException("Unknown action: " + action);
        }
        ctx.saveDropScope();
        return Json.obj("updated", true, "scope_type", type, "action", action, "url", url);
    }

    private Map<String, Object> getSavedConfigs() {
        return Json.obj(
                "scan_configs", ScanConfigStore.names(),
                "login_flows", LoginStore.names()
        );
    }

    private Map<String, Object> manageTaskSchedule(Map<String, Object> args) {
        String action = lower(reqStr(args, "action"));
        List<TaskSchedule.Entry> entries = new ArrayList<>(TaskSchedule.parse(ctx.settings().get(TaskSchedule.KEY, "")));

        return switch (action) {
            case "list" -> {
                List<Map<String, Object>> out = new ArrayList<>();
                for (int i = 0; i < entries.size(); i++) {
                    TaskSchedule.Entry e = entries.get(i);
                    out.add(Json.obj("index", i, "time", e.time(), "repeat", e.repeat(), "task", e.task(), "daily", e.daily()));
                }
                yield Json.obj("count", out.size(), "entries", out);
            }
            case "add" -> {
                String time = reqStr(args, "time");
                String repeat = str(args, "repeat", TaskSchedule.ONCE);
                String task = str(args, "task", TaskSchedule.PAUSE);
                entries.add(new TaskSchedule.Entry(time, repeat, task));
                ctx.settings().set(TaskSchedule.KEY, TaskSchedule.format(entries));
                yield Json.obj("added", true, "count", entries.size());
            }
            case "remove" -> {
                int idx = reqInt(args, "index");
                if (idx < 0 || idx >= entries.size()) throw new IllegalArgumentException("Invalid schedule index: " + idx);
                entries.remove(idx);
                ctx.settings().set(TaskSchedule.KEY, TaskSchedule.format(entries));
                yield Json.obj("removed", true, "count", entries.size());
            }
            case "clear" -> {
                ctx.settings().set(TaskSchedule.KEY, "");
                yield Json.obj("cleared", true);
            }
            default -> throw new IllegalArgumentException("Unknown task_schedule action: " + action);
        };
    }

    private Map<String, Object> manageRestApi(Map<String, Object> args) {
        RestApi api = ctx.restApi();
        if (api == null) throw new IllegalStateException("RestApi is not available.");
        String action = lower(reqStr(args, "action"));
        switch (action) {
            case "status" -> { /* fall through */ }
            case "start" -> {
                String url = str(args, "url", "");
                if (!url.isEmpty()) ctx.settings().set(RestApi.URL, url);
                ctx.settings().setBool(RestApi.RUNNING, true);
                api.sync();
            }
            case "stop" -> {
                ctx.settings().setBool(RestApi.RUNNING, false);
                api.sync();
            }
            default -> throw new IllegalArgumentException("Unknown rest_api action: " + action);
        }
        return Json.obj(
                "running", api.running(),
                "port", api.port(),
                "url", ctx.settings().get(RestApi.URL, RestApi.DEFAULT_URL),
                "problem", api.problem()
        );
    }

    // ---- 13. Race Condition, Locator Search & Watches, Crypto/JWT, DNS Cache & Payload Lists ----

    private Map<String, Object> runRaceTest(Map<String, Object> args) {
        String action = lower(str(args, "action", "run"));
        List<ReleaseStrategy> strategies = ReleaseStrategy.all();
        if ("list_strategies".equals(action)) {
            List<Map<String, Object>> out = new ArrayList<>();
            for (ReleaseStrategy s : strategies) {
                out.add(Json.obj(
                        "id", s.id(),
                        "title", s.title(),
                        "help", s.help(),
                        "supports_http1", s.supports(HttpMode.HTTP_1),
                        "supports_http2", s.supports(HttpMode.HTTP_2)
                ));
            }
            return Json.obj("count", out.size(), "strategies", out);
        }

        HttpService svc;
        HttpMessage reqMsg;
        Integer entryNum = optInt(args, "entry_number");
        if (entryNum != null) {
            LogEntry e = findEntryByNumber(entryNum);
            if (e == null) throw new IllegalArgumentException("No history entry #" + entryNum);
            svc = e.service();
            reqMsg = e.request().copy();
        } else {
            String url = reqStr(args, "url");
            String raw = reqStr(args, "raw_request");
            svc = HttpService.parse(url);
            if (svc == null) throw new IllegalArgumentException("Invalid URL: " + url);
            reqMsg = new HttpMessage(HttpClient.normaliseLineEndings(raw.getBytes(StandardCharsets.ISO_8859_1)));
        }

        int count = clamp(intVal(args, "count", 10), 2, Math.min(30, RaceRunner.MAX_REQUESTS));
        int rounds = clamp(intVal(args, "rounds", 1), 1, Math.min(5, RaceRunner.MAX_ROUNDS));
        long timeoutMs = clamp(intVal(args, "timeout_ms", 15000), 1000, 60000);

        HttpMode mode;
        try {
            mode = HttpMode.valueOf(str(args, "http_mode", "AUTO").toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException ignored) {
            mode = HttpMode.AUTO;
        }

        String stratId = str(args, "strategy", "");
        ReleaseStrategy chosen = null;
        if (!stratId.isEmpty()) {
            for (ReleaseStrategy s : strategies) {
                if (s.id().equalsIgnoreCase(stratId) || s.title().equalsIgnoreCase(stratId)) { chosen = s; break; }
            }
            if (chosen == null) throw new IllegalArgumentException("Unknown strategy '" + stratId + "'. Use action=list_strategies.");
        } else {
            chosen = strategies.get(0);
        }

        List<RaceRequest> batch = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            HttpClient.Options opt = new HttpClient.Options();
            opt.mode = mode;
            opt.updateContentLength = true;
            opt.unpackGzip = true;
            batch.add(new RaceRequest("req-" + (i + 1), svc, reqMsg.copy(), opt));
        }

        RaceRunner runner = new RaceRunner(Sender.http(), new SinglePacketH2(), chosen, timeoutMs, 0L);
        RaceReport report = runner.run(batch, rounds, null);

        List<Map<String, Object>> roundResults = new ArrayList<>();
        for (Round r : report.rounds()) {
            List<Map<String, Object>> groups = new ArrayList<>();
            for (RaceAnalysis.Group g : RaceAnalysis.groups(r, Signature.statusLengthBody())) {
                groups.add(Json.obj("label", g.label(), "count", g.count()));
            }
            List<Map<String, Object>> outcomes = new ArrayList<>();
            for (Outcome o : r.outcomes()) {
                outcomes.add(Json.obj(
                        "index", o.index(),
                        "label", o.label(),
                        "order", o.order(),
                        "millis", o.millis(),
                        "answered", o.answered(),
                        "status_code", o.result() != null && o.result().response != null ? o.result().response.statusCode() : 0,
                        "response_length", o.result() != null && o.result().response != null ? o.result().response.length() : 0,
                        "error", o.error()
                ));
            }
            roundResults.add(Json.obj(
                    "round", r.number(),
                    "timed_out", r.timedOut(),
                    "spread_ms", Math.round(r.spreadMillis() * 100.0) / 100.0,
                    "groups", groups,
                    "outcomes", outcomes
            ));
        }

        return Json.obj(
                "url", svc.url(),
                "strategy", chosen.id(),
                "count", count,
                "rounds", rounds,
                "cancelled", report.cancelled(),
                "results", roundResults
        );
    }

    private Map<String, Object> locatorSearch(Map<String, Object> args) {
        LocatorSearch.Type type = LocatorSearch.Type.valueOf(str(args, "type", "TEXT").toUpperCase(Locale.ROOT));
        String query = str(args, "query", "");
        boolean regex = bool(args, "regex", false);
        boolean matchCase = bool(args, "match_case", false);
        boolean invert = bool(args, "invert", false);
        boolean inScopeOnly = bool(args, "in_scope_only", false);
        int limit = clamp(intVal(args, "limit", 50), 1, 200);

        LocatorSearch.Parts parts = new LocatorSearch.Parts(
                bool(args, "request_headers", true),
                bool(args, "request_body", true),
                bool(args, "response_headers", true),
                bool(args, "response_body", true)
        );
        LocatorSearch.Options opt = new LocatorSearch.Options(type, query, regex, matchCase, invert, parts);
        String problem = LocatorSearch.problem(opt);
        if (problem != null && !problem.isEmpty()) {
            throw new IllegalArgumentException(problem);
        }

        List<LocatorSearch.Hit> hits = LocatorSearch.search(
                ctx.store().all(),
                opt,
                inScopeOnly ? e -> ctx.scope().isInScope(e) : e -> true,
                () -> false
        );

        List<Map<String, Object>> out = new ArrayList<>();
        for (int i = hits.size() - 1; i >= 0 && out.size() < limit; i--) {
            LocatorSearch.Hit h = hits.get(i);
            Map<String, Object> item = summarizeEntry(h.entry());
            item.put("match_count", h.count());
            item.put("preview", truncate(h.preview(), 400));
            out.add(item);
        }
        return Json.obj("type", type.name(), "query", query, "total_hits", hits.size(), "returned", out.size(), "hits", out);
    }

    private synchronized Map<String, Object> manageWatches(Map<String, Object> args) {
        String action = lower(reqStr(args, "action"));
        if (watcher == null) {
            watcher = new LocatorWatcher(e -> true, (w, hit) -> {}, e -> {});
            watcher.start(ctx.store());
        }

        return switch (action) {
            case "list" -> {
                List<Map<String, Object>> out = new ArrayList<>();
                for (Watch w : watches.values()) {
                    out.add(Json.obj(
                            "name", w.name(),
                            "enabled", w.enabled(),
                            "hit_count", w.count(),
                            "unread", w.unread(),
                            "paused_for_speed", w.pausedForSpeed(),
                            "full", w.full()
                    ));
                }
                yield Json.obj("count", out.size(), "skipped", watcher.skipped(), "watches", out);
            }
            case "add" -> {
                String name = reqStr(args, "name");
                if (watches.containsKey(name)) throw new IllegalArgumentException("Watch already exists: " + name);
                LocatorSearch.Type type = LocatorSearch.Type.valueOf(str(args, "type", "TEXT").toUpperCase(Locale.ROOT));
                String query = str(args, "query", "");
                LocatorSearch.Options opt = new LocatorSearch.Options(
                        type, query, bool(args, "regex", false), bool(args, "match_case", false), false, LocatorSearch.Parts.ALL);
                String problem = LocatorSearch.problem(opt);
                if (problem != null && !problem.isEmpty()) throw new IllegalArgumentException(problem);
                Watch w = new Watch(name, opt, bool(args, "enabled", true));
                watches.put(name, w);
                watcher.add(w);
                yield Json.obj("added", true, "name", name, "type", type.name(), "query", query);
            }
            case "toggle" -> {
                Watch w = requireWatch(reqStr(args, "name"));
                boolean en = args.containsKey("enabled") ? bool(args, "enabled", !w.enabled()) : !w.enabled();
                w.setEnabled(en);
                yield Json.obj("name", w.name(), "enabled", w.enabled());
            }
            case "hits" -> {
                Watch w = requireWatch(reqStr(args, "name"));
                int limit = clamp(intVal(args, "limit", 50), 1, 200);
                List<LocatorSearch.Hit> hits = w.hits();
                List<Map<String, Object>> out = new ArrayList<>();
                for (int i = hits.size() - 1; i >= 0 && out.size() < limit; i--) {
                    LocatorSearch.Hit h = hits.get(i);
                    Map<String, Object> item = summarizeEntry(h.entry());
                    item.put("match_count", h.count());
                    item.put("preview", truncate(h.preview(), 400));
                    out.add(item);
                }
                if (bool(args, "mark_read", true)) w.markRead();
                yield Json.obj("name", w.name(), "total_hits", hits.size(), "returned", out.size(), "hits", out);
            }
            case "clear_hits" -> {
                Watch w = requireWatch(reqStr(args, "name"));
                w.clear();
                yield Json.obj("cleared", true, "name", w.name());
            }
            case "remove" -> {
                String name = reqStr(args, "name");
                Watch w = watches.remove(name);
                if (w == null) throw new IllegalArgumentException("Watch not found: " + name);
                watcher.remove(w);
                yield Json.obj("removed", true, "name", name);
            }
            default -> throw new IllegalArgumentException("Unknown manage_watches action: " + action);
        };
    }

    private Watch requireWatch(String name) {
        Watch w = watches.get(name);
        if (w == null) throw new IllegalArgumentException("Watch not found: " + name);
        return w;
    }

    private Map<String, Object> cryptoJwt(Map<String, Object> args) throws Exception {
        String action = lower(reqStr(args, "action"));
        return switch (action) {
            case "hmac" -> SuiteUtilities.hmac(
                    str(args, "algorithm", "HS256"),
                    reqStr(args, "key"),
                    str(args, "input", ""),
                    str(args, "format", "hex")
            );
            case "aes_encrypt" -> SuiteUtilities.aesEncrypt(
                    str(args, "mode", "GCM"),
                    reqStr(args, "key"),
                    str(args, "iv", ""),
                    str(args, "input", "")
            );
            case "aes_decrypt" -> SuiteUtilities.aesDecrypt(
                    str(args, "mode", "GCM"),
                    reqStr(args, "key"),
                    reqStr(args, "iv"),
                    reqStr(args, "input")
            );
            case "jwt_sign" -> SuiteUtilities.jwtSign(
                    str(args, "algorithm", "HS256"),
                    reqStr(args, "key"),
                    reqStr(args, "input"),
                    str(args, "header", "")
            );
            case "jwt_verify" -> SuiteUtilities.jwtVerify(
                    reqStr(args, "input"),
                    reqStr(args, "key")
            );
            default -> throw new IllegalArgumentException("Unknown crypto_jwt action: " + action);
        };
    }

    private Map<String, Object> manageDnsCache(Map<String, Object> args) {
        String action = lower(reqStr(args, "action"));
        return switch (action) {
            case "status" -> Json.obj(
                    "cache_size", NetworkConfig.dnsCacheSize(),
                    "dns_mode", ctx.settings().get(NetworkConfig.DNS_MODE, ""),
                    "dns_timeout", ctx.settings().get(NetworkConfig.DNS_TIMEOUT, "")
            );
            case "clear" -> {
                int cleared = NetworkConfig.clearDnsCache();
                yield Json.obj("cleared_entries", cleared, "cache_size", NetworkConfig.dnsCacheSize());
            }
            default -> throw new IllegalArgumentException("Unknown manage_dns_cache action: " + action);
        };
    }

    private Map<String, Object> getPayloadLists(Map<String, Object> args) {
        String action = lower(reqStr(args, "action"));
        List<PredefinedLists.Entry> entries = PredefinedLists.standard().entries();
        if ("list".equals(action)) {
            List<Map<String, Object>> out = new ArrayList<>();
            for (PredefinedLists.Entry e : entries) {
                out.add(Json.obj(
                        "id", e.id(),
                        "name", e.name(),
                        "description", e.description(),
                        "count", e.items().size()
                ));
            }
            return Json.obj("total_lists", out.size(), "lists", out);
        } else if ("get".equals(action)) {
            String id = reqStr(args, "id");
            int limit = clamp(intVal(args, "limit", 100), 1, 1000);
            int offset = Math.max(0, intVal(args, "offset", 0));
            for (PredefinedLists.Entry e : entries) {
                if (e.id().equalsIgnoreCase(id) || e.name().equalsIgnoreCase(id)) {
                    List<String> all = e.items();
                    int from = Math.min(offset, all.size());
                    int to = Math.min(from + limit, all.size());
                    return Json.obj(
                            "id", e.id(),
                            "name", e.name(),
                            "total_items", all.size(),
                            "offset", from,
                            "returned", to - from,
                            "items", new ArrayList<>(all.subList(from, to))
                    );
                }
            }
            throw new IllegalArgumentException("Payload list not found: " + id);
        }
        throw new IllegalArgumentException("Unknown get_payload_lists action: " + action);
    }

    private Map<String, Object> manageScanChecks(Map<String, Object> args) {
        ScanChecks sc = ctx.scanChecks();
        if (sc == null) throw new IllegalStateException("Custom ScanChecks engine is not available.");
        String action = lower(reqStr(args, "action"));
        return switch (action) {
            case "status" -> {
                String name = str(args, "name", "");
                Map<String, Object> res = Json.obj(
                        "live", sc.isLive(),
                        "paused", sc.paused(),
                        "dropped", sc.dropped(),
                        "skipped", sc.skipped()
                );
                if (!name.isEmpty()) {
                    ScanChecks.Status st = sc.status(name);
                    res.put("check_name", name);
                    res.put("finding_count", sc.findingCount(name));
                    if (st != null) {
                        res.put("check_status", Json.obj(
                                "switched_off", st.switchedOff(),
                                "off_reason", st.offReason(),
                                "last_run_at", st.lastRunAt(),
                                "last_scope", st.lastScope(),
                                "checked", st.checked(),
                                "findings", st.findings(),
                                "failed", st.failed(),
                                "last_error", st.lastError()
                        ));
                    }
                }
                yield res;
            }
            case "set_live" -> {
                boolean live = bool(args, "live", true);
                sc.live(live);
                yield Json.obj("live", sc.isLive());
            }
            case "run_on_history" -> {
                String name = reqStr(args, "name");
                ScanChecks.Run run = sc.runOnHistory(name, () -> false);
                yield Json.obj(
                        "name", name,
                        "checked", run.checked(),
                        "findings", run.findings(),
                        "failed", run.failed(),
                        "stopped", run.stopped()
                );
            }
            case "remove_findings" -> {
                String name = reqStr(args, "name");
                int removed = sc.removeFindings(name);
                yield Json.obj("name", name, "removed", removed);
            }
            default -> throw new IllegalArgumentException("Unknown manage_scan_checks action: " + action);
        };
    }

    // ---- Shared Helpers ----

    private List<LogEntry> filterEntries(String hostFilter, boolean inScopeOnly) {
        List<LogEntry> out = new ArrayList<>();
        for (LogEntry e : ctx.store().all()) {
            if (inScopeOnly && !ctx.scope().isInScope(e)) continue;
            if (!hostFilter.isEmpty() && (e.service() == null || !e.service().host().toLowerCase(Locale.ROOT).contains(hostFilter))) continue;
            out.add(e);
        }
        return out;
    }

    private List<Issue> filterIssues(String hostFilter) {
        if (hostFilter.isEmpty()) return ctx.issues();
        List<Issue> out = new ArrayList<>();
        for (Issue i : ctx.issues()) {
            if (i.host().toLowerCase(Locale.ROOT).contains(hostFilter)) out.add(i);
        }
        return out;
    }

    private static <T> List<T> limitTail(List<T> list, int limit) {
        if (list.size() <= limit) return list;
        return list.subList(list.size() - limit, list.size());
    }

    private LogEntry findEntryByNumber(int number) {
        List<LogEntry> all = ctx.store().all();
        for (int i = all.size() - 1; i >= 0; i--) {
            LogEntry e = all.get(i);
            if (e.number() == number) return e;
        }
        return null;
    }

    private Map<String, Object> summarizeEntry(LogEntry e) {
        HttpService svc = e.service();
        HttpMessage req = e.request();
        HttpMessage resp = e.response();
        return Json.obj(
                "number", e.number(),
                "tool", e.tool(),
                "method", req != null ? req.method() : "",
                "url", buildFullUrl(svc, req),
                "status_code", resp != null ? resp.statusCode() : 0,
                "mime_type", resp != null ? resp.mimeType() : "",
                "response_length", resp != null ? resp.length() : 0,
                "duration_ms", e.durationMillis(),
                "notes", e.notes(),
                "highlight", e.highlight()
        );
    }

    private static Map<String, Object> formatMessage(HttpMessage m, int maxBodyBytes) {
        if (m == null) return null;
        byte[] bodyBytes = m.body();
        boolean truncated = bodyBytes.length > maxBodyBytes;
        int len = Math.min(bodyBytes.length, maxBodyBytes);
        String bodyText = new String(bodyBytes, 0, len, StandardCharsets.UTF_8);
        return Json.obj(
                "start_line", m.startLine(),
                "headers", m.headerLines(),
                "body", bodyText,
                "body_bytes", bodyBytes.length,
                "body_truncated", truncated
        );
    }

    private static Map<String, Object> formatRule(Scope.Rule r) {
        return Json.obj(
                "enabled", r.enabled,
                "describe", r.describe(),
                "prefix", r.prefix,
                "subdomains", r.subdomains,
                "protocol", r.protocol,
                "host", r.host,
                "port", r.port,
                "file", r.file
        );
    }

    private static String buildFullUrl(HttpService svc, HttpMessage req) {
        String base = svc != null ? svc.url() : "";
        String target = req != null ? req.requestTarget() : "";
        if (target.startsWith("http://") || target.startsWith("https://")) return target;
        if (target.isEmpty()) return base;
        return base + (target.startsWith("/") ? target : "/" + target);
    }

    private static String extractPathAndQuery(String url) {
        try {
            java.net.URI u = java.net.URI.create(url);
            String p = u.getRawPath();
            if (p == null || p.isEmpty()) p = "/";
            String q = u.getRawQuery();
            return (q != null && !q.isEmpty()) ? p + "?" + q : p;
        } catch (Exception e) {
            return "/";
        }
    }

    private static Issue.Severity parseSeverity(String s) {
        return switch (lower(s)) {
            case "high" -> Issue.Severity.HIGH;
            case "low" -> Issue.Severity.LOW;
            case "info", "information" -> Issue.Severity.INFORMATION;
            default -> Issue.Severity.MEDIUM;
        };
    }

    private static Issue.Confidence parseConfidence(String s) {
        return switch (lower(s)) {
            case "certain" -> Issue.Confidence.CERTAIN;
            case "tentative" -> Issue.Confidence.TENTATIVE;
            default -> Issue.Confidence.FIRM;
        };
    }

    private static Map<String, Object> tool(String name, String desc, Map<String, Object> inputSchema) {
        return Json.obj("name", name, "description", desc, "inputSchema", inputSchema);
    }

    private static Map<String, Object> schema(Map<String, Object> props, String... required) {
        Map<String, Object> s = Json.obj("type", "object", "properties", props);
        if (required.length > 0) s.put("required", Arrays.asList(required));
        return s;
    }

    private static Map<String, Object> prop(String type, String desc) {
        return Json.obj("type", type, "description", desc);
    }

    private static String reqStr(Map<String, Object> m, String key) {
        String v = str(m, key, "");
        if (v.isEmpty()) throw new IllegalArgumentException("Missing required argument: " + key);
        return v;
    }

    private static String str(Map<String, Object> m, String key, String def) {
        Object v = m.get(key);
        return v == null ? def : String.valueOf(v);
    }

    private static List<String> strList(Map<String, Object> m, String key) {
        Object v = m.get(key);
        if (!(v instanceof List<?> raw)) return List.of();
        List<String> out = new ArrayList<>(raw.size());
        for (Object item : raw) out.add(item == null ? "" : String.valueOf(item));
        return out;
    }

    private static int reqInt(Map<String, Object> m, String key) {
        Integer v = optInt(m, key);
        if (v == null) throw new IllegalArgumentException("Missing required integer argument: " + key);
        return v;
    }

    private static Integer optInt(Map<String, Object> m, String key) {
        Object v = m.get(key);
        if (v == null) return null;
        if (v instanceof Number n) return n.intValue();
        return Integer.parseInt(String.valueOf(v));
    }

    private static int intVal(Map<String, Object> m, String key, int def) {
        Integer v = optInt(m, key);
        return v == null ? def : v;
    }

    private static boolean bool(Map<String, Object> m, String key, boolean def) {
        Object v = m.get(key);
        if (v == null) return def;
        if (v instanceof Boolean b) return b;
        return Boolean.parseBoolean(String.valueOf(v));
    }

    private static int clamp(int v, int min, int max) {
        return Math.max(min, Math.min(max, v));
    }

    private static String lower(String s) {
        return s == null ? "" : s.toLowerCase(Locale.ROOT);
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max) + "...(truncated)";
    }
}
