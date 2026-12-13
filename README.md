# Open Suite MCP

[![Latest Release](https://img.shields.io/github/v/release/yeyeio/open-suite-mcp?style=flat-square)](https://github.com/yeyeio/open-suite-mcp/releases/latest)
[![License](https://img.shields.io/github/license/yeyeio/open-suite-mcp?style=flat-square)](LICENSE)
[![Java 25](https://img.shields.io/badge/Java-25-orange?style=flat-square)](https://adoptium.net/)
[![MCP Tools](https://img.shields.io/badge/MCP%20Tools-57-blue?style=flat-square)](#available-mcp-tools-57)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/yeyeio/open-suite-mcp)

**Open Suite MCP** (**OpenSuite MCP** / `opensuite-mcp`) is a zero-dependency native Java extension (`.jar`) that turns [Open Suite](https://github.com/scottsturrock/open-suite) into a **Model Context Protocol (MCP)** Streamable HTTP server with **57 tools** for AI assistants such as Antigravity, Cursor, and Claude.

## Features

- **Zero external dependencies** — built purely on JDK 25 (`com.sun.net.httpserver.HttpServer`) and Open Suite's `opensuite.core.ToolModule` API.
- **Streamable HTTP MCP transport** (`POST /mcp`, JSON-RPC 2.0, `GET /health`) with optional Bearer token authentication.
- **Built-in GUI tab (`mcp`)** inside Open Suite to configure host/port/token, start/stop the server, copy the MCP client config snippet, and monitor live tool calls.
- **57 MCP tools** covering Proxy Intercept (ON/OFF, Forward/Edit/Drop), Match & Replace (HTTP & WebSocket), Proxy Listeners & CA, Proxy Options, HTTP/2, Race Condition Testing (Single-Packet HTTP/2, Last-Byte Sync, Start-Together), Locator Search & Live Traffic Watches, Custom Scan Checks, Built-in Intruder & SecLists Payload Lists, DNS Cache, Proxy History, WebSockets, Site Map, Target/Drop/Streaming Scope, Target Analysis, Content Discovery, Link Finder, Repeater, Intruder-style batch requests, Scanner & Dashboard Tasks, Issues, Collaborator (OAST), Organizer (with response timing), Cookie Jar, Session Rules/Macros/Tracer, Decoder & Crypto/JWT (AES, HMAC, JWT Sign/Verify), Masked Comparer, Sequencer, Body Encoding Converter, PoC generators, Custom Actions, Task Schedule, REST API control, and Report Exports.

---

## Quick Start

### 1. Download & Load the Extension
1. Download `opensuite-mcp.jar` from [Releases](https://github.com/yeyeio/open-suite-mcp/releases/latest).
2. Open **Open Suite** and go to **Extensions > Installed**.
3. Click **Add** and select `opensuite-mcp.jar`.
4. A new **mcp** tab will appear and the server will start automatically at `http://127.0.0.1:9876/mcp` (health check at `http://127.0.0.1:9876/health`).

### 2. Connect Your MCP Client
Click **Copy MCP Config JSON** in the **mcp** tab, or add this to your MCP client configuration (Antigravity, Cursor, Claude, etc.):

```json
{
  "mcpServers": {
    "opensuite": {
      "serverUrl": "http://127.0.0.1:9876/mcp"
    }
  }
}
```

If you set an optional Bearer token in the **mcp** tab, include the header:

```json
{
  "mcpServers": {
    "opensuite": {
      "serverUrl": "http://127.0.0.1:9876/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_TOKEN"
      }
    }
  }
}
```

---

## Available MCP Tools (57)

### 1. Suite & System
- `get_suite_info` — Session overview (proxy port, project file, history/WS/issues/organizer/cookies/macros/alerts counts, Collaborator status, available `send_to` sinks)
- `get_alerts` — List, add, or clear Event Log alerts
- `manage_settings` — Read/write Open Suite `Settings` and list Upstream Proxy rules
- `get_memory_usage` — Live memory usage breakdown (app, ZAP engine, browser/others, data, machine RAM)
- `manage_dns_cache` — Check Open Suite's internal DNS cache size/settings or clear the DNS cache
- `get_saved_configs` — List saved Scan Configurations and Login Flows
- `manage_task_schedule` — List, add, remove, or clear scheduled automatic Pause/Resume entries
- `manage_rest_api` — Check status or start/stop Open Suite's built-in REST API

### 2. Proxy Intercept, Match & Replace, Listeners, History & WebSockets
- `proxy_intercept` — Toggle Proxy Intercept on/off, inspect pending intercepted request/response, forward (with optional edits), drop, or release all
- `manage_match_replace` — List, add, toggle, remove, or clear HTTP and WebSocket Match & Replace rules
- `manage_proxy_listeners` — List, start, or stop Proxy listeners and retrieve the Proxy CA certificate (PEM & SPKI fingerprint)
- `manage_proxy_options` — Get/set Proxy response modification and transport flags (unhide hidden fields, strip security headers, unpack gzip, log out of scope, etc.)
- `get_proxy_history` — Filter and paginate recorded HTTP traffic (`host`, `method`, `status_code`, `search`, `in_scope_only`, `limit`, `offset`)
- `get_http_message` — Full HTTP request, parsed parameters, and response by `entry_number`
- `search_http_history` — Regex or substring search across raw requests and responses
- `annotate_entry` — Set `notes` and `highlight` color on a history entry
- `manage_history` — Delete a specific HTTP history entry or clear HTTP / WebSocket history
- `get_websocket_history` — List recorded WebSocket frames (`host`, `direction`, `limit`)
- `manage_tls_passthrough` — Inspect or modify Proxy TLS Pass-Through hosts (`list`, `add`, `remove`, `set_auto_add`)

### 3. Target, Site Map & Engagement
- `get_site_map` — Structured Site Map summary grouped by origin, path, and HTTP methods
- `get_scope` — Read Target Scope include and exclude rules
- `update_scope` — Include or exclude a URL or whole site in Target Scope
- `manage_drop_streaming_scope` — Inspect or modify Drop Out-of-Scope and Streaming Scope rules
- `analyze_target` — Run `TargetAnalysis` to list dynamic URLs, static URLs, and all parameters with types
- `find_content` — Run `ContentFinder` to extract HTML/JS `comments`, `scripts`, or `references`
- `extract_links` — Extract links and endpoints from recorded HTML/JS responses via `LinkFinder`
- `content_discovery` — Run `ContentDiscovery` path enumeration with a wordlist
- `compare_site_maps` — Compare two site maps/hosts via `SiteMapCompare` and flag access-control concerns

### 4. Repeater, Intruder & Race Condition Testing
- `send_http_request` — Send HTTP/1.1 or HTTP/2 requests via Open Suite's `HttpClient` (raw or structured, optional redirects, Cookie Jar integration, and history recording)
- `convert_body_encoding` — Convert HTTP request bodies between `FORM` (urlencoded), `MULTIPART`, and `JSON`
- `run_intruder_batch` — Sniper-style batch sender substituting `§PAYLOAD§` markers with a payload list and optional grep matching
- `get_payload_lists` — Browse and fetch items from Open Suite's built-in Intruder & SecLists predefined payload lists
- `run_race_test` — Run synchronized parallel race-condition tests (`SinglePacketH2`, `LastByteRelease`, `StartTogether`) with grouped outcome & timing analysis
- `send_to_tool` — Send a request to any Open Suite sink (`repeater`, `intruder`, `comparer`, `decoder`, `organizer`, `sequencer`, etc.)

### 5. Scanner, Dashboard Tasks & Issues
- `get_scan_tasks` — List running and finished Dashboard scan tasks with progress
- `start_scan` — Launch a crawl (and optional active audit) scan on a target URL
- `control_scan_tasks` — `pause_all` or `resume_all` Dashboard tasks
- `manage_scan_checks` — Control Custom Scan Checks (`status`, `set_live`, `run_on_history`, `remove_findings`)
- `get_issues` — List vulnerability findings (filter by severity, host, false positives)
- `create_issue` — Add a custom finding to the Dashboard and Site Map
- `update_issue` — Mark false positives, add comments, or delete matching issues

### 6. Collaborator (OAST)
- `collaborator_control` — `status`, `start`, `stop`, `generate_payload`, `poll`, `clear`
- `collaborator_interactions` — List captured out-of-band DNS/HTTP/SMTP interactions

### 7. Organizer
- `get_organizer_items` — List items stored in the Organizer (filter by status or collection)
- `manage_organizer` — `add` from history, `update` status/notes/collection, or `remove` items

### 8. Session, Cookie Jar & Macros
- `manage_cookie_jar` — `list`, `set`, `remove`, or `clear` cookies in the Session Cookie Jar
- `manage_macros` — `list` or `run` configured Session Macros
- `manage_session_rules` — List Session Handling rules and control/read the Session Tracer (`list_rules`, `start_trace`, `stop_trace`, `get_trace`, `clear_trace`)

### 9. Decoder, Crypto/JWT, Comparer, Sequencer & Locator
- `decode_encode` — Encode, decode, or hash strings (`url`, `base64`, `base64url`, `hex`, `html`, `jwt_decode`, `md5`, `sha1`, `sha256`, `sha512`)
- `crypto_jwt` — HMAC (`HS256`/`HS384`/`HS512`), AES-GCM / AES-CBC encrypt & decrypt, and JWT sign & verify
- `compare_messages` — Line-by-line diff between two texts or two history entries, with optional regex `masks` to ignore dynamic values (timestamps, UUIDs, CSRF tokens)
- `analyze_tokens` — Shannon entropy and randomness analysis for token samples
- `locator_search` — Structured search across HTTP history (`TEXT`, `COMMENTS`, `SCRIPTS`, `REFERENCES`, `PARAMETERS`) with request/response header & body part filters
- `manage_watches` — Create and monitor live traffic Locator Watches (`list`, `add`, `toggle`, `hits`, `clear_hits`, `remove`)

### 10. PoC Generators, Scripts & Export
- `generate_poc` — Generate CSRF (`CsrfPoc`) or Clickjacking (`ClickjackPoc`) HTML proof-of-concepts
- `run_custom_action` — Compile and run a Java Custom Action via `ScriptEngine` against a history entry
- `export_data` — Export `issues_html`, `issues_xml`, `traffic_csv`, `traffic_har`, or `items_xml` (returned directly or saved to disk)

---

## Building from Source

Requires **JDK 25** (matches Open Suite's bundled runtime) and an installed Open Suite JAR.

```powershell
.\build.ps1
```

Or specify the path to your Open Suite JAR:

```powershell
.\build.ps1 -OpenSuiteJar "D:\Program Files\OpenSuite\app\opensuite.jar"
```

The compiled JAR is written to `dist/opensuite-mcp.jar`.
