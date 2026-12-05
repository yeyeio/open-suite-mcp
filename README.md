# Open Suite MCP Extension (v1.2.0)

Ekstensi Java (`.jar`) tanpa dependency eksternal untuk mengekspos **semua fitur publik Open Suite** sebagai **MCP (Model Context Protocol) Streamable HTTP Server** (40 tools).

## Daftar MCP Tools (40 Tools)

### 1. Suite & System
- `get_suite_info` — Ringkasan sesi (proxy port, project, jumlah history/WS/issues/organizer/cookies/macros/alerts, status Collaborator, daftar `send_to` sinks)
- `get_alerts` — Baca, tambah, atau hapus Event Log alerts
- `manage_settings` — Baca/ubah `Settings` Open Suite & list aturan Upstream Proxy

### 2. Proxy, HTTP & WebSocket History
- `get_proxy_history` — Filter & paginasi HTTP history (`host`, `method`, `status_code`, `search`, `in_scope_only`, `limit`, `offset`)
- `get_http_message` — Full HTTP request, parsed parameters, dan response berdasarkan `entry_number`
- `search_http_history` — Cari regex/substring di seluruh raw request & response
- `annotate_entry` — Tambah/ubah `notes` dan warna `highlight` pada entry history
- `get_websocket_history` — List frame WebSocket (`host`, `direction`, `limit`)

### 3. Target, Site Map & Engagement
- `get_site_map` — Ringkasan Site Map (host, path, method) dari traffic terekam
- `get_scope` — Lihat aturan include/exclude Target Scope
- `update_scope` — Tambah/hapus URL atau site ke/dari Target Scope
- `analyze_target` — Jalankan `TargetAnalysis` (dynamic URLs, static URLs, semua parameter & tipenya)
- `find_content` — Jalankan `ContentFinder` (`comments`, `scripts`, `references`)

### 4. Repeater & Intruder
- `send_http_request` — Kirim HTTP/HTTPS request lewat `HttpClient` (mendukung raw request, structured, follow redirects, session Cookie Jar, dan record ke history)
- `run_intruder_batch` — Batch fuzzer gaya Intruder Sniper (substitusi marker `§PAYLOAD§` dengan daftar payload + grep match)
- `send_to_tool` — Kirim request ke sink tool Open Suite (`repeater`, `intruder`, `comparer`, `decoder`, `organizer`, `sequencer`, dll.)

### 5. Scanner, Dashboard Tasks & Issues
- `get_scan_tasks` — Pantau status & progress task crawl/audit
- `start_scan` — Mulai crawl / active audit pada URL target
- `control_scan_tasks` — `pause_all` atau `resume_all` task di Dashboard
- `get_issues` — List temuan vulnerability (filter severity, host, false positive)
- `create_issue` — Tambah temuan vulnerability manual ke Dashboard & Site Map
- `update_issue` — Tandai false positive, tambah komentar, atau hapus issue

### 6. Collaborator / OAST
- `collaborator_control` — `status`, `start`, `stop`, `generate_payload`, `poll`, `clear`
- `collaborator_interactions` — List interaksi DNS/HTTP/SMTP out-of-band yang tertangkap

### 7. Organizer
- `get_organizer_items` — List item di Organizer (filter status/collection)
- `manage_organizer` — `add` dari history, `update` status/notes/collection, atau `remove`

### 8. Session, Cookie Jar & Macros
- `manage_cookie_jar` — `list`, `set`, `remove`, `clear` cookie di Session Cookie Jar
- `manage_macros` — `list` atau `run` Session Macro berdasarkan nama

### 9. Decoder, Comparer & Sequencer
- `decode_encode` — URL, Base64, Base64URL, Hex, HTML, JWT decode, MD5, SHA1, SHA256, SHA512
- `compare_messages` — Diff baris-per-baris antara dua teks atau dua entry history
- `analyze_tokens` — Analisis entropi Shannon & kualitas keacakan sampel token

### 10. PoC Generators & Reports / Export
- `generate_poc` — Generate HTML PoC untuk `csrf` atau `clickjacking`
- `export_data` — Export `issues_html`, `issues_xml`, `traffic_csv`, `traffic_har`, `items_xml` (langsung atau simpan ke file)

### 11. Discovery, Link Finder, Site Map Compare, TLS Pass-Through, Session Trace, Scripts & Memory
- `extract_links` — Ekstrak link/endpoint tersembunyi dari HTML & JS via `LinkFinder`
- `content_discovery` — Enumerasi path/direktori memakai wordlist via `ContentDiscovery`
- `manage_tls_passthrough` — Lihat/tambah/hapus host TLS Pass-Through (`list`, `add`, `remove`, `set_auto_add`)
- `compare_site_maps` — Bandingkan 2 site map/host untuk deteksi beda akses (`SiteMapCompare`)
- `manage_session_rules` — List aturan session handling & kontrol Session Tracer (`list_rules`, `start_trace`, `stop_trace`, `get_trace`, `clear_trace`)
- `run_custom_action` — Compile & jalankan Java Custom Action via `ScriptEngine` pada entry history
- `get_memory_usage` — Statistik pemakaian RAM Open Suite, ZAP engine, dan browser (`MemoryUse`)

## Cara Build

```powershell
.\build.ps1
# atau dengan nama file output custom jika JAR lama sedang dipakai Open Suite:
.\build.ps1 -OutputName "opensuite-mcp-v1.1.jar"
```
