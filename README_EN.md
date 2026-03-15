# SSRFinder — Burp Suite Extension

> Version 1.0 &nbsp;|&nbsp; Jython 2.7 &nbsp;|&nbsp; Burp Suite Extender API

A **passive SSRF (Server-Side Request Forgery) scanner** extension for Burp Suite. It automatically monitors Proxy traffic, identifies potential SSRF parameters, and sends test requests with unique callback identifiers to help security testers discover SSRF vulnerabilities efficiently.

---

## Features

### Dual Callback Modes

| Mode | Identification | Payload Example |
|------|---------------|-----------------|
| **Domain mode** | Incrementing numeric subdomain | `1.callback.dnslog.cn`, `2.callback.dnslog.cn` |
| **IP mode** | Incrementing numeric path | `http://1.2.3.4:8080/1`, `http://1.2.3.4:8080/2` |

### Smart Format Preservation

The plugin detects the format of the original parameter value and generates payloads in the same format, preventing test failures caused by format mismatch:

| Original Value | Domain Mode Payload | IP Mode Payload |
|---------------|--------------------|--------------------|
| `abc.com` | `1.dnslog.cn` | `1.2.3.4/1` |
| `http://abc.com/api` | `http://1.dnslog.cn/` | `http://1.2.3.4/1` |
| `https://abc.com` | `https://1.dnslog.cn/` | `https://1.2.3.4/1` |
| `//cdn.example.com` | `//1.dnslog.cn/` | `//1.2.3.4/1` |
| `ftp://files.corp` | `ftp://1.dnslog.cn/` | `ftp://1.2.3.4/1` |
| `\\fileserver\share` | `\\1.dnslog.cn\` | `\\1.2.3.4\1` |

### Multi-Dimensional Value Detection

Beyond parameter name matching, the plugin performs intelligent value-based detection:

- **Absolute URLs**: `http://`, `https://`, `ftp://`, `gopher://`, `dict://`, `file:///`, and any scheme
- **Protocol-relative URLs**: `//example.com/path`
- **UNC paths**: `\\server\share` (SMB SSRF / NTLM Relay)
- **IPv4 addresses**: `10.0.0.1`, `192.168.1.1:8080`
- **IPv6 addresses**: `[::1]`, `[2001:db8::1]:443`
- **localhost**: `localhost`, `localhost:3000/api`
- **host:port**: `internal.server:8080`
- **Bare domains** (TLD-validated): `evil.com`, `api.internal`
- **@ bypass patterns**: `user@evil.com:8080`, `user@evil.com/admin`
- **Email exclusion**: Pure email addresses like `admin@example.com` are automatically excluded to prevent false positives

### Supported Parameter Types

- URL query parameters (`?key=value`)
- POST form parameters (`application/x-www-form-urlencoded`)
- JSON body parameters (`application/json`, with recursive scanning of arbitrarily nested structures)

### Wildcard Blacklist / Whitelist

Flexible scan scope control with `*` wildcard support:

| Pattern | Matches | Does Not Match |
|---------|---------|----------------|
| `*.example.com` | `sub.example.com`, `a.b.example.com` | `example.com` |
| `example.com` | `example.com` (exact) | `sub.example.com` |
| `*example*` | `myexample-site`, `example.com` | — |
| `*.*.cn` | `a.b.cn` | `single.cn` |
| `10.0.*` | `10.0.1.1`, `10.0.255.3` | `10.1.0.1` |

- **Blacklist takes priority** over whitelist
- Empty whitelist means all domains are in scope

### Request / Response Logging

- Log table records each test: index, method, URL, parameter name, payload, status code, and timestamp
- Click any row to inspect the full request and response in Burp's built-in message editor
- Clear log and clear deduplication cache at any time

### Additional

- **Deduplication**: Each unique `(host, path, param_name, param_type)` combination is tested only once
- **Concurrency control**: Up to 10 concurrent test threads
- **Safe isolation**: Only listens to Proxy traffic — will not recursively scan its own test requests
- **60+ built-in parameter names**: Covers `url`, `redirect`, `callback`, `fetch`, `proxy`, `webhook`, and many more

---

## Installation

### Prerequisites

- Burp Suite Professional / Community
- Jython 2.7 Standalone JAR ([download](https://www.jython.org/download))

### Steps

1. **Configure Jython environment**
   - Open Burp Suite → `Extender` → `Options`
   - Under `Python Environment`, select the Jython Standalone JAR file path

2. **Load the extension**
   - Open Burp Suite → `Extender` → `Extensions` → `Add`
   - Extension Type: **Python**
   - Extension File: select `SSRFinder.py`

3. Once loaded, a new **SSRF Scanner** tab will appear in Burp's top tab bar

---

## Usage

1. Switch to the **SSRF Scanner** tab
2. Configure settings:
   - Choose **Callback Type** (Domain mode / IP mode)
   - Enter **Callback Address**
     - Domain mode: `callback.dnslog.cn`
     - IP mode: `1.2.3.4:8080`
   - Optionally set **Scan Whitelist** and **Scan Blacklist** (comma-separated, `*` wildcard supported)
3. Click **Start Scan**
4. Browse the target website normally (traffic must pass through Burp Proxy)
5. The plugin automatically identifies potential SSRF parameters and sends test requests
6. Review all test records in the log table; click a row to view full request/response packets
7. Check your DNSLog / HTTP Log platform to see if any callback requests were received

---

## UI Overview

```
┌─────────────────────────────────────────────────────────┐
│  SSRF Passive Scanner Configuration                      │
│  Callback Type: (●) Domain  ( ) IP        [ Start Scan ] │
│  Callback Addr: [callback.dnslog.cn_______________]      │
│  Whitelist:     [*.target.com_____________________]      │
│  Blacklist:     [*.gov.cn, *.edu.cn_______________]      │
│  [ Clear Log ] [ Clear Cache ]  Status: Running | 42     │
├─────────────────────────────────────────────────────────┤
│  #  │ Method │ URL           │ Param │ Payload  │ Status │
│  1  │ GET    │ /api/fetch    │ url   │ 1.dns…   │ 200    │
│  2  │ POST   │ /webhook      │ JSON:…│ 2.dns…   │ 302    │
├─────────────────────────────────────────────────────────┤
│  [ Request ]  [ Response ]                               │
│  Full request/response viewer (Burp MessageEditor)       │
└─────────────────────────────────────────────────────────┘
```

---

## Important Notes

- This plugin requires an external callback platform (e.g., dnslog.cn, Burp Collaborator, ceye.io) to confirm SSRF hits
- Configure blacklist/whitelist properly to avoid sending test requests to unrelated hosts
- The plugin only triggers when requests pass through Burp Proxy — make sure target traffic is proxied
- Clearing the cache will cause previously scanned parameters to be tested again

---

## File Structure

```
├── SSRFinder.py   # Main extension file
├── README.md                 # 中文说明文档 (Chinese)
└── README_EN.md              # English documentation
```

---

## License

MIT License
