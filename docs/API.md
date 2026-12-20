# SEC Inspector v2.0 — Public Developer API

The SEC Inspector Developer API is a zero-dependency Node.js REST service (`api/server.mjs`) sharing the exact same core inspection modules as the web application.

## Quick Start

```bash
# Start locally on http://127.0.0.1:8787
npm run start:api

# Optional: require Bearer authentication
SEC_INSPECTOR_API_KEY="your-strong-secret" PORT=8787 npm run start:api
```

## Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/v1/health` | Service health & version metadata |
| `POST` | `/api/v1/inspect/url` | Offline phishing URL, IDN homograph, obfuscated IP & redirect inspection |
| `POST` | `/api/v1/audit/domain` | Live DoH SPF/DMARC/DKIM/CAA/DNSSEC audit + optional `includeIntel: true` (RDAP/CT/IP) |
| `POST` | `/api/v1/inspect/password` | Offline password entropy & crack-time analysis *(do not send real production passwords over untrusted networks)* |
| `POST` | `/api/v1/analyze/headers` | Offline RFC 5322 email header hop & spoofing analyzer |

## Example Requests

```bash
curl -s http://127.0.0.1:8787/api/v1/health

curl -s -X POST http://127.0.0.1:8787/api/v1/inspect/url \
  -H "Content-Type: application/json" \
  -d '{"url":"https://xn--aypal-c5e.com/login"}'
```

## Built-In Security Controls
- **Rate Limiting:** Sliding-window per-IP limiter (default: 60 requests / 60s, returns `429` with `Retry-After`).
- **Payload Cap:** Strict 64 KB JSON body limit (returns `413`).
- **SSRF & DNS Rebinding Guards:** Blocks `localhost`, `.local`, `.internal`, and private/reserved IPv4/IPv6 ranges. Never fetches arbitrary user-provided URLs.
- **Security Headers:** `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- **Optional Auth:** Constant-time `Bearer` token validation when `SEC_INSPECTOR_API_KEY` is set.

Full OpenAPI 3.0.3 schema: `api/openapi.yaml`.
