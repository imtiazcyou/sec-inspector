# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| 2.0.x | Yes |
| 1.1.x | Security fixes only |

## Security Architecture

- **Zero Unsafe DOM Sinks:** The web UI and browser extension render all untrusted inputs via `textContent` only (zero `innerHTML`) with a strict Content-Security-Policy meta tag.
- **No Arbitrary Server-Side URL Fetching (SSRF Protection):** The Developer API never fetches arbitrary user-provided URLs. Domain auditing enforces strict hostname validation and blocks `localhost`, `.local`, `.internal`, and private/reserved IPv4 & IPv6 ranges (`isPrivateOrReservedIp`).
- **API Hardening:** Sliding-window per-IP rate limiting, 64 KB JSON body cap, constant-time Bearer token comparison (`SEC_INSPECTOR_API_KEY`), and strict response headers (`CSP`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`).
- **Privacy by Design:** URL, QR, and Email Header inspections run 100% locally. Password breach checks use HIBP SHA-1 k-anonymity (5-char hash prefix only).
- **Minimum Extension Permissions:** The Manifest V3 browser extension requests only `activeTab`.

## Reporting a Vulnerability

Please report security vulnerabilities responsibly via GitHub Security Advisories at:
https://github.com/imtiazcyou/sec-inspector/security/advisories/new

Do not open public issues for unpatched vulnerabilities. We aim to acknowledge reports within 48 hours.
