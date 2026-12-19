# Security Policy

## Scope & Ethical Use

**SecInspector** is a read-only defensive security and awareness tool:
- **URL Inspector:** Runs 100% offline/locally. It never fetches, resolves, or visits inspected URLs.
- **Domain & Email Audit:** Queries only public, read-only DNS records via standard DNS-over-HTTPS resolvers (Cloudflare DoH / Google DoH).
- **Password Breach Check:** Computes SHA-1 locally in the browser/Node and transmits only the first 5 hex characters (k-anonymity) with `Add-Padding: true`.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.1.x   | Yes       |
| 1.0.x   | Security fixes only |

## Reporting a Vulnerability

If you discover a security vulnerability (such as an XSS bug in `docs/`, a Punycode parser crash/DoS, or a bypass in homograph detection):
1. **Do not** disclose exploit details publicly before a fix is available.
2. Open a private GitHub Security Advisory on [imtiazcyou/sec-inspector](https://github.com/imtiazcyou/sec-inspector/security/advisories/new) or contact **Md Imtiaz** via [imtiaz.cyou](https://imtiaz.cyou).
3. Include minimal reproduction steps and the affected module/version.

We aim to acknowledge reports within 48 hours and release a patch promptly.
