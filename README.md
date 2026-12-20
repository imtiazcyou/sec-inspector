<p align="center">
  <img src="./assets/banner.png" alt="SEC Inspector — Inspect. Detect. Protect." width="100%" />
</p>

# SEC Inspector

> **Inspect. Detect. Protect.**  
> Built by **Md. Imtiaz** ([github.com/imtiazcyou](https://github.com/imtiazcyou))

An open-source, privacy-first, internationally accessible defensive cybersecurity platform — available as a **100% static Web App** (GitHub Pages), a **zero-dependency Developer REST API**, and a **Manifest V3 Browser Extension** (Chrome & Firefox).

Live Web App: **https://imtiazcyou.github.io/sec-inspector/**

---

## Core Capabilities (v2.0)

| Module | What It Inspects | Execution Model |
| --- | --- | --- |
| **URL & Phishing Inspector** | RFC 3492 Punycode & Cyrillic/Greek/Armenian IDN homographs, BD + Global brand impersonation, obfuscated IPv4 (decimal/hex/octal), IPv6/private SSRF targets, BiDi/zero-width chars, `@` userinfo tricks, shorteners, open redirects, dangerous schemes | **100% Offline (Local)** |
| **QR Code URL Scanner** | Local QR image decoding (`BarcodeDetector`) + payload classifier (`https:`, `WIFI:`, `upi:`, `tel:`, `sms:`, `javascript:`, `data:`) routed into the URL Inspector | **100% Offline (Local)** |
| **Domain & Email Security Auditor** | Live DNS-over-HTTPS (Cloudflare + Google fallback, TTL cached): SPF, DMARC, common DKIM selectors, CAA, DNSSEC (AD flag), A/AAAA/MX/NS/TXT | **Public DoH** |
| **Threat Intelligence** | Domain Age & Registrar (RDAP `rdap.org`), Certificate Transparency (`crt.sh`), IP Network/ASN Intel with IPv4/IPv6 SSRF blocking, optional BYOK Google Safe Browsing v4 | **Public APIs (Best-Effort)** |
| **Email Header Analyzer** | RFC 5322 `Received` hop chain (chronological order, hop delays, TLS markers, IPs), `Authentication-Results` / ARC (SPF/DKIM/DMARC), `From`/`Reply-To`/`Return-Path` spoofing alignment | **100% Offline (Local)** |
| **Password & Breach Inspector** | Offline entropy & crack-time estimation + Have I Been Pwned **SHA-1 k-anonymity** (only first 5 hash chars leave your device) | **Local + k-Anonymity** |
| **Internationalization & Reports** | 6 languages: **English (default), Bangla, Spanish, French, Arabic (automatic RTL), Hindi**; Dark Navy & Light themes; **JSON & Print-to-PDF** report export | **100% Local** |

---

## Honest Limitations & Security Principles

- **No 100% detection claim:** Offline heuristics and public DNS/RDAP signals reduce phishing and spoofing risk but can never guarantee a website or email is 100% safe.
- **Static browser constraints:** The GitHub Pages web app never fetches arbitrary untrusted URLs or follows live HTTP redirects from a privileged server. Public RDAP (`rdap.org`) and CT (`crt.sh`) APIs may rate-limit or restrict CORS for certain TLDs; SEC Inspector reports errors honestly and never fabricates intelligence.
- **Optional Google Safe Browsing v4:** Offered strictly as BYOK (Bring Your Own Key). Your key is sent only to `safebrowsing.googleapis.com` and is never stored.
- **Ethical & defensive use only:** Read-only defensive awareness and forensics tool.

---

## Quick Start

### 1. Run Tests & Sync Web App
```bash
git clone https://github.com/imtiazcyou/sec-inspector.git
cd sec-inspector
npm test
npm run sync:docs
```

### 2. Run the Developer REST API (Zero Dependencies)
```bash
npm run start:api
# Optional Bearer authentication:
SEC_INSPECTOR_API_KEY="your-secret" PORT=8787 npm run start:api
```
See [docs/API.md](./docs/API.md) and [api/openapi.yaml](./api/openapi.yaml) for full endpoint documentation, rate limiting, and SSRF protections.

### 3. Load the Browser Extension (Chrome / Firefox — Manifest V3)
- Requests **only `activeTab`** permission and runs 100% offline.
- See [extension/README.md](./extension/README.md) for unpacked installation steps.

---

## Architecture & Audit
- [docs/AUDIT_AND_ROADMAP.md](./docs/AUDIT_AND_ROADMAP.md) — Full v1.1.0 security audit & v2.0 technical roadmap
- [SECURITY.md](./SECURITY.md) — Security architecture & responsible disclosure policy
- [CONTRIBUTING.md](./CONTRIBUTING.md) — Contribution & translation guidelines

## License
MIT © [Md. Imtiaz](https://github.com/imtiazcyou)
