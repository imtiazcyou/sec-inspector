<p align="center">
  <img src="./assets/banner.png" alt="SecInspector — Open-Source Website, Email & Phishing Link Security Checker" width="100%" />
</p>

<h1 align="center">SecInspector</h1>

<p align="center">
  <strong>Open-Source Website, Email &amp; Phishing Link Security Checker</strong><br />
  100% Browser-Side · Zero Dependencies · Zero Paid API Keys · Bilingual (English &amp; বাংলা)
</p>

<p align="center">
  <a href="https://imtiazcyou.github.io/sec-inspector/"><strong>Launch Live Web App ↗</strong></a> ·
  <a href="#features">Features</a> ·
  <a href="#sample-verification-results">Verification Results</a> ·
  <a href="#javascript-api">JavaScript API</a> ·
  <a href="#ethical--authorized-use">Ethical Use</a>
</p>

---

## Features

### 1. Phishing, Brand-Impersonation & True IDN Homograph Inspector (100% Offline)
- **Never fetches or visits suspicious URLs** — all parsing and analysis run locally in your browser or Node.js.
- **True IDN Homograph Detection (RFC 3492 Punycode Decoder):** Decodes every `xn--` label back to Unicode, detects mixed-script labels (e.g., Latin + Cyrillic), builds NFKC confusable skeletons (Cyrillic, Greek, Armenian, Latin-extended, digit/ligature lookalikes), and returns **character-level analysis** (`characterAnalysis[]`) identifying each spoofed glyph, Unicode code point, script, and the Latin letter it imitates.
- **Bangladesh + Global Verified Brand Registry:** Protects bKash, Nagad, Rocket (DBBL), Upay, Dutch-Bangla Bank, Sonali Bank, BRAC Bank, City Bank, Islami Bank, Pubali Bank, Eastern Bank, NIDW, Daraz, Pathao, Grameenphone, Banglalink, Robi, Google, Facebook, Instagram, WhatsApp, PayPal, Binance, GitHub, Microsoft, Apple, Amazon, Netflix, and Telegram — with explicit verified official-domain allowlists (`google.com.bd`, `gmail.com`, `fb.com`, `paypal.me`, etc.) to prevent false positives.
- **Structural Phishing Signals:** Detects `@` credential/redirect tricks, raw IPv4/IPv6 hosts, open-redirect query parameters (`redirect=`, `url=`, `next=`), double/excessive percent-encoding, URL shorteners, frequently abused TLDs, unencrypted HTTP login links, English & Bangla lure keywords, and dangerous `javascript:` / `data:` / `blob:` schemes.

### 2. Live Domain & Email Security Auditor (Cloudflare / Google DoH)
- Queries live `A`, `AAAA`, `MX`, `NS`, `TXT`, `CAA`, `_dmarc.<domain>`, and common DKIM selectors via **Cloudflare DoH** with automatic fallback to **Google DoH**.
- Audits **SPF**, **DMARC**, **DKIM**, **CAA**, and **DNSSEC (`AD` flag)**, grades domains **A+ to F**, and generates **copy-paste DNS fix records**.

### 3. Privacy-Safe Password Strength & Breach Inspector
- Computes offline effective entropy (bits) and estimated crack times locally.
- Checks the live **Have I Been Pwned k-anonymity API**: SHA-1 is computed locally and **only the first 5 hex characters** are transmitted (`Add-Padding: true`).

---

## Sample Verification Results

| Inspected URL | Verdict | Score | Impersonated Brand / Notes |
| --- | --- | --- | --- |
| `https://www.paypal.com` | **Low** | `0/100` | None (Verified Official) |
| `https://imtiaz.cyou` | **Low** | `0/100` | None |
| `https://google.com.bd` | **Low** | `0/100` | None (Official Allowlist) |
| `https://münchen.de` | **Medium** | `26/100` | None (Benign IDN Caution Only) |
| `https://paypa1.com/signin` | **High** | `65/100` | **PayPal** (`lookalike-confusable`) |
| `https://pаypal.com/login` (Cyrillic `а` U+0430) | **High** | `100/100` | **PayPal** (`homograph`, mixed script) |
| `https://xn--pypal-4ve.com/login` | **High** | `100/100` | **PayPal** (`homograph`, decoded to `pаypal.com`) |
| `https://аpple.com` (Cyrillic `а` U+0430) | **High** | `100/100` | **Apple** (`homograph`, mixed script) |
| `https://bkаsh.com/login` (Cyrillic `а` U+0430) | **High** | `100/100` | **bKash** (`homograph`, mixed script) |
| `https://login.bkash.com.evil.tk/verify-pin` | **High** | `100/100` | **bKash** (`brand-in-subdomain`) |
| `http://nagad-bonus-claim.xyz/otp` | **High** | `100/100` | **Nagad** (`brand-combo-domain`) |
| `https://bkash.com@192.168.1.50/login` | **High** | `95/100` | `@` redirect trick + Raw IP host |
| `javascript:alert(1)` / `data:text/html,...` | **High** | `95/100` | Dangerous non-web URI scheme |

> **Honest Note:** Offline heuristic checks never claim a link is "100% safe." A clean-looking domain can still host malicious content, and URL shorteners are flagged without expanding redirects because SecInspector never fetches inspected URLs.

---

## JavaScript API

Zero runtime dependencies — works in Node.js 20+ and modern browsers:

```js
import { inspectUrl, auditDomain, auditPassword } from "./src/index.mjs";

// 1. Offline URL & Homograph Inspection
const urlReport = inspectUrl("https://xn--pypal-4ve.com/login");
console.log(urlReport.verdict, urlReport.score);              // "high", 100
console.log(urlReport.anatomy.unicodeHostname);               // "pаypal.com"
console.log(urlReport.anatomy.isPunycode, urlReport.anatomy.mixedScript); // true, true
console.log(urlReport.impersonation);                         // { brandName: "PayPal", officialDomain: "paypal.com", type: "homograph", ... }
console.log(urlReport.characterAnalysis);                     // [{ char: "а", codePoint: "U+0430", script: "Cyrillic", imitates: "a", ... }]

// 2. Live DNS-over-HTTPS Domain & Email Security Audit
const domainReport = await auditDomain("github.com");
console.log(domainReport.grade, domainReport.score);

// 3. Privacy-Safe Password Strength + HIBP k-Anonymity Breach Count
const pwdReport = await auditPassword("correct-horse-battery-staple");
console.log(pwdReport.entropyBits, pwdReport.breach);
```

---

## Development & Verification

```bash
npm test              # Run Node built-in unit test suite
npm run verify:live   # Live verification against Cloudflare/Google DoH & HIBP
npm run sync:docs     # Sync src/*.mjs and banner into docs/ for GitHub Pages
```

---

## Ethical & Authorized Use

SecInspector is built strictly for **defensive security, education, and awareness**.
- URL inspection is **100% offline/local** — suspicious links are never visited or fetched.
- Domain audits query only **public read-only DNS records** via DNS-over-HTTPS.
- Password breach checks use **k-anonymity** (5-char SHA-1 prefix only).
- Never scan, probe, or test systems without explicit authorization. See [SECURITY.md](./SECURITY.md) for vulnerability disclosure.

---

## Author & License

Created by **Md Imtiaz** ([@imtiazcyou](https://github.com/imtiazcyou)) — [imtiaz.cyou](https://imtiaz.cyou)  
*MD IMTIAZ — Build Smart. Stay Secure. Think Ahead. Keep Innovating.*

Licensed under the [MIT License](./LICENSE).
