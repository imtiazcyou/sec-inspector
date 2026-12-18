<p align="center">
  <img src="./assets/banner.png" alt="SecInspector — Open-Source Website, Email & Phishing Link Security Checker" width="100%" />
</p>

<h1 align="center">SecInspector</h1>

<p align="center">
  <strong>Open-Source Website, Email &amp; Phishing Link Security Checker</strong><br />
  100% Browser-Side · Zero Paid API Keys · Live DNS-over-HTTPS · Bilingual (English &amp; বাংলা)
</p>

<p align="center">
  <a href="https://imtiazcyou.github.io/sec-inspector/"><strong>Launch Live Web App ↗</strong></a> ·
  <a href="#features">Features</a> ·
  <a href="#javascript-api">JavaScript API</a> ·
  <a href="#ethical--authorized-use">Ethical Use</a>
</p>

---

## Why SecInspector?

Everyday users and developers face two constant security problems:
1. **Phishing & brand-impersonation links** targeting Bangladesh MFS/banks (bKash, Nagad, DBBL, Sonali Bank, BRAC Bank, City Bank, NIDW, Daraz) and global platforms (Google, PayPal, Binance, GitHub, Microsoft).
2. **Misconfigured email & domain DNS security** (missing or weak SPF, DMARC, DKIM, CAA, DNSSEC) that leaves websites open to email spoofing.

**SecInspector** runs directly in the browser (and as a zero-dependency Node.js ES module) using public **Cloudflare/Google DNS-over-HTTPS** and the **Have I Been Pwned k-anonymity API**, requiring **zero backend servers and zero paid API keys**.

---

## Features

### 1. Phishing & Suspicious URL Inspector (Offline Heuristic Engine)
- Full **URL anatomy breakdown**: protocol, userinfo (`@`), subdomain, registrable domain (with multi-part `.com.bd` / `.gov.bd` support), TLD, path, and query parameters.
- **Bangladesh + Global Brand Lookalike & Typosquatting Detector**: normalized Levenshtein distance, homoglyph/confusable normalization, and brand-in-subdomain detection (e.g., `login.bkash.com.evil.tk`, `nagad-bonus-claim.xyz`, `paypa1.com`).
- Flags Punycode/IDN (`xn--`), raw IP hosts, `@` credential/redirect tricks, URL shorteners, frequently abused TLDs, unencrypted HTTP login links, and dangerous `javascript:` / `data:` schemes.
- Clear **Low / Medium / High** risk verdict, 0–100 score, and bilingual (**English + বাংলা**) guidance.

### 2. Live Domain & Email Security Auditor (Real DNS-over-HTTPS)
- Queries live `A`, `AAAA`, `MX`, `NS`, `TXT`, `CAA`, `_dmarc.<domain>`, and common DKIM selectors (`google`, `default`, `selector1`, `selector2`, `k1`, `mail`, `dkim`) via **Cloudflare DoH** with automatic fallback to **Google DoH**.
- Parses **SPF** (`-all`, `~all`, `?all`, `+all`, multiple-SPF RFC check, 10-DNS-lookup limit), **DMARC** (`p=reject/quarantine/none`, `rua`, `pct`), **CAA**, and **DNSSEC** (`AD` flag).
- Computes an **A+ to F** grade and generates **copy-paste ready DNS records** to fix missing protections.

### 3. Privacy-Safe Password Strength & Breach Inspector
- Computes offline effective entropy (bits), character pool, pattern/common-word penalties, and estimated crack time (fast GPU hash vs. slow Argon2/bcrypt KDF).
- Checks the live **Have I Been Pwned Pwned Passwords k-anonymity API**: SHA-1 is computed locally using Web Crypto API, and **only the first 5 hex characters** leave your device (with `Add-Padding: true`).

---

## JavaScript API

SecInspector has **zero runtime dependencies** and works in Node.js 20+ and modern browsers:

```js
import { inspectUrl, auditDomain, auditPassword } from "./src/index.mjs";

// 1. Inspect a suspicious URL offline
const urlReport = inspectUrl("https://login.bkash.com.evil.tk/verify-pin");
console.log(urlReport.verdict, urlReport.score, urlReport.impersonation);

// 2. Run a live DNS-over-HTTPS domain & email security audit
const domainReport = await auditDomain("github.com");
console.log(domainReport.grade, domainReport.score, domainReport.checks.dmarc);

// 3. Audit password strength + privacy-safe HIBP k-anonymity breach count
const pwdReport = await auditPassword("correct-horse-battery-staple");
console.log(pwdReport.entropyBits, pwdReport.breach);
```

---

## Development & Verification

```bash
# Run unit test suite (Node built-in test runner)
npm test

# Run live verification against Cloudflare/Google DoH & HIBP k-anonymity API
npm run verify:live

# Sync src/ modules & banner into docs/ for GitHub Pages
npm run sync:docs
```

---

## Ethical & Authorized Use

SecInspector is built strictly for **defensive security, education, and awareness**.
- URL inspection runs 100% locally in your browser without fetching or visiting suspicious URLs.
- Domain audits query only **public read-only DNS records** via standard DNS-over-HTTPS resolvers.
- Password breach checks use **k-anonymity** (5-character SHA-1 prefix only) so plaintext passwords and full hashes never leave your device.
- Never use security tools to scan, probe, or test systems without explicit authorization.

---

## Author & License

Created by **Md Imtiaz** ([@imtiazcyou](https://github.com/imtiazcyou))  
*MD IMTIAZ — Build Smart. Stay Secure. Think Ahead. Keep Innovating.*

Licensed under the [MIT License](./LICENSE).
