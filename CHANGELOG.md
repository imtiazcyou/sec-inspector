# Changelog

All notable changes to **SEC Inspector** are documented in this file.

## [2.0.0] - 2026-12-20

### Added
- **Email Header Analyzer (`src/email-headers.mjs`):** 100% client-side RFC 5322 parser for `Received` hop timelines, TLS detection, SPF/DKIM/DMARC authentication verdicts, and `From`/`Reply-To`/`Return-Path` spoofing alignment.
- **QR Code URL Security Scanner (`src/qr-scanner.mjs`):** Local `BarcodeDetector` QR image decoding and payload classification (`url`, `wifi`, `payment`, `action`, `text`) integrated with the URL & Phishing Inspector.
- **Domain Age, CT & IP Intelligence (`src/intel.mjs`):** Live public RDAP domain age/registrar lookup, Certificate Transparency (`crt.sh`) summary with graceful fallback, IPv4/IPv6 private/reserved SSRF protection (`isPrivateOrReservedIp`), IP RDAP lookup, and optional BYOK Google Safe Browsing v4.
- **Security Report Export (`src/report-export.mjs`):** Timestamped JSON schema v2.0.0 export and dedicated `@media print` executive PDF report styling.
- **Internationalization (`src/i18n/index.mjs`):** 6 languages — English (default), Bangla, Spanish, French, Arabic (automatic `dir="rtl"`), and Hindi — with `Intl.NumberFormat` and `Intl.DateTimeFormat`.
- **Premium Dark Navy & Light Theme UI:** Modern dark navy (`#070d19`) with cyan & emerald accents, accessible Light theme toggle, strict CSP meta tag, and zero `innerHTML` DOM rendering.
- **Developer REST API (`api/`):** Zero-dependency Node.js v1 API (`/api/v1/health`, `/inspect/url`, `/audit/domain`, `/inspect/password`, `/analyze/headers`) with sliding-window rate limiting, 64 KB body cap, SSRF guards, strict security headers, optional Bearer auth, and OpenAPI 3.0.3 spec (`api/openapi.yaml`).
- **Browser Extension (`extension/`):** Manifest V3 Chrome & Firefox offline URL inspector requesting only `activeTab` permission.
- **Open-Source Community & Release Files:** `CODE_OF_CONDUCT.md`, GitHub Issue/PR templates, `docs/AUDIT_AND_ROADMAP.md`, `docs/API.md`, and `.github/workflows/release.yml`.

### Hardened & Changed
- Replaced all `innerHTML` assignments in `docs/app.js` with strict `textContent` DOM builders.
- Added in-memory TTL caching (`clearDohCache`) and `try ... finally` timeout cleanup to `src/domain-audit.mjs` and `src/password-audit.mjs`.
- Upgraded `src/url-inspector.mjs` to detect obfuscated IPv4 (decimal/hex/octal), IPv6 literals, private/cloud-metadata SSRF targets, BiDi/zero-width Unicode control characters, URL-encoded open redirects, and oversized inputs.

---

All notable changes to **SecInspector** are documented in this file.

## [1.1.0] - 2026-12-19

### Added
- **True IDN Homograph Detection (`src/punycode.mjs`):** Dependency-free RFC 3492 Punycode decoder, Unicode NFKC + confusable skeleton builder (Cyrillic, Greek, Armenian, Latin-extended, digit/ligature confusables), mixed-script label detector, and per-character Unicode analyzer (`characterAnalysis[]`).
- **New `inspectUrl` Anatomy Fields (backward-compatible):** `anatomy.unicodeHostname`, `anatomy.decodedHostname`, `anatomy.isPunycode`, `anatomy.mixedScript`, and top-level `characterAnalysis[]`.
- **Expanded Verified Brand Allowlist:** Added Rocket (DBBL), Pubali Bank, Eastern Bank, Banglalink, Robi, Netflix, Telegram, plus verified alternate/country domains (`google.com.bd`, `gmail.com`, `fb.com`, `paypal.me`, `icloud.com`, `t.me`, etc.).
- **Additional Phishing Signals:** Open-redirect query parameter detection (`redirect=`, `url=`, `next=`, `return=`), double/excessive percent-encoding detection, `blob:` URI scheme blocking, fragment brand-lure detection, and Bangla phishing lure keywords.
- **Web App Upgrades (`docs/`):** One-click Cyrillic Homograph Attack example chip (`pаypal.com`), visual red character-level homograph highlight, SVG score gauge, decoded Unicode vs. Punycode comparison box, "Copy Report" button, inline SVG favicon, keyboard focus states, and verified 360px mobile layout.
- **Repository Hygiene & CI:** Added GitHub Actions CI (Node 20 & 22), CodeQL static analysis, Dependabot, `SECURITY.md`, `CONTRIBUTING.md`, and `CHANGELOG.md`.

### Fixed
- Fixed Punycode homograph detection where Cyrillic lookalikes like `https://pаypal.com/login` (`xn--pypal-4ve.com`) previously triggered only a generic Punycode warning without decoding back to Unicode or identifying the impersonated brand.
- Prevented Punycode `xn--` hyphens from falsely triggering the hyphen-stuffed domain signal on legitimate internationalized domains (e.g., `münchen.de`).

## [1.0.0] - 2026-12-18

### Added
- Initial release with Phishing URL Inspector, Live Cloudflare/Google DoH Domain & Email Security Auditor (SPF/DMARC/DKIM/CAA/DNSSEC), Privacy-Safe HIBP k-Anonymity Password Checker, bilingual EN/বাংলা UI, and custom banner.

