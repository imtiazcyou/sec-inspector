# Changelog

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
