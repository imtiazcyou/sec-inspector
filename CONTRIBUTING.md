# Contributing to SecInspector

Thank you for helping improve **SecInspector**!

## Development Setup

SecInspector has **zero runtime dependencies** and runs on Node.js 20+ and modern browsers.

```bash
git clone https://github.com/imtiazcyou/sec-inspector.git
cd sec-inspector
npm test
```

## Project Layout

- `src/punycode.mjs` — Dependency-free RFC 3492 Punycode decoder, script classifier & confusable skeleton builder
- `src/url-inspector.mjs` — Offline phishing, homograph & brand-impersonation inspector
- `src/domain-audit.mjs` — Live Cloudflare/Google DoH SPF/DMARC/DKIM/CAA/DNSSEC auditor
- `src/password-audit.mjs` — Local entropy & HIBP k-anonymity password checker
- `docs/` — Static GitHub Pages web app (`docs/lib/` is synced from `src/`)
- `test/` — Node built-in test runner suite (`node --test`)

## Contribution Guidelines

1. **Keep zero runtime dependencies** and ensure all `src/*.mjs` modules work identically in Node.js 20+ and browsers.
2. **Sync `docs/lib/`** after editing any file in `src/` by running `npm run sync:docs`.
3. **Preserve backward compatibility** for `inspectUrl`, `auditDomain`, and `auditPassword`.
4. **Provide bilingual strings** (English and natural বাংলা) for every user-facing signal or UI label.
5. **Verified domains only:** When adding a brand to `PROTECTED_BRANDS`, include only verified official domains in `officialDomains`.
6. **Run `npm test`** before opening a pull request.
