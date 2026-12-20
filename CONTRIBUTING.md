# Contributing to SEC Inspector

Thank you for helping improve **SEC Inspector ("Inspect. Detect. Protect.")**!

## Development Workflow
1. Fork the repository and create a feature branch from `main` (never push directly to `main`).
2. Keep zero external runtime dependencies in `src/` and `api/`.
3. After editing any file in `src/`, sync browser & extension copies:
   ```bash
   npm run sync:docs
   ```
4. Run the full automated test suite and syntax checks:
   ```bash
   npm test
   node --check docs/app.js api/server.mjs extension/popup.js
   ```

## Adding or Improving Translations
- All locales live in `src/i18n/index.mjs` (`en`, `bn`, `es`, `fr`, `ar`, `hi`).
- Every new key must be added to all supported locales (enforced automatically by `test/v2-platform.test.mjs`).

## Security & Honesty Standards
- Never introduce `innerHTML`, `eval`, or unsafe DOM sinks.
- Never fabricate threat intelligence or claim 100% phishing detection.
- Follow the [Code of Conduct](./CODE_OF_CONDUCT.md).
