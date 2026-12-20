# SEC Inspector Browser Extension (Chrome & Firefox — Manifest V3)

100% offline phishing URL, IDN homograph, and brand impersonation inspector for your browser toolbar.

## Privacy & Minimum Permissions
- Requests **only `activeTab`** permission (reads the current tab's URL only when you click the extension icon).
- **Zero background tracking, zero telemetry, zero remote requests.**

## Load Unpacked (Chrome / Edge / Brave)
1. Run `npm run sync:docs` from the repo root to ensure `extension/lib/` is up to date.
2. Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select the `extension/` directory.

## Load Temporarily (Firefox)
1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on...** and select `extension/manifest.json`.
