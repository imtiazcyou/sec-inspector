import { inspectUrl } from "./lib/url-inspector.mjs";

const form = document.getElementById("ext-form");
const urlInput = document.getElementById("ext-url");
const output = document.getElementById("ext-output");

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function render(rawUrl) {
  clear(output);
  try {
    const res = inspectUrl(rawUrl);
    const card = document.createElement("div");
    card.className = "ext-card";

    const row = document.createElement("div");
    row.className = "verdict-row v-" + res.verdict;
    row.textContent = res.verdict.toUpperCase() + " RISK — " + res.score + "/100";
    card.appendChild(row);

    const host = document.createElement("div");
    host.textContent = "Domain: " + (res.anatomy.unicodeHostname || res.anatomy.hostname || res.anatomy.protocol);
    card.appendChild(host);

    for (const sig of res.signals.slice(0, 6)) {
      const item = document.createElement("div");
      item.className = "sig-item " + (sig.severity || "info");
      item.textContent = sig.titleEn;
      card.appendChild(item);
    }
    output.appendChild(card);
  } catch (err) {
    const errDiv = document.createElement("div");
    errDiv.className = "ext-card v-high";
    errDiv.textContent = err.message;
    output.appendChild(errDiv);
  }
}

form.addEventListener("submit", (e) => {
  e.preventDefault();
  render(urlInput.value);
});

const browserApi = globalThis.browser || globalThis.chrome;
if (browserApi?.tabs?.query) {
  browserApi.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const activeUrl = tabs?.[0]?.url;
    if (activeUrl && /^https?:/i.test(activeUrl)) {
      urlInput.value = activeUrl;
      render(activeUrl);
    }
  });
}
