/**
 * SEC Inspector v2.0 — Browser Application Controller
 * Strictly ZERO innerHTML / outerHTML / insertAdjacentHTML (DOM-XSS safe via textContent only).
 * Author: Md. Imtiaz (https://github.com/imtiazcyou/sec-inspector)
 */

import {
  inspectUrl,
  auditDomain,
  auditPassword,
  analyzeEmailHeaders,
  SAMPLE_PHISHING_HEADER,
  SAMPLE_LEGIT_HEADER,
  gatherDomainIntel,
  checkGoogleSafeBrowsing,
  decodeQrFromImageSource,
  analyzeQrPayload,
  buildSecurityReport,
  serializeSecurityReport
} from "./lib/index.mjs";
import { t, getLocaleMeta, formatNumber, formatDate } from "./lib/i18n/index.mjs";

// Safe DOM builder — exclusively uses textContent, never innerHTML
function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "className") node.className = String(v);
    else if (k === "text") node.textContent = String(v);
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
    else node.setAttribute(k, String(v));
  }
  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child === null || child === undefined || child === false) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function clearNode(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

// Persistent state (Language & Theme)
let currentLang = "en";
let currentTheme = "dark";
try {
  const savedLang = localStorage.getItem("sec_inspector_lang");
  if (savedLang) currentLang = getLocaleMeta(savedLang).code;
  const savedTheme = localStorage.getItem("sec_inspector_theme");
  if (savedTheme === "light" || savedTheme === "dark") currentTheme = savedTheme;
} catch {
  // ignore storage restriction
}

const langSelect = document.getElementById("lang-select");
const themeToggle = document.getElementById("theme-toggle");
const themeLabel = document.getElementById("theme-label");

function applyTheme(theme) {
  currentTheme = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", currentTheme);
  themeLabel.textContent = currentTheme === "dark" ? t(currentLang, "themeLight") : t(currentLang, "themeDark");
  try {
    localStorage.setItem("sec_inspector_theme", currentTheme);
  } catch {
    // ignore
  }
}

function applyLanguage(langCode) {
  const meta = getLocaleMeta(langCode);
  currentLang = meta.code;
  document.documentElement.lang = meta.code;
  document.documentElement.dir = meta.dir;
  langSelect.value = meta.code;

  for (const node of document.querySelectorAll("[data-i18n]")) {
    node.textContent = t(currentLang, node.getAttribute("data-i18n"));
  }
  for (const node of document.querySelectorAll("[data-i18n-placeholder]")) {
    node.setAttribute("placeholder", t(currentLang, node.getAttribute("data-i18n-placeholder")));
  }
  applyTheme(currentTheme);
  try {
    localStorage.setItem("sec_inspector_lang", currentLang);
  } catch {
    // ignore
  }
}

langSelect.addEventListener("change", () => applyLanguage(langSelect.value));
themeToggle.addEventListener("click", () => applyTheme(currentTheme === "dark" ? "light" : "dark"));

// Tab navigation
const tabButtons = Array.from(document.querySelectorAll(".tab-btn"));
const panels = {
  url: document.getElementById("panel-url"),
  domain: document.getElementById("panel-domain"),
  headers: document.getElementById("panel-headers"),
  password: document.getElementById("panel-password")
};

function switchTab(tabKey) {
  for (const btn of tabButtons) {
    const isActive = btn.dataset.tab === tabKey;
    btn.classList.toggle("active", isActive);
    btn.setAttribute("aria-selected", String(isActive));
  }
  for (const [k, panel] of Object.entries(panels)) {
    const active = k === tabKey;
    panel.classList.toggle("active", active);
    panel.hidden = !active;
  }
}

for (const btn of tabButtons) {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
}

// Report actions (Copy, Export JSON, Print/PDF)
function downloadJsonReport(filename, reportObj) {
  const blob = new Blob([serializeSecurityReport(reportObj)], { type: "application/json;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = el("a", { href: url, download: filename });
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function buildActionBar(kind, target, data, plainSummary) {
  const copyBtn = el("button", { type: "button", className: "secondary-btn", text: t(currentLang, "copyReport") });
  copyBtn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(plainSummary);
      copyBtn.textContent = t(currentLang, "copied");
      setTimeout(() => { copyBtn.textContent = t(currentLang, "copyReport"); }, 1600);
    } catch {
      copyBtn.textContent = "Clipboard blocked";
    }
  });

  const jsonBtn = el("button", { type: "button", className: "secondary-btn", text: t(currentLang, "exportJson") });
  jsonBtn.addEventListener("click", () => {
    const report = buildSecurityReport(kind, target, data, { locale: currentLang });
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    downloadJsonReport("sec-inspector-" + kind + "-" + stamp + ".json", report);
  });

  const pdfBtn = el("button", { type: "button", className: "secondary-btn", text: t(currentLang, "exportPdf") });
  pdfBtn.addEventListener("click", () => window.print());

  return el("div", { className: "action-bar" }, [copyBtn, jsonBtn, pdfBtn]);
}

function verdictBadge(verdict) {
  const v = String(verdict || "low").toLowerCase();
  const key = v === "high" ? "riskHigh" : v === "medium" ? "riskMedium" : "riskLow";
  const cls = v === "high" ? "badge-high" : v === "medium" ? "badge-medium" : "badge-low";
  return el("span", { className: "badge " + cls, text: t(currentLang, key) });
}

function kvGrid(items) {
  return el(
    "div",
    { className: "kv-grid" },
    items.map(([label, val, mono]) =>
      el("div", { className: "kv-item" }, [
        el("div", { className: "kv-label", text: label }),
        el("div", { className: mono ? "kv-value mono" : "kv-value", text: val === null || val === undefined || val === "" ? "—" : String(val) })
      ])
    )
  );
}

// =========================================================================
// TAB 1: URL & QR PHISHING INSPECTOR
// =========================================================================
const urlForm = document.getElementById("url-form");
const urlInput = document.getElementById("url-input");
const gsbKeyInput = document.getElementById("gsb-key-input");
const urlResults = document.getElementById("url-results");

function renderUrlReport(res, gsbRes = null, qrMeta = null) {
  clearNode(urlResults);
  const isBn = currentLang === "bn";
  const scoreClass = res.verdict === "high" ? "score-high" : res.verdict === "medium" ? "score-medium" : "score-low";
  const summaryText = [
    "SEC Inspector v2.0 — URL Report",
    "Target: " + res.input,
    "Risk Score: " + res.score + "/100 (" + res.verdict.toUpperCase() + ")",
    "Signals: " + (res.signals.map((s) => s.titleEn).join("; ") || "None")
  ].join("\n");

  const topCard = el("div", { className: "result-card" }, [
    el("div", { className: "verdict-header" }, [
      el("div", { className: "verdict-left" }, [
        el("span", { className: "score-pill " + scoreClass, text: formatNumber(currentLang, res.score) + " / 100" }),
        verdictBadge(res.verdict),
        qrMeta ? el("span", { className: "badge badge-info", text: "QR: " + qrMeta.kind.toUpperCase() }) : null
      ]),
      buildActionBar("url", res.input, { urlInspection: res, safeBrowsing: gsbRes, qr: qrMeta }, summaryText)
    ]),
    kvGrid([
      ["Normalized URL", res.normalized, true],
      ["Hostname (ASCII)", res.anatomy.hostname, true],
      ["Unicode / Decoded", res.anatomy.unicodeHostname || res.anatomy.hostname, true],
      ["Registrable Domain", res.anatomy.registrableDomain, true],
      ["Protocol", res.anatomy.protocol, true],
      ["IDN / Mixed Script", (res.anatomy.isPunycode ? "Punycode" : "ASCII") + (res.anatomy.mixedScript ? " (Mixed Script!)" : ""), false]
    ])
  ]);
  urlResults.appendChild(topCard);

  if (gsbRes && (gsbRes.checked || gsbRes.error)) {
    const gsbCard = el("div", { className: "result-card" }, [
      el("h3", { className: "section-heading", text: "Google Safe Browsing v4 (BYOK)" }),
      el("p", {
        className: "muted-text",
        text: gsbRes.error
          ? gsbRes.error
          : gsbRes.flagged
            ? "FLAGGED by Google Safe Browsing: " + gsbRes.matches.map((m) => m.threatType).join(", ")
            : "No threat matches returned by Google Safe Browsing v4 for this URL."
      })
    ]);
    urlResults.appendChild(gsbCard);
  }

  if (Array.isArray(res.characterAnalysis) && res.characterAnalysis.length > 0 && res.characterAnalysis.some((c) => c.suspicious)) {
    const strip = el(
      "div",
      { className: "char-strip" },
      res.characterAnalysis.map((c) =>
        el("span", {
          className: c.suspicious ? "char-box suspicious" : "char-box",
          title: c.script + " (" + c.codePoint + ")",
          text: c.char + (c.suspicious ? " [" + c.script + "]" : "")
        })
      )
    );
    urlResults.appendChild(
      el("div", { className: "result-card" }, [
        el("h3", { className: "section-heading", text: "Homograph Character Analysis" }),
        strip
      ])
    );
  }

  const sigList = el(
    "ul",
    { className: "signal-list" },
    res.signals.map((s) =>
      el("li", { className: "signal-item sev-" + (s.severity || "info") }, [
        el("div", { className: "signal-title", text: (isBn && s.titleBn ? s.titleBn : s.titleEn) + (s.weight ? " (+" + s.weight + ")" : "") }),
        el("div", { className: "signal-detail", text: isBn && s.detailBn ? s.detailBn : s.detailEn })
      ])
    )
  );
  urlResults.appendChild(
    el("div", { className: "result-card" }, [
      el("h3", { className: "section-heading", text: "Detection Signals (" + formatNumber(currentLang, res.signals.length) + ")" }),
      sigList
    ])
  );
}

async function runUrlInspection(rawUrl, qrMeta = null) {
  clearNode(urlResults);
  try {
    const res = inspectUrl(rawUrl);
    let gsbRes = null;
    const gsbKey = gsbKeyInput.value.trim();
    if (gsbKey) {
      gsbRes = await checkGoogleSafeBrowsing(res.normalized, gsbKey);
    }
    renderUrlReport(res, gsbRes, qrMeta);
  } catch (err) {
    urlResults.appendChild(el("div", { className: "error-box", text: err.message }));
  }
}

urlForm.addEventListener("submit", (e) => {
  e.preventDefault();
  runUrlInspection(urlInput.value);
});

for (const chip of document.querySelectorAll("[data-url-demo]")) {
  chip.addEventListener("click", () => {
    urlInput.value = chip.getAttribute("data-url-demo");
    runUrlInspection(urlInput.value);
  });
}

// QR Scanner
const qrFileInput = document.getElementById("qr-file-input");
const qrPayloadInput = document.getElementById("qr-payload-input");
const qrAnalyzeBtn = document.getElementById("qr-analyze-btn");
const qrStatus = document.getElementById("qr-status");

function handleQrPayload(payload) {
  try {
    const qrResult = analyzeQrPayload(payload);
    if (qrResult.urlReport) {
      urlInput.value = qrResult.payload;
      renderUrlReport(qrResult.urlReport, null, qrResult);
      qrStatus.textContent = "Decoded URL from QR and ran phishing inspection.";
    } else {
      clearNode(urlResults);
      urlResults.appendChild(
        el("div", { className: "result-card" }, [
          el("div", { className: "verdict-header" }, [
            el("div", { className: "verdict-left" }, [
              verdictBadge(qrResult.riskLevel),
              el("span", { className: "badge badge-info", text: "QR Type: " + qrResult.kind.toUpperCase() })
            ])
          ]),
          kvGrid([["QR Payload", qrResult.payload, true]]),
          el("ul", { className: "signal-list" }, qrResult.warnings.map((w) => el("li", { className: "signal-item sev-medium", text: w })))
        ])
      );
      qrStatus.textContent = "Analyzed non-URL QR payload locally.";
    }
  } catch (err) {
    qrStatus.textContent = err.message;
  }
}

qrAnalyzeBtn.addEventListener("click", () => handleQrPayload(qrPayloadInput.value));

qrFileInput.addEventListener("change", async () => {
  const file = qrFileInput.files?.[0];
  if (!file) return;
  qrStatus.textContent = "Decoding QR locally...";
  try {
    const bitmap = await createImageBitmap(file);
    const decoded = await decodeQrFromImageSource(bitmap);
    if (!decoded.decoded) {
      qrStatus.textContent = decoded.error;
      return;
    }
    qrPayloadInput.value = decoded.payload;
    handleQrPayload(decoded.payload);
  } catch (err) {
    qrStatus.textContent = "Could not read image: " + err.message;
  }
});

// =========================================================================
// TAB 2: DOMAIN & THREAT INTELLIGENCE AUDITOR
// =========================================================================
const domainForm = document.getElementById("domain-form");
const domainInput = document.getElementById("domain-input");
const domainResults = document.getElementById("domain-results");

async function runDomainAudit(rawDomain) {
  clearNode(domainResults);
  domainResults.appendChild(el("div", { className: "loading-box", text: t(currentLang, "loadingDomain") }));

  try {
    const [dnsReport, intelReport] = await Promise.all([
      auditDomain(rawDomain),
      gatherDomainIntel(rawDomain)
    ]);
    clearNode(domainResults);

    const riskVerdict = dnsReport.score >= 75 ? "low" : dnsReport.score >= 45 ? "medium" : "high";
    const scoreClass = riskVerdict === "low" ? "score-low" : riskVerdict === "medium" ? "score-medium" : "score-high";
    const summaryText = [
      "SEC Inspector v2.0 — Domain & Intel Report",
      "Domain: " + dnsReport.domain,
      "Security Score: " + dnsReport.score + "/100 (Grade " + dnsReport.grade + ")",
      "SPF: " + dnsReport.spf.status + " | DMARC: " + dnsReport.dmarc.status + " | DNSSEC: " + (dnsReport.dnssec.validated ? "Validated" : "Not validated"),
      "RDAP Age: " + (intelReport.rdap.ageDays !== null ? intelReport.rdap.ageDays + " days" : "Unavailable")
    ].join("\n");

    domainResults.appendChild(
      el("div", { className: "result-card" }, [
        el("div", { className: "verdict-header" }, [
          el("div", { className: "verdict-left" }, [
            el("span", { className: "score-pill " + scoreClass, text: formatNumber(currentLang, dnsReport.score) + " / 100 (" + dnsReport.grade + ")" }),
            verdictBadge(riskVerdict)
          ]),
          buildActionBar("domain-intel", dnsReport.domain, { dns: dnsReport, intel: intelReport }, summaryText)
        ]),
        kvGrid([
          ["Domain", dnsReport.domain, true],
          ["SPF", dnsReport.spf.status.toUpperCase() + (dnsReport.spf.allMechanism ? " (" + dnsReport.spf.allMechanism + ")" : ""), true],
          ["DMARC", dnsReport.dmarc.status.toUpperCase() + (dnsReport.dmarc.policy ? " (p=" + dnsReport.dmarc.policy + ")" : ""), true],
          ["DKIM Selectors", dnsReport.dkim.foundSelectors.length ? dnsReport.dkim.foundSelectors.join(", ") : "None of common selectors", true],
          ["CAA Records", dnsReport.caa.present ? formatNumber(currentLang, dnsReport.caa.records.length) + " present" : "Missing", false],
          ["DNSSEC", dnsReport.dnssec.validated ? "AD Flag Validated" : "Not Validated", false]
        ])
      ])
    );

    // Threat Intel Card (RDAP + CT + IP)
    const rdap = intelReport.rdap;
    const ct = intelReport.certificateTransparency;
    const ipInfo = intelReport.ipIntel;

    domainResults.appendChild(
      el("div", { className: "result-card" }, [
        el("h3", { className: "section-heading", text: "Domain Age (RDAP), Certificate Transparency & IP Intel" }),
        kvGrid([
          ["Registrar", rdap.available ? (rdap.registrar || "Not disclosed") : rdap.error, false],
          ["Created Date", rdap.createdAt ? formatDate(currentLang, rdap.createdAt) : "—", false],
          ["Domain Age", rdap.ageDays !== null ? formatNumber(currentLang, rdap.ageDays) + " days (" + rdap.ageRisk.toUpperCase() + ")" : "Unavailable", false],
          ["CT Certificates (crt.sh)", ct.available ? formatNumber(currentLang, ct.certificateCount) + " certs" : ct.error, false],
          ["Primary IP", ipInfo ? ipInfo.ip : (intelReport.ips.ipv4[0] || intelReport.ips.ipv6[0] || "—"), true],
          ["IP Network / Country", ipInfo && ipInfo.available ? [ipInfo.network, ipInfo.country].filter(Boolean).join(" / ") || ipInfo.reason : (ipInfo?.error || "—"), false]
        ])
      ])
    );

    if (dnsReport.recommendations && dnsReport.recommendations.length > 0) {
      domainResults.appendChild(
        el("div", { className: "result-card" }, [
          el("h3", { className: "section-heading", text: "Security Recommendations" }),
          el(
            "ul",
            { className: "signal-list" },
            dnsReport.recommendations.map((rec) =>
              el("li", { className: "signal-item sev-medium", text: typeof rec === "string" ? rec : (rec.en || String(rec)) })
            )
          )
        ])
      );
    }
  } catch (err) {
    clearNode(domainResults);
    domainResults.appendChild(el("div", { className: "error-box", text: err.message }));
  }
}

domainForm.addEventListener("submit", (e) => {
  e.preventDefault();
  runDomainAudit(domainInput.value);
});

for (const chip of document.querySelectorAll("[data-domain-demo]")) {
  chip.addEventListener("click", () => {
    domainInput.value = chip.getAttribute("data-domain-demo");
    runDomainAudit(domainInput.value);
  });
}

// =========================================================================
// TAB 3: EMAIL HEADER ANALYZER
// =========================================================================
const headersForm = document.getElementById("headers-form");
const headersInput = document.getElementById("headers-input");
const headersResults = document.getElementById("headers-results");

document.getElementById("headers-sample-phish").addEventListener("click", () => {
  headersInput.value = SAMPLE_PHISHING_HEADER;
  runHeaderAnalysis();
});
document.getElementById("headers-sample-legit").addEventListener("click", () => {
  headersInput.value = SAMPLE_LEGIT_HEADER;
  runHeaderAnalysis();
});

function runHeaderAnalysis() {
  clearNode(headersResults);
  try {
    const res = analyzeEmailHeaders(headersInput.value);
    const scoreClass = res.verdict === "high" ? "score-high" : res.verdict === "medium" ? "score-medium" : "score-low";
    const summaryText = [
      "SEC Inspector v2.0 — Email Header Forensics",
      "From: " + (res.summary.from || "—"),
      "Risk Score: " + res.score + "/100 (" + res.verdict.toUpperCase() + ")",
      "Auth: SPF=" + res.authentication.spf + " DKIM=" + res.authentication.dkim + " DMARC=" + res.authentication.dmarc,
      "Hops: " + res.hops.length
    ].join("\n");

    headersResults.appendChild(
      el("div", { className: "result-card" }, [
        el("div", { className: "verdict-header" }, [
          el("div", { className: "verdict-left" }, [
            el("span", { className: "score-pill " + scoreClass, text: formatNumber(currentLang, res.score) + " / 100" }),
            verdictBadge(res.verdict)
          ]),
          buildActionBar("email-headers", res.summary.fromDomain || "raw-headers", res, summaryText)
        ]),
        kvGrid([
          ["From", res.summary.from, true],
          ["Reply-To", res.summary.replyTo, true],
          ["Return-Path", res.summary.returnPath, true],
          ["SPF / DKIM / DMARC", "SPF: " + res.authentication.spf + " | DKIM: " + res.authentication.dkim + " | DMARC: " + res.authentication.dmarc, true],
          ["From vs Reply-To", res.alignment.replyToMatchesFrom ? "Aligned" : "MISMATCH", false],
          ["Received Hops", formatNumber(currentLang, res.hops.length), false]
        ])
      ])
    );

    headersResults.appendChild(
      el("div", { className: "result-card" }, [
        el("h3", { className: "section-heading", text: "Spoofing & Authentication Signals" }),
        el(
          "ul",
          { className: "signal-list" },
          res.signals.map((s) =>
            el("li", { className: "signal-item sev-" + s.severity }, [
              el("div", { className: "signal-title", text: s.title }),
              el("div", { className: "signal-detail", text: s.detail })
            ])
          )
        )
      ])
    );

    if (res.hops.length > 0) {
      headersResults.appendChild(
        el("div", { className: "result-card" }, [
          el("h3", { className: "section-heading", text: "Chronological Received Hop Chain (" + formatNumber(currentLang, res.hops.length) + ")" }),
          el(
            "ul",
            { className: "signal-list" },
            res.hops.map((h) =>
              el("li", { className: "signal-item sev-" + (h.usesTls ? "info" : "medium") }, [
                el("div", {
                  className: "signal-title",
                  text: "Hop #" + h.hopNumber + ": " + h.from + " -> " + h.by + (h.usesTls ? " [TLS]" : " [No TLS marker]")
                }),
                el("div", {
                  className: "signal-detail mono",
                  text: "IP: " + (h.ip || "—") + " | Proto: " + h.protocol + (h.delaySeconds !== null ? " | Delay: " + h.delaySeconds + "s" : "") + (h.dateStr ? " | " + h.dateStr : "")
                })
              ])
            )
          )
        ])
      );
    }
  } catch (err) {
    headersResults.appendChild(el("div", { className: "error-box", text: err.message }));
  }
}

headersForm.addEventListener("submit", (e) => {
  e.preventDefault();
  runHeaderAnalysis();
});

// =========================================================================
// TAB 4: PASSWORD & BREACH INSPECTOR
// =========================================================================
const pwdForm = document.getElementById("pwd-form");
const pwdInput = document.getElementById("pwd-input");
const pwdToggleVis = document.getElementById("pwd-toggle-vis");
const pwdBreachCheck = document.getElementById("pwd-breach-check");
const pwdResults = document.getElementById("pwd-results");

pwdToggleVis.addEventListener("click", () => {
  const hidden = pwdInput.type === "password";
  pwdInput.type = hidden ? "text" : "password";
  pwdToggleVis.textContent = hidden ? "Hide" : "Show";
});

pwdForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  clearNode(pwdResults);
  pwdResults.appendChild(el("div", { className: "loading-box", text: t(currentLang, "loadingPwd") }));

  try {
    const res = await auditPassword(pwdInput.value, { checkBreach: pwdBreachCheck.checked });
    clearNode(pwdResults);

    const isWeakOrPwned = res.breach?.pwned || res.strength === "compromised" || res.strength === "very-weak" || res.strength === "weak";
    const verdict = isWeakOrPwned ? "high" : res.strength === "fair" ? "medium" : "low";
    const scoreClass = verdict === "high" ? "score-high" : verdict === "medium" ? "score-medium" : "score-low";
    const safeExport = { length: res.length, uniqueChars: res.uniqueChars, entropyBits: res.entropyBits, strength: res.strength, crackTime: res.crackTime, warnings: res.warnings, breach: res.breach }; // Never export raw password!

    pwdResults.appendChild(
      el("div", { className: "result-card" }, [
        el("div", { className: "verdict-header" }, [
          el("div", { className: "verdict-left" }, [
            el("span", { className: "score-pill " + scoreClass, text: formatNumber(currentLang, res.entropyBits) + " bits" }),
            verdictBadge(verdict)
          ]),
          buildActionBar("password-audit", "[REDACTED]", safeExport, "SEC Inspector Password Audit: " + res.strength + " (" + res.entropyBits + " bits)")
        ]),
        kvGrid([
          ["Strength", res.strength.toUpperCase(), false],
          ["Length / Unique", formatNumber(currentLang, res.length) + " / " + formatNumber(currentLang, res.uniqueChars), false],
          ["Fast Hash Crack Est.", res.crackTime.fastHash, true],
          ["Slow KDF Crack Est.", res.crackTime.slowHash, true],
          ["HIBP k-Anonymity", res.breach?.checked ? (res.breach.pwned ? "PWNED (" + formatNumber(currentLang, res.breach.breachCount) + " exposures)" : "Not found in HIBP") : (res.breach?.error || "Skipped"), false]
        ])
      ])
    );

    if (res.warnings && res.warnings.length > 0) {
      pwdResults.appendChild(
        el("div", { className: "result-card" }, [
          el("h3", { className: "section-heading", text: "Password Warnings" }),
          el("ul", { className: "signal-list" }, res.warnings.map((w) => el("li", { className: "signal-item sev-medium", text: w })))
        ])
      );
    }
  } catch (err) {
    clearNode(pwdResults);
    pwdResults.appendChild(el("div", { className: "error-box", text: err.message }));
  }
});

// Initialize UI
applyLanguage(currentLang);
