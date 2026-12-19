import { inspectUrl, auditDomain, auditPassword } from "./lib/index.mjs";

const I18N = {
  en: {
    brandSub: "Website, Email & Phishing Security Checker",
    ethicalBadge: "ETHICAL & DEFENSIVE USE",
    ethicalText: "Read-only defensive security & awareness tool. URL inspection runs 100% offline in your browser (never fetches or visits suspicious links), domain audits query public DNS-over-HTTPS, and password checks use k-anonymity SHA-1 prefixes.",
    tabUrl: "Phishing & URL Inspector",
    tabDomain: "Live Domain & Email Audit",
    tabPassword: "Password & Breach Check",
    urlHeading: "Phishing & Suspicious Link Inspector",
    urlDesc: "Runs 100% offline in your browser without visiting the URL. Detects Bangladesh & global brand impersonation, true Cyrillic/Greek IDN homographs, mixed scripts, Punycode, open redirects, raw IPs, and '@' tricks.",
    btnInspectUrl: "Inspect Link",
    domainHeading: "Live Domain & Email Security Auditor",
    domainDesc: "Queries live public DNS-over-HTTPS (Cloudflare DoH with Google DoH fallback) directly from your browser. Audits SPF, DMARC, common DKIM selectors, CAA, DNSSEC, and generates copy-paste DNS fix records.",
    btnAuditDomain: "Run Live Audit",
    pwdHeading: "Privacy-Safe Password Strength & Breach Check",
    pwdDesc: "Calculates offline entropy & crack time locally. Breach checks use Have I Been Pwned k-anonymity: SHA-1 is computed inside your browser and ONLY the first 5 hex characters are sent. Your password never leaves your device.",
    btnCheckPwd: "Analyze",
    pwdHibpToggle: "Check Have I Been Pwned breach database (k-anonymity SHA-1 prefix only)",
    examplesLabel: "Examples:",
    pwdTrySample: "Demo test:",
    exBkashSafe: "bKash (Official)",
    exBkashPhish: "bKash Subdomain Phish",
    exNagadPhish: "Nagad Fake Bonus",
    exPaypalTypo: "PayPal Lookalike",
    exHomograph: "Homograph Attack (pаypal.com)",
    exPwdWeak: "Weak / Breached",
    exPwdStrong: "Strong Random"
  },
  bn: {
    brandSub: "ওয়েবসাইট, ইমেইল ও ফিশিং লিংক সিকিউরিটি চেকার",
    ethicalBadge: "নৈতিক ও প্রতিরক্ষামূলক ব্যবহার",
    ethicalText: "এটি সম্পূর্ণ read-only প্রতিরক্ষামূলক সিকিউরিটি ও সচেতনতা টুল। লিংক যাচাই ১০০% অফলাইনে ব্রাউজারেই চলে (কখনো সন্দেহজনক লিংক ভিজিট করে না), ডোমেইন অডিটে পাবলিক DNS-over-HTTPS ব্যবহৃত হয় এবং পাসওয়ার্ড লিক চেক k-anonymity প্রিফিক্সে হয়।",
    tabUrl: "ফিশিং ও লিংক যাচাই",
    tabDomain: "লাইভ ডোমেইন ও ইমেইল অডিট",
    tabPassword: "পাসওয়ার্ড ও লিক চেক",
    urlHeading: "ফিশিং ও সন্দেহজনক লিংক ইন্সপেক্টর",
    urlDesc: "লিংক ভিজিট না করেই ১০০% অফলাইনে যাচাই করে। বাংলাদেশি ও গ্লোবাল ব্র্যান্ড নকল, আসল সিরিলিক/গ্রিক হোমোগ্রাফ আক্রমণ, মিশ্র বর্ণমালা, Punycode, ওপেন রিডাইরেক্ট ও '@' কৌশল ধরে।",
    btnInspectUrl: "লিংক যাচাই করুন",
    domainHeading: "লাইভ ডোমেইন ও ইমেইল সিকিউরিটি অডিটর",
    domainDesc: "সরাসরি ব্রাউজার থেকে Cloudflare/Google DNS-over-HTTPS দিয়ে আসল SPF, DMARC, DKIM, CAA ও DNSSEC যাচাই করে এবং ঠিক করার জন্য কপি-পেস্ট DNS রেকর্ড দেয়।",
    btnAuditDomain: "লাইভ অডিট চালান",
    pwdHeading: "নিরাপদ পাসওয়ার্ড শক্তি ও ব্রিচ চেকার",
    pwdDesc: "অফলাইনে পাসওয়ার্ডের এনট্রপি ও ক্র্যাক সময় হিসাব করে। Have I Been Pwned k-anonymity ব্যবহার করে শুধু SHA-1 হ্যাশের প্রথম ৫ অক্ষর পাঠানো হয় — আসল পাসওয়ার্ড কখনো ডিভাইস ছাড়ে না।",
    btnCheckPwd: "বিশ্লেষণ করুন",
    pwdHibpToggle: "Have I Been Pwned ডেটাবেসে পাসওয়ার্ড লিক যাচাই করুন (শুধু প্রথম ৫ অক্ষরের SHA-1 প্রিফিক্স)",
    examplesLabel: "উদাহরণ:",
    pwdTrySample: "ডেমো টেস্ট:",
    exBkashSafe: "বিকাশ (অফিসিয়াল)",
    exBkashPhish: "বিকাশ সাবডোমেইন ফিশিং",
    exNagadPhish: "নগদ ভুয়া বোনাস",
    exPaypalTypo: "পেপ্যাল নকল (paypa1)",
    exHomograph: "হোমোগ্রাফ আক্রমণ (pаypal.com)",
    exPwdWeak: "দুর্বল / ফাঁসকৃত",
    exPwdStrong: "শক্তিশালী র‍্যান্ডম"
  }
};

let currentLang = "en";
let lastUrlResult = null;
let lastDomainResult = null;
let lastPwdResult = null;

function esc(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderScoreGauge(score, tone, centerText, subText) {
  const r = 30;
  const c = 2 * Math.PI * r;
  const pct = Math.max(0, Math.min(100, Number(score) || 0));
  const offset = c * (1 - pct / 100);
  return '<div class="score-gauge" aria-label="Score ' + pct + ' out of 100">' +
    '<svg viewBox="0 0 76 76"><circle class="gauge-bg" cx="38" cy="38" r="' + r + '" />' +
    '<circle class="gauge-fg ' + esc(tone) + '" cx="38" cy="38" r="' + r + '" stroke-dasharray="' + c.toFixed(1) + '" stroke-dashoffset="' + offset.toFixed(1) + '" /></svg>' +
    '<div class="gauge-label">' + esc(centerText) + '<small>' + esc(subText) + '</small></div></div>';
}

function buildUrlTextReport(res, isBn) {
  const lines = [
    "=== SecInspector URL Security Report ===",
    (isBn ? "ইনপুট লিংক: " : "Input URL: ") + res.input,
    (isBn ? "ফলাফল: " : "Verdict: ") + res.verdict.toUpperCase() + " (" + res.score + "/100)",
    (isBn ? "ASCII/Punycode হোস্ট: " : "ASCII/Punycode Host: ") + (res.anatomy.hostname || "N/A"),
    (isBn ? "ডিকোড করা ইউনিকোড হোস্ট: " : "Decoded Unicode Host: ") + (res.anatomy.unicodeHostname || "N/A")
  ];
  if (res.impersonation) {
    lines.push((isBn ? "নকল ব্র্যান্ড: " : "Impersonated Brand: ") + res.impersonation.brandName + " (Official: " + res.impersonation.officialDomain + ", Type: " + res.impersonation.type + ")");
  }
  if (res.characterAnalysis.length) {
    lines.push(isBn ? "অক্ষর বিশ্লেষণ:" : "Character Analysis:");
    for (const c of res.characterAnalysis) {
      lines.push("  - " + (isBn ? c.summaryBn : c.summaryEn));
    }
  }
  if (res.signals.length) {
    lines.push(isBn ? "শনাক্তকৃত সংকেত:" : "Detected Signals:");
    for (const s of res.signals) {
      lines.push("  - [" + s.severity.toUpperCase() + " +" + s.weight + "] " + (isBn ? s.titleBn : s.titleEn));
    }
  }
  lines.push("Generated offline by SecInspector — https://imtiazcyou.github.io/sec-inspector/");
  return lines.join("\n");
}

function applyLanguage(lang) {
  currentLang = lang;
  document.documentElement.lang = lang;
  document.querySelectorAll(".lang-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.lang === lang);
  });
  const dict = I18N[lang];
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (dict[key]) el.textContent = dict[key];
  });
  if (lastUrlResult) renderUrlResult(lastUrlResult);
  if (lastDomainResult) renderDomainResult(lastDomainResult);
  if (lastPwdResult) renderPwdResult(lastPwdResult);
}

document.querySelectorAll(".lang-btn").forEach((btn) => {
  btn.addEventListener("click", () => applyLanguage(btn.dataset.lang));
});

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const target = btn.dataset.tab;
    document.querySelectorAll(".tab-btn").forEach((b) => {
      const active = b.dataset.tab === target;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", String(active));
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === "panel-" + target);
    });
  });
});

document.addEventListener("click", async (e) => {
  const copyBtn = e.target.closest(".copy-btn");
  if (copyBtn) {
    const text = copyBtn.getAttribute("data-copy");
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      const old = copyBtn.textContent;
      copyBtn.textContent = currentLang === "bn" ? "কপি হয়েছে" : "Copied";
      setTimeout(() => { copyBtn.textContent = old; }, 1400);
    } catch {
      copyBtn.textContent = "Copy failed";
    }
    return;
  }
  const reportBtn = e.target.closest("#copy-url-report");
  if (reportBtn && lastUrlResult) {
    try {
      const report = buildUrlTextReport(lastUrlResult, currentLang === "bn");
      await navigator.clipboard.writeText(report);
      const old = reportBtn.textContent;
      reportBtn.textContent = currentLang === "bn" ? "রিপোর্ট কপি হয়েছে" : "Report Copied";
      setTimeout(() => { reportBtn.textContent = old; }, 1600);
    } catch {
      reportBtn.textContent = "Copy failed";
    }
  }
});

// ==================== TAB 1: URL INSPECTOR ====================
const urlForm = document.getElementById("url-form");
const urlInput = document.getElementById("url-input");
const urlResults = document.getElementById("url-results");

function renderHighlightedHostname(unicodeHostname, charAnalysis) {
  const suspiciousByIdx = new Map(charAnalysis.map((c) => [c.index, c]));
  const chars = Array.from(unicodeHostname);
  return chars.map((ch, idx) => {
    const info = suspiciousByIdx.get(idx);
    if (!info) return esc(ch);
    const cls = info.suspicious ? "char-fake" : "char-idn";
    const title = info.summaryEn;
    return '<span class="' + cls + '" title="' + esc(title) + '">' + esc(ch) + '</span>';
  }).join("");
}

function renderUrlResult(res) {
  const isBn = currentLang === "bn";
  const verdictText = {
    low: isBn ? "বড় কোনো ঝুঁকি পাওয়া যায়নি (কম ঝুঁকি)" : "NO MAJOR RED FLAGS FOUND (LOW RISK)",
    medium: isBn ? "সতর্কতা প্রয়োজন (মাঝারি ঝুঁকি)" : "CAUTION — MEDIUM RISK",
    high: isBn ? "উচ্চ ঝুঁকি / ফিশিং সতর্কতা (HIGH RISK)" : "HIGH RISK — PHISHING ALERT"
  }[res.verdict];

  const badgeCls = res.verdict === "high" ? "badge-fail" : res.verdict === "medium" ? "badge-warn" : "badge-pass";
  const a = res.anatomy;

  const impersonationBlock = res.impersonation
    ? '<div class="impersonation-callout"><strong>' +
        esc(isBn ? "নকল ব্র্যান্ড শনাক্ত: " : "Impersonated Brand: ") + esc(res.impersonation.brandName) + '</strong> · ' +
        esc(isBn ? "অফিসিয়াল ডোমেইন: " : "Official Domain: ") + '<code>https://' + esc(res.impersonation.officialDomain) + '</code> (' + esc(res.impersonation.type) + ')</div>'
    : "";

  const hostnameCompareBlock = a.isPunycode
    ? '<div class="hostname-compare">' +
        '<div class="kv-box"><div class="kv-key">' + (isBn ? "ডিকোড করা ইউনিকোড ডোমেইন" : "Decoded Unicode Hostname") + '</div><div class="kv-val">' + esc(a.unicodeHostname) + '</div></div>' +
        '<div class="kv-box"><div class="kv-key">' + (isBn ? "আসল Punycode (ASCII)" : "Punycode (ASCII) Hostname") + '</div><div class="kv-val">' + esc(a.hostname) + '</div></div>' +
      '</div>'
    : "";

  const charCardHtml = res.characterAnalysis && res.characterAnalysis.length
    ? '<div class="card"><h3 style="margin: 0 0 10px;">' + (isBn ? "অক্ষর-ভিত্তিক হোমোগ্রাফ বিশ্লেষণ" : "Character-Level Unicode Analysis") + '</h3>' +
      '<div class="char-visual">' + renderHighlightedHostname(a.unicodeHostname, res.characterAnalysis) + '</div>' +
      '<div class="signal-list">' + res.characterAnalysis.map((c) => {
        const cBadge = c.suspicious ? "badge-fail" : "badge-warn";
        return '<div class="signal-item"><div class="signal-top"><span class="signal-title">' +
          esc(isBn ? c.summaryBn : c.summaryEn) + '</span><span class="badge ' + cBadge + '">' +
          esc(c.script) + ' · ' + esc(c.codePoint) + '</span></div></div>';
      }).join("") + '</div></div>'
    : "";

  const signalsHtml = res.signals.length
    ? res.signals.map((s) => {
        const sc = s.severity === "high" ? "badge-fail" : s.severity === "medium" ? "badge-warn" : s.severity === "info" ? "badge-pass" : "badge-info";
        return '<div class="signal-item"><div class="signal-top"><span class="signal-title">' +
          esc(isBn ? s.titleBn : s.titleEn) + '</span><span class="badge ' + sc + '">' +
          esc(s.severity) + (s.weight > 0 ? " +" + s.weight : "") + '</span></div><p class="signal-detail">' +
          esc(isBn ? s.detailBn : s.detailEn) + '</p></div>';
      }).join("")
    : '<p class="muted">' + (isBn ? "কোনো সন্দেহজনক গঠনগত সংকেত পাওয়া যায়নি।" : "No structural red flags detected.") + '</p>';

  const adviceItems = (isBn ? res.advice.bn : res.advice.en).map((item) => "<li>" + esc(item) + "</li>").join("");

  urlResults.innerHTML =
    '<div class="verdict-card ' + esc(res.verdict) + '">' +
      '<div style="flex:1; min-width:0;">' +
        '<span class="badge ' + badgeCls + '">' + esc(verdictText) + '</span>' +
        '<h3 style="margin: 8px 0 4px; word-break: break-all;">' + esc(a.unicodeHostname || a.hostname || res.input) + '</h3>' +
        '<p class="muted" style="word-break: break-all;">' + esc(res.normalized) + '</p>' +
        impersonationBlock +
        hostnameCompareBlock +
        '<div class="verdict-actions">' +
          '<button type="button" id="copy-url-report" class="btn-copy-report">' + (isBn ? "রিপোর্ট কপি করুন" : "Copy Report") + '</button>' +
        '</div>' +
      '</div>' +
      '<div class="verdict-right">' + renderScoreGauge(res.score, res.verdict, res.score + "/100", isBn ? "রিস্ক" : "RISK") + '</div>' +
    '</div>' +
    charCardHtml +
    '<div class="card"><h3 style="margin: 0 0 12px;">' + (isBn ? "URL বিশ্লেষণ (Anatomy)" : "URL Anatomy") + '</h3><div class="kv-grid">' +
      '<div class="kv-box"><div class="kv-key">Protocol</div><div class="kv-val">' + esc(a.protocol || "—") + '</div></div>' +
      '<div class="kv-box"><div class="kv-key">Registrable Domain</div><div class="kv-val">' + esc(a.registrableDomain || "—") + '</div></div>' +
      '<div class="kv-box"><div class="kv-key">Decoded Unicode Host</div><div class="kv-val">' + esc(a.unicodeHostname || "—") + '</div></div>' +
      '<div class="kv-box"><div class="kv-key">Punycode / Mixed Script</div><div class="kv-val">' + (a.isPunycode ? "IDN/Punycode" : "ASCII") + " · " + (a.mixedScript ? "MIXED SCRIPT" : "Single Script") + '</div></div>' +
      '<div class="kv-box"><div class="kv-key">Subdomain</div><div class="kv-val">' + esc(a.subdomain || "(none)") + '</div></div>' +
      '<div class="kv-box"><div class="kv-key">Path</div><div class="kv-val">' + esc(a.path || "/") + '</div></div>' +
    '</div></div>' +
    '<div class="card"><h3 style="margin: 0 0 12px;">' + (isBn ? "শনাক্তকৃত সংকেত (Signals)" : "Detected Signals") + ' (' + res.signals.length + ')</h3><div class="signal-list">' + signalsHtml + '</div></div>' +
    '<div class="card"><h3 style="margin: 0 0 6px;">' + (isBn ? "সুরক্ষা পরামর্শ" : "Safety Guidance") + '</h3><ul class="advice-list">' + adviceItems + '</ul></div>';
}

function runUrlInspect(value) {
  try {
    const res = inspectUrl(value);
    lastUrlResult = res;
    renderUrlResult(res);
  } catch (err) {
    urlResults.innerHTML = '<div class="error-box">' + esc(err.message) + '</div>';
  }
}

urlForm.addEventListener("submit", (e) => {
  e.preventDefault();
  runUrlInspect(urlInput.value);
});

document.querySelectorAll("[data-url-example]").forEach((btn) => {
  btn.addEventListener("click", () => {
    urlInput.value = btn.dataset.urlExample;
    runUrlInspect(urlInput.value);
  });
});

// ==================== TAB 2: LIVE DOMAIN AUDIT ====================
const domainForm = document.getElementById("domain-form");
const domainInput = document.getElementById("domain-input");
const domainSubmit = document.getElementById("domain-submit");
const domainResults = document.getElementById("domain-results");

function renderDomainResult(res) {
  const isBn = currentLang === "bn";
  const gradeTone = res.score >= 80 ? "pass" : res.score >= 55 ? "warn" : "fail";
  const badgeCls = gradeTone === "pass" ? "badge-pass" : gradeTone === "warn" ? "badge-warn" : "badge-fail";

  const spf = res.checks.spf;
  const dmarc = res.checks.dmarc;
  const dkim = res.checks.dkim;
  const caa = res.checks.caa;
  const dnssec = res.checks.dnssec;

  const statusBadge = (ok, warn = false) =>
    ok ? '<span class="badge badge-pass">PASS</span>' : warn ? '<span class="badge badge-warn">WARN</span>' : '<span class="badge badge-fail">MISSING / FAIL</span>';

  const recsHtml = res.recommendations.length
    ? res.recommendations.map((rec) =>
        '<div class="signal-item"><div class="signal-top"><span class="signal-title">' + esc(isBn ? rec.titleBn : rec.titleEn) + '</span>' +
        '<span class="badge badge-warn">' + esc(rec.type) + ' · ' + esc(rec.host) + '</span></div>' +
        '<p class="signal-detail">' + esc(isBn ? rec.noteBn : rec.noteEn) + '</p>' +
        '<div class="code-box"><span>' + esc(rec.value) + '</span><button type="button" class="copy-btn" data-copy="' + esc(rec.value) + '">' + (isBn ? "কপি" : "Copy") + '</button></div></div>'
      ).join("")
    : '<p class="muted">' + (isBn ? "অভিনন্দন! মূল SPF, DMARC ও CAA সুরক্ষা রেকর্ডগুলো কনফিগার করা আছে।" : "Core SPF, DMARC, and CAA protections are configured.") + '</p>';

  const recSection = (label, arr) =>
    '<div class="kv-box"><div class="kv-key">' + esc(label) + ' (' + arr.length + ')</div><div class="kv-val">' + (arr.length ? arr.map(esc).join("<br/>") : "—") + '</div></div>';

  domainResults.innerHTML =
    '<div class="verdict-card ' + gradeTone + '"><div><span class="badge ' + badgeCls + '">' + (isBn ? "লাইভ DNS অডিট" : "LIVE DNS AUDIT") + ' · ' + esc(res.provider) + '</span>' +
    '<h3 style="margin: 8px 0 4px;">' + esc(res.domain) + '</h3><p class="muted">' + (isBn ? "যাচাইকৃত সময়:" : "Audited:") + ' ' + esc(new Date(res.checkedAt).toLocaleString()) + '</p></div>' +
    '<div class="verdict-right">' + renderScoreGauge(res.score, gradeTone, res.grade, res.score + "/100") + '</div></div>' +
    '<div class="grid-2"><div class="card" style="margin-bottom:0;"><div class="signal-top"><strong>SPF (Sender Policy Framework)</strong> ' + statusBadge(spf.status === "pass", spf.status === "warn") + '</div>' +
      '<p class="muted" style="margin-top:6px;">' + (spf.present ? "<code>" + esc(spf.record) + "</code>" : (isBn ? "SPF রেকর্ড পাওয়া যায়নি" : "No SPF record found")) + '</p>' +
      (spf.present ? '<p class="muted" style="margin-top:6px;">Policy: <strong>' + esc(spf.allMechanism || "none") + '</strong> · DNS lookups: <strong>' + spf.lookupCount + '/10</strong></p>' : "") +
      (isBn ? spf.issuesBn : spf.issues).map((i) => '<p class="signal-detail" style="margin-top:6px; color:#F59E0B;">• ' + esc(i) + '</p>').join("") + '</div>' +
    '<div class="card" style="margin-bottom:0;"><div class="signal-top"><strong>DMARC (_dmarc.' + esc(res.domain) + ')</strong> ' + statusBadge(dmarc.status === "pass", dmarc.status === "warn") + '</div>' +
      '<p class="muted" style="margin-top:6px;">' + (dmarc.present ? "<code>" + esc(dmarc.record) + "</code>" : (isBn ? "DMARC রেকর্ড পাওয়া যায়নি" : "No DMARC record found")) + '</p>' +
      (dmarc.present ? '<p class="muted" style="margin-top:6px;">Policy: <strong>p=' + esc(dmarc.policy || "missing") + '</strong> · Reporting: <strong>' + esc(dmarc.rua || "none") + '</strong></p>' : "") +
      (isBn ? dmarc.issuesBn : dmarc.issues).map((i) => '<p class="signal-detail" style="margin-top:6px; color:#F59E0B;">• ' + esc(i) + '</p>').join("") + '</div></div>' +
    '<div class="grid-3"><div class="card" style="margin-bottom:0;"><div class="signal-top"><strong>DKIM</strong> ' + (dkim.present ? '<span class="badge badge-pass">FOUND</span>' : '<span class="badge badge-info">NOT DETECTED</span>') + '</div>' +
      '<p class="muted" style="margin-top:8px;">' + (dkim.present ? "Selectors: " + dkim.found.map((d) => esc(d.selector)).join(", ") : (isBn ? "সাধারণ সিলেক্টরে পাওয়া যায়নি (কাস্টম সিলেক্টর থাকতে পারে)।" : "Not found on common selectors (custom selector may still be active).")) + '</p></div>' +
      '<div class="card" style="margin-bottom:0;"><div class="signal-top"><strong>CAA</strong> ' + statusBadge(caa.present) + '</div><p class="muted" style="margin-top:8px;">' + (caa.present ? esc(caa.records.slice(0, 2).join(" | ")) : (isBn ? "CAA রেকর্ড নেই" : "No CAA restriction configured")) + '</p></div>' +
      '<div class="card" style="margin-bottom:0;"><div class="signal-top"><strong>DNSSEC (AD)</strong> ' + (dnssec.validated ? '<span class="badge badge-pass">VALIDATED</span>' : '<span class="badge badge-info">UNSIGNED</span>') + '</div><p class="muted" style="margin-top:8px;">' + (dnssec.validated ? (isBn ? "DNSSEC স্বাক্ষর যাচাইকৃত" : "Authenticated Data flag verified") : (isBn ? "DNSSEC সক্রিয় নেই" : "DNSSEC not enabled on resolver response")) + '</p></div></div>' +
    '<div class="card"><h3 style="margin: 0 0 12px;">' + (isBn ? "সুপারিশকৃত DNS ফিক্স (কপি-পেস্ট রেডি)" : "Recommended Copy-Paste DNS Fixes") + '</h3><div class="signal-list">' + recsHtml + '</div></div>' +
    '<div class="card"><h3 style="margin: 0 0 12px;">' + (isBn ? "লাইভ DNS রেকর্ডসমূহ" : "Live DNS Records") + '</h3><div class="kv-grid">' +
      recSection("A (IPv4)", res.records.A) + recSection("AAAA (IPv6)", res.records.AAAA) + recSection("MX (Mail)", res.records.MX) + recSection("NS (Nameservers)", res.records.NS) + recSection("CAA", res.records.CAA) + '</div></div>';
}

async function runDomainAudit(domainVal) {
  const isBn = currentLang === "bn";
  domainSubmit.disabled = true;
  domainResults.innerHTML = '<div class="loading-box">' + (isBn ? "Cloudflare/Google DoH থেকে লাইভ DNS রেকর্ড আনা হচ্ছে..." : "Querying live DNS-over-HTTPS records (A, AAAA, MX, NS, TXT, CAA, DMARC, DKIM)...") + '</div>';
  try {
    const res = await auditDomain(domainVal);
    lastDomainResult = res;
    renderDomainResult(res);
  } catch (err) {
    domainResults.innerHTML = '<div class="error-box">' + esc(err.message) + '</div>';
  } finally {
    domainSubmit.disabled = false;
  }
}

domainForm.addEventListener("submit", (e) => {
  e.preventDefault();
  runDomainAudit(domainInput.value);
});

document.querySelectorAll("[data-domain-example]").forEach((btn) => {
  btn.addEventListener("click", () => {
    domainInput.value = btn.dataset.domainExample;
    runDomainAudit(domainInput.value);
  });
});

// ==================== TAB 3: PASSWORD & HIBP ====================
const pwdForm = document.getElementById("pwd-form");
const pwdInput = document.getElementById("pwd-input");
const pwdToggle = document.getElementById("pwd-toggle");
const pwdHibp = document.getElementById("pwd-hibp-check");
const pwdSubmit = document.getElementById("pwd-submit");
const pwdResults = document.getElementById("pwd-results");

pwdToggle.addEventListener("click", () => {
  const isHidden = pwdInput.type === "password";
  pwdInput.type = isHidden ? "text" : "password";
  pwdToggle.textContent = isHidden ? "Hide" : "Show";
});

function renderPwdResult(res) {
  const isBn = currentLang === "bn";
  const tone = (res.strength === "very-strong" || res.strength === "strong") ? "pass" : res.strength === "fair" ? "warn" : "fail";
  const badgeCls = tone === "pass" ? "badge-pass" : tone === "warn" ? "badge-warn" : "badge-fail";

  const strengthLabels = {
    compromised: isBn ? "ডেটা ব্রিচে ফাঁস হয়েছে (COMPROMISED)" : "COMPROMISED IN DATA BREACH",
    "very-weak": isBn ? "অত্যন্ত দুর্বল (VERY WEAK)" : "VERY WEAK",
    weak: isBn ? "দুর্বল (WEAK)" : "WEAK",
    fair: isBn ? "মোটামুটি (FAIR)" : "FAIR",
    strong: isBn ? "শক্তিশালী (STRONG)" : "STRONG",
    "very-strong": isBn ? "অত্যন্ত শক্তিশালী (VERY STRONG)" : "VERY STRONG"
  };

  let breachHtml = "";
  if (res.breach.checked) {
    breachHtml = res.breach.pwned
      ? '<div class="signal-item" style="border-color: var(--crimson-border);"><div class="signal-top"><span class="signal-title">' +
        (isBn ? "ফাঁস হওয়া ডেটাবেসে " + res.breach.breachCount.toLocaleString() + " বার পাওয়া গেছে!" : "Found " + res.breach.breachCount.toLocaleString() + " times in known data breaches!") +
        '</span><span class="badge badge-fail">PWNED</span></div><p class="signal-detail">' +
        (isBn ? "শুধু SHA-1 প্রিফিক্স '" + res.breach.prefix + "' পাঠানো হয়েছে। এই পাসওয়ার্ডটি কোথাও ব্যবহার করবেন না।" : "Only SHA-1 prefix '" + res.breach.prefix + "' was queried via k-anonymity. Do not use this password anywhere.") + '</p></div>'
      : '<div class="signal-item" style="border-color: var(--emerald-border);"><div class="signal-top"><span class="signal-title">' +
        (isBn ? "পরিচিত কোনো ডেটা ব্রিচে পাওয়া যায়নি" : "Not found in Have I Been Pwned breaches") +
        '</span><span class="badge badge-pass">CLEAN · PREFIX ' + esc(res.breach.prefix) + '</span></div><p class="signal-detail">' +
        (isBn ? "শুধু SHA-1 হ্যাশের প্রথম ৫ অক্ষর পাঠানো হয়েছে; আসল পাসওয়ার্ড কখনো ব্রাউজার ছাড়েনি।" : "Checked privately via k-anonymity (only first 5 SHA-1 characters sent; full password never left your browser).") + '</p></div>';
  } else if (res.breach.error) {
    breachHtml = '<div class="error-box">HIBP check unavailable: ' + esc(res.breach.error) + '</div>';
  }

  const warningsHtml = res.warnings.length
    ? res.warnings.map((w) => "<li>" + esc(isBn ? w.bn : w.en) + "</li>").join("")
    : "<li>" + (isBn ? "কোনো সাধারণ দুর্বল প্যাটার্ন পাওয়া যায়নি।" : "No common weak patterns detected.") + "</li>";

  pwdResults.innerHTML =
    '<div class="verdict-card ' + tone + '"><div><span class="badge ' + badgeCls + '">' + esc(strengthLabels[res.strength] || res.strength) + '</span>' +
      '<h3 style="margin: 8px 0 4px;">' + res.entropyBits + " bits " + (isBn ? "কার্যকর এনট্রপি" : "effective entropy") + '</h3>' +
      '<p class="muted">' + (isBn ? "দৈর্ঘ্য: " + res.length + " অক্ষর · ইউনিক: " + res.uniqueChars + " · ক্যারেক্টার পুল: " + res.charset.poolSize : "Length: " + res.length + " chars · Unique: " + res.uniqueChars + " · Pool size: " + res.charset.poolSize) + '</p></div>' +
      '<div class="score-pill">' + (res.breach.checked ? (res.breach.pwned ? res.breach.breachCount.toLocaleString() : "0") : "OFFLINE") + '<div class="score-sub">' + (isBn ? "ব্রিচ সংখ্যা" : "BREACH HITS") + '</div></div></div>' +
    breachHtml +
    '<div class="card"><h3 style="margin: 0 0 12px;">' + (isBn ? "সম্ভাব্য ক্র্যাক সময় (অফলাইন)" : "Estimated Offline Crack Time") + '</h3><div class="kv-grid">' +
      '<div class="kv-box"><div class="kv-key">Fast Hash (GPU · 10B/sec)</div><div class="kv-val">' + esc(isBn ? res.crackTime.fastHash.bn : res.crackTime.fastHash.en) + '</div></div>' +
      '<div class="kv-box"><div class="kv-key">Slow KDF (Argon2/bcrypt · 10K/sec)</div><div class="kv-val">' + esc(isBn ? res.crackTime.slowHash.bn : res.crackTime.slowHash.en) + '</div></div>' +
    '</div></div>' +
    '<div class="card"><h3 style="margin: 0 0 6px;">' + (isBn ? "বিশ্লেষণ ও পরামর্শ" : "Findings & Recommendations") + '</h3><ul class="advice-list">' + warningsHtml + '</ul></div>';
}

async function runPwdAudit(pwdVal) {
  const isBn = currentLang === "bn";
  pwdSubmit.disabled = true;
  pwdResults.innerHTML = '<div class="loading-box">' + (isBn ? "পাসওয়ার্ড বিশ্লেষণ করা হচ্ছে..." : "Analyzing entropy locally and checking k-anonymity SHA-1 prefix...") + '</div>';
  try {
    const res = await auditPassword(pwdVal, { checkBreach: pwdHibp.checked });
    lastPwdResult = res;
    renderPwdResult(res);
  } catch (err) {
    pwdResults.innerHTML = '<div class="error-box">' + esc(err.message) + '</div>';
  } finally {
    pwdSubmit.disabled = false;
  }
}

pwdForm.addEventListener("submit", (e) => {
  e.preventDefault();
  runPwdAudit(pwdInput.value);
});

document.querySelectorAll("[data-pwd-example]").forEach((btn) => {
  btn.addEventListener("click", () => {
    pwdInput.value = btn.dataset.pwdExample;
    runPwdAudit(pwdInput.value);
  });
});
