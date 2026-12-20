/**
 * SecInspector — Live Domain & Email Security Inspector
 * Uses public DNS-over-HTTPS (Cloudflare DoH + Google DoH fallback).
 * Audits A, AAAA, MX, NS, TXT, CAA, SPF, DMARC, common DKIM selectors, and DNSSEC.
 */

const DOH_PROVIDERS = [
  {
    name: "Cloudflare DoH",
    buildUrl: (name, type) => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`
  },
  {
    name: "Google DoH",
    buildUrl: (name, type) => `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`
  }
];

const COMMON_DKIM_SELECTORS = ["google", "default", "selector1", "selector2", "k1", "mail", "dkim"];

export function normalizeDomain(input) {
  let raw = String(input ?? "").trim().toLowerCase();
  if (!raw) throw new Error("Please enter a domain name (e.g. github.com).");
  if (raw.includes("://")) {
    try {
      raw = new URL(raw).hostname.toLowerCase();
    } catch {
      throw new Error("Invalid domain or URL format.");
    }
  } else {
    raw = raw.split(/[/?#]/)[0].split(":")[0];
  }
  raw = raw.replace(/^www\./, "").replace(/\.$/, "");
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(raw)) {
    throw new Error(`Invalid domain name: '${raw}'. Enter a valid domain like example.com.`);
  }
  return raw;
}

function unquoteTxt(data) {
  if (!data) return "";
  // DoH TXT records may return segmented quoted strings: "\"v=spf1 " "include:...\""
  const trimmed = String(data).trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed.slice(1, -1).replace(/"\s*"/g, "");
  }
  return trimmed;
}

const DOH_CACHE = new Map();
const DOH_CACHE_TTL_MS = 60_000;
const DOH_CACHE_MAX_ENTRIES = 256;

export function clearDohCache() {
  DOH_CACHE.clear();
}

export async function queryDoh(name, type, fetchImpl = globalThis.fetch, options = {}) {
  const useCache = options.useCache !== false && fetchImpl === globalThis.fetch;
  const cacheKey = `${String(name).toLowerCase()}|${String(type).toUpperCase()}`;
  if (useCache) {
    const cached = DOH_CACHE.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      return cached.value;
    }
    if (cached) DOH_CACHE.delete(cacheKey);
  }

  let lastError;
  const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : 8000;
  for (const provider of DOH_PROVIDERS) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchImpl(provider.buildUrl(name, type), {
        headers: { Accept: "application/dns-json" },
        signal: controller.signal
      });
      if (!res.ok) {
        lastError = new Error(`${provider.name} HTTP ${res.status}`);
        continue;
      }
      const json = await res.json();
      const result = {
        provider: provider.name,
        status: json.Status ?? 0,
        ad: Boolean(json.AD),
        answers: Array.isArray(json.Answer) ? json.Answer : []
      };
      if (useCache) {
        if (DOH_CACHE.size >= DOH_CACHE_MAX_ENTRIES) {
          const oldestKey = DOH_CACHE.keys().next().value;
          if (oldestKey) DOH_CACHE.delete(oldestKey);
        }
        DOH_CACHE.set(cacheKey, { value: result, expiresAt: Date.now() + DOH_CACHE_TTL_MS });
      }
      return result;
    } catch (err) {
      lastError = err;
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastError ?? new Error("DNS-over-HTTPS query failed.");
}

export function parseSpf(txtRecords) {
  const spfRecords = txtRecords.filter((r) => /^v=spf1(\s|$)/i.test(r.trim()));
  if (spfRecords.length === 0) {
    return {
      present: false,
      status: "missing",
      score: 0,
      record: null,
      multipleRecords: false,
      allMechanism: null,
      lookupCount: 0,
      issues: ["No SPF record found. Attackers may more easily spoof emails from this domain."],
      issuesBn: ["কোনো SPF রেকর্ড পাওয়া যায়নি। এই ডোমেইন থেকে ভুয়া ইমেইল স্পুফিং সহজ হতে পারে।"]
    };
  }

  const record = spfRecords[0].trim();
  const tokens = record.split(/\s+/).slice(1);
  const allToken = tokens.find((t) => /^[+~?-]?all$/i.test(t)) || null;
  const allMechanism = allToken ? allToken.toLowerCase() : null;

  const lookupMechanisms = tokens.filter((t) =>
    /^[+~?-]?(include:|a($|:|\/)|mx($|:|\/)|ptr($|:)|exists:|redirect=)/i.test(t)
  );
  const lookupCount = lookupMechanisms.length;

  const issues = [];
  const issuesBn = [];
  let score = 20;
  let status = "pass";

  if (spfRecords.length > 1) {
    status = "warn";
    score -= 10;
    issues.push(`Multiple SPF records found (${spfRecords.length}). RFC 7208 allows only one SPF record.`);
    issuesBn.push(`একাধিক SPF রেকর্ড পাওয়া গেছে (${spfRecords.length}টি)। RFC 7208 অনুযায়ী মাত্র একটি SPF রেকর্ড থাকা উচিত।`);
  }

  if (allMechanism === "-all") {
    score += 10;
  } else if (allMechanism === "~all") {
    score += 7;
  } else if (allMechanism === "?all") {
    status = "warn";
    score -= 5;
    issues.push("SPF ends with '?all' (neutral), which does not actively reject unauthorized senders.");
    issuesBn.push("SPF রেকর্ডে '?all' (neutral) আছে, যা অননুমোদিত প্রেরক আটকাতে দুর্বল।");
  } else if (allMechanism === "+all" || allMechanism === "all") {
    status = "fail";
    score = 0;
    issues.push("CRITICAL: SPF uses '+all', allowing any server on the internet to send email as this domain.");
    issuesBn.push("গুরুতর ঝুঁকি: SPF রেকর্ডে '+all' আছে, অর্থাৎ যেকোনো সার্ভার এই ডোমেইনের নামে ইমেইল পাঠাতে পারবে।");
  } else if (!tokens.some((t) => /^redirect=/i.test(t))) {
    status = "warn";
    score -= 4;
    issues.push("SPF record has no explicit '-all' or '~all' fallback mechanism.");
    issuesBn.push("SPF রেকর্ডে সুস্পষ্ট '-all' বা '~all' নিয়ম নেই।");
  }

  if (lookupCount > 10) {
    status = "warn";
    score -= 5;
    issues.push(`SPF exceeds the RFC 10-DNS-lookup limit (${lookupCount} lookup mechanisms detected).`);
    issuesBn.push(`SPF রেকর্ডে DNS lookup সংখ্যা ১০-এর বেশি (${lookupCount}টি), যা RFC সীমা লঙ্ঘন করে।`);
  }

  return {
    present: true,
    status,
    score: Math.max(0, Math.min(30, score)),
    record,
    multipleRecords: spfRecords.length > 1,
    allMechanism,
    lookupCount,
    issues,
    issuesBn
  };
}

export function parseDmarc(dmarcTxtRecords) {
  const dmarcRecords = dmarcTxtRecords.filter((r) => /^v=DMARC1(\s|;|$)/i.test(r.trim()));
  if (dmarcRecords.length === 0) {
    return {
      present: false,
      status: "missing",
      score: 0,
      record: null,
      policy: null,
      subdomainPolicy: null,
      pct: null,
      rua: null,
      issues: ["No DMARC record found at _dmarc. Receivers have no policy for failing SPF/DKIM emails."],
      issuesBn: ["_dmarc-এ কোনো DMARC রেকর্ড নেই। ভুয়া ইমেইল কীভাবে আটকাবে তা রিসিভার জানে না।"]
    };
  }

  const record = dmarcRecords[0].trim();
  const tags = {};
  for (const part of record.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) {
      const k = part.slice(0, idx).trim().toLowerCase();
      const v = part.slice(idx + 1).trim();
      tags[k] = v;
    }
  }

  const policy = (tags.p || "").toLowerCase() || null;
  const subdomainPolicy = (tags.sp || "").toLowerCase() || null;
  const pct = tags.pct ? Number(tags.pct) : 100;
  const rua = tags.rua || null;

  const issues = [];
  const issuesBn = [];
  let score = 0;
  let status = "pass";

  if (policy === "reject") {
    score = 30;
  } else if (policy === "quarantine") {
    score = 24;
  } else if (policy === "none") {
    status = "warn";
    score = 12;
    issues.push("DMARC policy is 'p=none' (monitoring only). Spoofed emails are not quarantined or rejected.");
    issuesBn.push("DMARC নীতি 'p=none' (শুধু মনিটরিং)। এতে ভুয়া ইমেইল স্প্যাম বা ব্লক হয় না।");
  } else {
    status = "fail";
    score = 5;
    issues.push("DMARC record is missing a valid 'p=' policy tag.");
    issuesBn.push("DMARC রেকর্ডে বৈধ 'p=' পলিসি ট্যাগ নেই।");
  }

  if (rua) {
    score += 5;
  } else {
    issues.push("No aggregate reporting address ('rua=') configured to receive spoofing reports.");
    issuesBn.push("স্পুফিং রিপোর্ট পাওয়ার জন্য 'rua=' ইমেইল ঠিকানা সেট করা নেই।");
  }

  if (Number.isFinite(pct) && pct < 100) {
    status = status === "pass" ? "warn" : status;
    issues.push(`DMARC applies to only ${pct}% of messages (pct=${pct}).`);
    issuesBn.push(`DMARC নীতি মাত্র ${pct}% ইমেইলে প্রয়োগ হচ্ছে (pct=${pct})।`);
  }

  return {
    present: true,
    status,
    score: Math.max(0, Math.min(35, score)),
    record,
    policy,
    subdomainPolicy,
    pct,
    rua,
    issues,
    issuesBn
  };
}

export function scoreToGrade(score) {
  if (score >= 92) return "A+";
  if (score >= 82) return "A";
  if (score >= 70) return "B";
  if (score >= 55) return "C";
  if (score >= 40) return "D";
  return "F";
}

export async function auditDomain(domainInput, options = {}) {
  const domain = normalizeDomain(domainInput);
  const fetchImpl = options.fetch ?? globalThis.fetch;

  const [aRes, aaaaRes, mxRes, nsRes, txtRes, caaRes, dmarcRes, ...dkimResults] = await Promise.all([
    queryDoh(domain, "A", fetchImpl),
    queryDoh(domain, "AAAA", fetchImpl),
    queryDoh(domain, "MX", fetchImpl),
    queryDoh(domain, "NS", fetchImpl),
    queryDoh(domain, "TXT", fetchImpl),
    queryDoh(domain, "CAA", fetchImpl),
    queryDoh(`_dmarc.${domain}`, "TXT", fetchImpl),
    ...COMMON_DKIM_SELECTORS.map((sel) =>
      queryDoh(`${sel}._domainkey.${domain}`, "TXT", fetchImpl)
        .then((res) => ({ selector: sel, res }))
        .catch(() => ({ selector: sel, res: { answers: [] } }))
    )
  ]);

  const extractData = (res, expectedType) =>
    res.answers
      .filter((a) => !expectedType || a.type === expectedType)
      .map((a) => String(a.data ?? "").trim())
      .filter(Boolean);

  const aRecords = extractData(aRes, 1);
  const aaaaRecords = extractData(aaaaRes, 28);
  const mxRecords = extractData(mxRes, 15);
  const nsRecords = extractData(nsRes, 2);
  const txtRecords = extractData(txtRes, 16).map(unquoteTxt);
  const caaRecords = extractData(caaRes, 257);
  const dmarcTxtRecords = extractData(dmarcRes, 16).map(unquoteTxt);

  const dkimFound = [];
  for (const item of dkimResults) {
    const records = extractData(item.res, 16).map(unquoteTxt).filter((r) => /v=DKIM1|p=/i.test(r));
    if (records.length > 0) {
      dkimFound.push({
        selector: item.selector,
        host: `${item.selector}._domainkey.${domain}`,
        record: records[0]
      });
    }
  }

  const spf = parseSpf(txtRecords);
  const dmarc = parseDmarc(dmarcTxtRecords);
  const caaPresent = caaRecords.length > 0;
  const dnssecValid = Boolean(aRes.ad || nsRes.ad || txtRes.ad);
  const hasRedundantNs = nsRecords.length >= 2;

  // Score calculation (0 - 100)
  const spfScore = spf.score; // max 30
  const dmarcScore = dmarc.score; // max 35
  const dkimScore = dkimFound.length > 0 ? 10 : 0; // max 10
  const caaScore = caaPresent ? 10 : 0; // max 10
  const dnssecScore = dnssecValid ? 10 : 0; // max 10
  const infraScore = hasRedundantNs ? 5 : (nsRecords.length > 0 ? 2 : 0); // max 5

  const score = Math.min(100, spfScore + dmarcScore + dkimScore + caaScore + dnssecScore + infraScore);
  const grade = scoreToGrade(score);

  // Actionable copy-paste DNS fix recommendations
  const recommendations = [];
  if (!spf.present) {
    recommendations.push({
      type: "TXT",
      host: "@",
      titleEn: "Add an SPF record",
      titleBn: "SPF রেকর্ড যোগ করুন",
      value: mxRecords.length > 0 ? "v=spf1 mx ~all" : "v=spf1 -all",
      noteEn: mxRecords.length > 0
        ? "Authorizes your MX mail servers and soft-fails others (add your email provider's include: mechanism if using Google Workspace/Microsoft 365)."
        : "Blocks all unauthorized email sending if this domain does not send mail.",
      noteBn: mxRecords.length > 0
        ? "আপনার MX সার্ভারকে অনুমোদন দেয় (Google Workspace/Microsoft 365 থাকলে তাদের include: যোগ করুন)।"
        : "এই ডোমেইন থেকে ইমেইল না পাঠালে সব অননুমোদিত ইমেইল ব্লক করে।"
    });
  } else if (spf.allMechanism === "+all" || spf.allMechanism === "?all") {
    recommendations.push({
      type: "TXT",
      host: "@",
      titleEn: "Tighten SPF policy to '-all' or '~all'",
      titleBn: "SPF নীতি '-all' বা '~all'-এ শক্তিশালী করুন",
      value: spf.record.replace(/[+?]all$/i, "~all"),
      noteEn: "Prevents arbitrary servers from passing SPF checks for your domain.",
      noteBn: "অচেনা সার্ভারকে আপনার ডোমেইনের নামে ইমেইল পাঠানো থেকে আটকাবে।"
    });
  }

  if (!dmarc.present) {
    recommendations.push({
      type: "TXT",
      host: `_dmarc.${domain}`,
      titleEn: "Add a DMARC record (start with quarantine/monitoring)",
      titleBn: "DMARC রেকর্ড যোগ করুন",
      value: `v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}; pct=100; adkim=r; aspf=r`,
      noteEn: "Protects your domain against email spoofing and sends aggregate reports to your security inbox.",
      noteBn: "ইমেইল স্পুফিং থেকে ডোমেইন সুরক্ষিত রাখে এবং রিপোর্ট পাঠায়।"
    });
  } else if (dmarc.policy === "none") {
    recommendations.push({
      type: "TXT",
      host: `_dmarc.${domain}`,
      titleEn: "Upgrade DMARC from p=none to p=quarantine or p=reject",
      titleBn: "DMARC নীতি p=none থেকে p=quarantine বা p=reject-এ উন্নীত করুন",
      value: dmarc.record.replace(/p=none/i, "p=quarantine"),
      noteEn: "Once you verify legitimate senders pass SPF/DKIM, enforce quarantine or reject.",
      noteBn: "বৈধ ইমেইল সার্ভারগুলো যাচাই করে নিলে quarantine বা reject চালু করুন।"
    });
  }

  if (!caaPresent) {
    recommendations.push({
      type: "CAA",
      host: "@",
      titleEn: "Add a CAA record to restrict TLS certificate issuance",
      titleBn: "TLS সার্টিফিকেট ইস্যু সীমিত করতে CAA রেকর্ড যোগ করুন",
      value: '0 issue "letsencrypt.org"',
      noteEn: "Restricts which Certificate Authorities may issue SSL/TLS certificates for your domain (adjust to your CA).",
      noteBn: "শুধু আপনার নির্ধারিত Certificate Authority যেন SSL সার্টিফিকেট ইস্যু করতে পারে তা নিশ্চিত করে।"
    });
  }

  return {
    domain,
    provider: aRes.provider,
    checkedAt: new Date().toISOString(),
    score,
    grade,
    records: {
      A: aRecords,
      AAAA: aaaaRecords,
      MX: mxRecords,
      NS: nsRecords,
      TXT: txtRecords,
      CAA: caaRecords
    },
    checks: {
      spf,
      dmarc,
      dkim: {
        checkedSelectors: COMMON_DKIM_SELECTORS,
        found: dkimFound,
        present: dkimFound.length > 0,
        score: dkimScore
      },
      caa: {
        present: caaPresent,
        records: caaRecords,
        score: caaScore
      },
      dnssec: {
        validated: dnssecValid,
        score: dnssecScore
      },
      nameservers: {
        count: nsRecords.length,
        redundant: hasRedundantNs,
        score: infraScore
      }
    },
    recommendations
  };
}
