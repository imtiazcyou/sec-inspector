/**
 * SecInspector — Phishing & Suspicious URL Inspector
 * Offline heuristic, RFC 3492 Punycode homograph & brand lookalike engine (Bangladesh + Global targets).
 * 100% local/offline — never fetches or visits suspicious URLs.
 * Defensive security & awareness tool only.
 */

import {
  decodeHostname,
  buildSkeleton,
  analyzeHostnameScripts
} from "./punycode.mjs";

const MULTI_PART_SUFFIXES = new Set([
  "com.bd", "gov.bd", "org.bd", "edu.bd", "net.bd", "ac.bd", "mil.bd", "info.bd",
  "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
  "co.in", "net.in", "org.in", "gov.in", "com.sg", "com.my", "com.pk", "co.jp", "com.br"
]);

/**
 * Verified official-domains registry (Bangladesh + Global).
 * Each entry has an explicit allowlist of verified official domains.
 */
export const PROTECTED_BRANDS = [
  // Bangladesh MFS, Banks, Govt, E-Commerce & Telecom
  { name: "bKash", domain: "bkash.com", officialDomains: ["bkash.com"], region: "BD", keywords: ["bkash"] },
  { name: "Nagad", domain: "nagad.com.bd", officialDomains: ["nagad.com.bd"], region: "BD", keywords: ["nagad"] },
  { name: "Rocket (DBBL)", domain: "dutchbanglabank.com", officialDomains: ["dutchbanglabank.com"], region: "BD", keywords: ["dbblrocket", "rocketdbbl", "rocketbd"] },
  { name: "Upay", domain: "upaybd.com", officialDomains: ["upaybd.com"], region: "BD", keywords: ["upaybd"] },
  { name: "Dutch-Bangla Bank", domain: "dutchbanglabank.com", officialDomains: ["dutchbanglabank.com"], region: "BD", keywords: ["dutchbangla", "dutchbanglabank", "dbbl"] },
  { name: "Sonali Bank", domain: "sonalibank.com.bd", officialDomains: ["sonalibank.com.bd"], region: "BD", keywords: ["sonalibank"] },
  { name: "BRAC Bank", domain: "bracbank.com", officialDomains: ["bracbank.com"], region: "BD", keywords: ["bracbank"] },
  { name: "City Bank", domain: "citybankplc.com", officialDomains: ["citybankplc.com", "thecitybank.com"], region: "BD", keywords: ["citybank", "citybankplc", "thecitybank"] },
  { name: "Islami Bank", domain: "islamibankbd.com", officialDomains: ["islamibankbd.com"], region: "BD", keywords: ["islamibank", "islamibankbd"] },
  { name: "Pubali Bank", domain: "pubalibangla.com", officialDomains: ["pubalibangla.com", "pubalibankbd.com"], region: "BD", keywords: ["pubalibank", "pubalibangla"] },
  { name: "Eastern Bank", domain: "ebl.com.bd", officialDomains: ["ebl.com.bd"], region: "BD", keywords: ["easternbank", "eblbd"] },
  { name: "Bangladesh NID Wing", domain: "nidw.gov.bd", officialDomains: ["nidw.gov.bd", "ecs.gov.bd"], region: "BD", keywords: ["nidw", "nidbd", "bdnid", "smartnid"] },
  { name: "Daraz Bangladesh", domain: "daraz.com.bd", officialDomains: ["daraz.com.bd", "daraz.com"], region: "BD", keywords: ["daraz"] },
  { name: "Pathao", domain: "pathao.com", officialDomains: ["pathao.com"], region: "BD", keywords: ["pathao"] },
  { name: "Grameenphone", domain: "grameenphone.com", officialDomains: ["grameenphone.com"], region: "BD", keywords: ["grameenphone", "mygp"] },
  { name: "Banglalink", domain: "banglalink.net", officialDomains: ["banglalink.net"], region: "BD", keywords: ["banglalink", "mybl"] },
  { name: "Robi", domain: "robi.com.bd", officialDomains: ["robi.com.bd"], region: "BD", keywords: ["robibd", "myrobi"] },
  // Global Platforms & Financial Services
  { name: "Google", domain: "google.com", officialDomains: ["google.com", "google.com.bd", "gmail.com", "googleapis.com", "gstatic.com", "youtube.com"], region: "Global", keywords: ["google", "gmail"] },
  { name: "Facebook", domain: "facebook.com", officialDomains: ["facebook.com", "fb.com", "messenger.com"], region: "Global", keywords: ["facebook"] },
  { name: "Instagram", domain: "instagram.com", officialDomains: ["instagram.com"], region: "Global", keywords: ["instagram"] },
  { name: "WhatsApp", domain: "whatsapp.com", officialDomains: ["whatsapp.com", "wa.me"], region: "Global", keywords: ["whatsapp"] },
  { name: "PayPal", domain: "paypal.com", officialDomains: ["paypal.com", "paypal.me"], region: "Global", keywords: ["paypal"] },
  { name: "Binance", domain: "binance.com", officialDomains: ["binance.com", "binance.us"], region: "Global", keywords: ["binance"] },
  { name: "GitHub", domain: "github.com", officialDomains: ["github.com", "github.io", "githubusercontent.com"], region: "Global", keywords: ["github"] },
  { name: "Microsoft", domain: "microsoft.com", officialDomains: ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"], region: "Global", keywords: ["microsoft", "outlook", "office365", "onedrive"] },
  { name: "Apple", domain: "apple.com", officialDomains: ["apple.com", "icloud.com"], region: "Global", keywords: ["apple", "icloud"] },
  { name: "Amazon", domain: "amazon.com", officialDomains: ["amazon.com", "amazon.co.uk", "amazon.in"], region: "Global", keywords: ["amazon"] },
  { name: "Netflix", domain: "netflix.com", officialDomains: ["netflix.com"], region: "Global", keywords: ["netflix"] },
  { name: "Telegram", domain: "telegram.org", officialDomains: ["telegram.org", "t.me"], region: "Global", keywords: ["telegram"] }
];

const URL_SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "shorturl.at",
  "rebrand.ly", "goo.gl", "ow.ly", "tiny.cc", "bl.ink", "buff.ly", "s.id", "v.gd"
]);

const HIGH_RISK_TLD_WEIGHTS = {
  tk: 22, ml: 22, ga: 22, cf: 22, gq: 22,
  zip: 22, mov: 20, click: 18, top: 18, cfd: 18, sbs: 18,
  xyz: 14, work: 14, buzz: 14, loan: 18, quest: 14, icu: 14, rest: 14, monster: 14
};

const SENSITIVE_KEYWORDS_EN = [
  "login", "signin", "sign-in", "verify", "verification", "account", "secure",
  "update", "confirm", "banking", "wallet", "otp", "pin", "kyc", "password",
  "suspend", "suspended", "urgent", "claim", "bonus", "prize", "reward", "gift", "unlock"
];

const SENSITIVE_KEYWORDS_BN = [
  "লগইন", "ভেরিফাই", "পিন", "ওটিপি", "বোনাস", "পুরস্কার", "উপহার",
  "একাউন্ট", "অ্যাকাউন্ট", "কেওয়াইসি", "জরুরি", "ফ্রি"
];

const OPEN_REDIRECT_PARAMS = new Set([
  "url", "redirect", "redirect_uri", "redirect_url", "next", "return",
  "return_to", "returnto", "goto", "target", "dest", "destination", "continue", "redir"
]);

export function normalizeConfusables(str) {
  return buildSkeleton(str, { includeDigitConfusables: true, includeLigatures: true });
}

export function levenshtein(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  const prev = new Array(b.length + 1);
  const curr = new Array(b.length + 1);
  for (let j = 0; j <= b.length; j++) prev[j] = j;
  for (let i = 1; i <= a.length; i++) {
    curr[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
    }
    for (let j = 0; j <= b.length; j++) prev[j] = curr[j];
  }
  return prev[b.length];
}

function isIpv4(host) {
  return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) &&
    host.split(".").every((n) => Number(n) >= 0 && Number(n) <= 255);
}

function isIpv6(host) {
  return host.startsWith("[") && host.endsWith("]") && host.includes(":");
}

export function splitDomain(hostname) {
  const clean = String(hostname ?? "").toLowerCase().replace(/\.$/, "");
  if (isIpv4(clean) || isIpv6(clean) || !clean.includes(".")) {
    return { subdomain: "", registrableDomain: clean, sld: clean, tld: "" };
  }
  const parts = clean.split(".");
  if (parts.length >= 3) {
    const lastTwo = parts.slice(-2).join(".");
    if (MULTI_PART_SUFFIXES.has(lastTwo)) {
      const registrableDomain = parts.slice(-3).join(".");
      const subdomain = parts.slice(0, -3).join(".");
      return { subdomain, registrableDomain, sld: parts[parts.length - 3], tld: lastTwo };
    }
  }
  const registrableDomain = parts.slice(-2).join(".");
  const subdomain = parts.slice(0, -2).join(".");
  return { subdomain, registrableDomain, sld: parts[parts.length - 2], tld: parts[parts.length - 1] };
}

function safeDecodeUri(str) {
  try {
    return decodeURIComponent(str);
  } catch {
    return str;
  }
}

function detectBrandImpersonation({
  unicodeHostname,
  isPunycode,
  registrableDomain,
  subdomain,
  sld,
  decodedSplit,
  pathQueryHash
}) {
  // 1. Exact verified official domain allowlist match (ASCII only)
  if (!isPunycode) {
    for (const brand of PROTECTED_BRANDS) {
      if (brand.officialDomains.includes(registrableDomain)) {
        return { isOfficial: true, brand };
      }
    }
  }

  // 2. TRUE HOMOGRAPH DETECTION on decoded Unicode hostname
  if (isPunycode) {
    const uniSldSkeleton = buildSkeleton(decodedSplit.sld, { includeDigitConfusables: true, includeLigatures: true });
    const uniDomainSkeleton = buildSkeleton(decodedSplit.registrableDomain, { includeDigitConfusables: true, includeLigatures: true });
    const uniSubSkeleton = buildSkeleton(decodedSplit.subdomain, { includeDigitConfusables: true, includeLigatures: true });

    for (const brand of PROTECTED_BRANDS) {
      const officialSlds = new Set(brand.officialDomains.map((d) => splitDomain(d).sld));
      const allTargets = new Set([...officialSlds, ...brand.keywords.filter((kw) => kw.length >= 4)]);

      if (brand.officialDomains.includes(uniDomainSkeleton) || allTargets.has(uniSldSkeleton)) {
        return {
          isOfficial: false,
          type: "homograph",
          brand,
          matchedToken: decodedSplit.registrableDomain
        };
      }

      if (uniSubSkeleton && (brand.officialDomains.some((d) => uniSubSkeleton.includes(d)) ||
          brand.keywords.some((kw) => kw.length >= 4 && uniSubSkeleton.includes(kw)))) {
        return {
          isOfficial: false,
          type: "homograph-subdomain",
          brand,
          matchedToken: unicodeHostname
        };
      }

      for (const kw of brand.keywords) {
        if (kw.length >= 4 && uniSldSkeleton.includes(kw)) {
          return {
            isOfficial: false,
            type: "homograph-combo",
            brand,
            matchedToken: decodedSplit.registrableDomain
          };
        }
      }
    }
  }

  // 3. ASCII & Normalized Skeleton checks
  const normSub = normalizeConfusables(subdomain);
  const normSld = normalizeConfusables(sld);
  const normPath = normalizeConfusables(pathQueryHash);

  for (const brand of PROTECTED_BRANDS) {
    const brandSld = splitDomain(brand.domain).sld;

    // 3a. Brand domain or keyword placed in subdomain
    if (normSub && (brand.officialDomains.some((d) => normSub.includes(d)) ||
        brand.keywords.some((kw) => kw.length >= 4 && normSub.includes(kw)))) {
      return {
        isOfficial: false,
        type: "brand-in-subdomain",
        brand,
        matchedToken: subdomain
      };
    }

    // 3b. Brand keyword embedded in another registrable domain or confusable lookalike
    for (const kw of brand.keywords) {
      if (kw.length >= 4 && normSld.includes(kw) && !brand.officialDomains.includes(registrableDomain)) {
        const isExactSkeleton = normSld === kw;
        return {
          isOfficial: false,
          type: isExactSkeleton ? "lookalike-confusable" : "brand-combo-domain",
          brand,
          matchedToken: registrableDomain
        };
      }
    }

    // 3c. Typosquatting / Levenshtein distance against brand SLD
    if (brandSld.length >= 4 && normSld.length >= 4) {
      const dist = levenshtein(normSld, brandSld);
      const maxDist = brandSld.length >= 7 ? 2 : 1;
      if (dist > 0 && dist <= maxDist) {
        return {
          isOfficial: false,
          type: "typosquatting",
          brand,
          distance: dist,
          matchedToken: registrableDomain
        };
      }
      if (dist === 0 && !brand.officialDomains.includes(registrableDomain)) {
        return {
          isOfficial: false,
          type: "homoglyph-or-tld-swap",
          brand,
          distance: 0,
          matchedToken: registrableDomain
        };
      }
    }

    // 3d. Brand keyword in path, query, or fragment with login/sensitive lure
    if (brand.keywords.some((kw) => kw.length >= 5 && normPath.includes(kw))) {
      const hasLure = SENSITIVE_KEYWORDS_EN.some((w) => normPath.includes(w)) ||
        SENSITIVE_KEYWORDS_BN.some((w) => pathQueryHash.includes(w));
      if (hasLure) {
        return {
          isOfficial: false,
          type: "brand-in-path-lure",
          brand,
          matchedToken: pathQueryHash
        };
      }
    }
  }

  return null;
}

export function inspectUrl(rawInput) {
  const raw = String(rawInput ?? "").trim();
  if (!raw) {
    throw new Error("Please enter a URL or link to inspect.");
  }
  if (raw.length > 8192) {
    throw new Error("URL exceeds maximum supported length (8192 characters).");
  }

  const lowerRaw = raw.toLowerCase();
  const signals = [];

  // Dangerous non-web schemes (javascript:, data:, vbscript:, blob:, file:)
  if (/^(javascript|data|vbscript|blob|file):/i.test(lowerRaw)) {
    const scheme = lowerRaw.split(":")[0] + ":";
    signals.push({
      id: "dangerous-scheme",
      severity: "high",
      weight: 95,
      titleEn: "Dangerous URI scheme (" + scheme + ")",
      titleBn: "বিপজ্জনক URI স্কিম (" + scheme + ")",
      detailEn: "This link executes script, references local files, or embeds a payload directly instead of opening a standard web URL.",
      detailBn: "এই লিংকটি সাধারণ ওয়েবসাইট খোলার বদলে সরাসরি ব্রাউজারে কোড বা এমবেডেড ডেটা চালাতে পারে।"
    });
    return {
      input: raw,
      normalized: raw,
      score: 95,
      verdict: "high",
      anatomy: {
        protocol: scheme,
        userinfo: "",
        hostname: "",
        unicodeHostname: "",
        decodedHostname: "",
        isPunycode: false,
        mixedScript: false,
        port: "",
        subdomain: "",
        registrableDomain: "",
        tld: "",
        path: raw.slice(scheme.length),
        queryParams: [],
        hash: ""
      },
      characterAnalysis: [],
      impersonation: null,
      signals,
      advice: {
        en: [
          "Do not open or paste this link into your browser address bar.",
          "Delete suspicious messages containing javascript:, data:, or blob: links."
        ],
        bn: [
          "এই লিংকটি কখনো ব্রাউজারে খুলবেন না বা পেস্ট করবেন না।",
          "সন্দেহজনক মেসেজে javascript:, data: বা blob: লিংক থাকলে সাথে সাথে মুছে ফেলুন।"
        ]
      }
    };
  }

  const hasExplicitScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw);
  const normalizedInput = hasExplicitScheme ? raw : "https://" + raw;

  let parsed;
  try {
    parsed = new URL(normalizedInput);
  } catch {
    throw new Error("Invalid URL format. Please check the link and try again.");
  }

  const hostname = parsed.hostname.toLowerCase();
  const decoded = decodeHostname(hostname);
  const unicodeHostname = decoded.unicodeHostname;
  const isPunycode = decoded.isPunycode;
  const scriptInfo = analyzeHostnameScripts(unicodeHostname);

  const userinfo = parsed.username ? (parsed.password ? parsed.username + ":****" : parsed.username) : "";
  const asciiSplit = splitDomain(hostname);
  const decodedSplit = splitDomain(unicodeHostname);
  const { subdomain, registrableDomain, sld, tld } = asciiSplit;
  const queryParams = Array.from(parsed.searchParams.entries());
  const rawPathQueryHash = parsed.pathname + parsed.search + parsed.hash;
  const decodedPathQueryHash = safeDecodeUri(rawPathQueryHash).toLowerCase();

  const anatomy = {
    protocol: parsed.protocol,
    userinfo,
    hostname,
    unicodeHostname,
    decodedHostname: unicodeHostname,
    isPunycode,
    mixedScript: scriptInfo.mixedScript,
    port: parsed.port || "",
    subdomain,
    registrableDomain,
    tld,
    path: parsed.pathname || "/",
    queryParams,
    hash: parsed.hash || ""
  };

  // 0. Zero-width or Bidirectional (BiDi) Unicode control characters
  if (/[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/.test(raw)) {
    signals.push({
      id: "bidi-or-zerowidth-chars",
      severity: "high",
      weight: 42,
      titleEn: "Hidden zero-width or BiDi text-direction control characters",
      titleBn: "লুকানো জিরো-উইডথ বা BiDi কন্ট্রোল ক্যারেক্টার শনাক্ত হয়েছে",
      detailEn: "Invisible Unicode or right-to-left override (RLO) characters can disguise a link's true extension or domain visually.",
      detailBn: "অদৃশ্য ইউনিকোড বা টেক্সট-দিক পরিবর্তনকারী (RLO) অক্ষর ব্যবহার করে আসল ডোমেইন বা ফাইল এক্সটেনশন লুকানো হতে পারে।"
    });
  }

  // 0b. Obfuscated IPv4 (decimal/hex/octal), IPv6 literal, or Private/SSRF IP target
  const rawHostToken = raw.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "").split(/[/?#]/)[0].split("@").pop().replace(/:\d+$/, "");
  const isObfuscatedIp = /^(?:0x[0-9a-f]+|\d{8,10}|0[0-7]+\.[0-7.]+)$/i.test(rawHostToken);
  const isIpv6Literal = hostname.startsWith("[") && hostname.endsWith("]");
  const isPrivateOrLoopback =
    hostname === "localhost" ||
    /^127\./.test(hostname) ||
    /^10\./.test(hostname) ||
    /^192\.168\./.test(hostname) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(hostname) ||
    /^169\.254\./.test(hostname) ||
    hostname === "0.0.0.0" ||
    hostname === "[::1]" ||
    /^\[(fe80|fc|fd)/i.test(hostname);

  if (isObfuscatedIp) {
    signals.push({
      id: "obfuscated-ip-host",
      severity: "high",
      weight: 48,
      titleEn: "Obfuscated IP address format (" + rawHostToken + " -> " + hostname + ")",
      titleBn: "গোপন/অবফাসকেটেড IP ফরম্যাট (" + rawHostToken + " -> " + hostname + ")",
      detailEn: "Decimal, hexadecimal, or octal IP notation is frequently used to bypass naive URL filters and hide the real destination.",
      detailBn: "ডেসিমাল, হেক্স বা অক্টাল IP ব্যবহার করে সাধারণ লিংক ফিল্টার এড়ানোর চেষ্টা করা হয়।"
    });
  } else if (isIpv6Literal) {
    signals.push({
      id: "ipv6-literal-host",
      severity: "medium",
      weight: 28,
      titleEn: "Direct IPv6 literal address (" + hostname + ")",
      titleBn: "সরাসরি IPv6 অ্যাড্রেস ব্যবহার করা হয়েছে (" + hostname + ")",
      detailEn: "Public legitimate services rarely ask users to sign in via raw IPv6 literals.",
      detailBn: "বৈধ ওয়েবসাইট সাধারণত সরাসরি IPv6 অ্যাড্রেসে লগইন করতে বলে না।"
    });
  }

  if (isPrivateOrLoopback) {
    signals.push({
      id: "private-or-loopback-target",
      severity: "high",
      weight: 38,
      titleEn: "Internal / private network or loopback target (" + hostname + ")",
      titleBn: "প্রাইভেট নেটওয়ার্ক বা লোকালহোস্ট টার্গেট (" + hostname + ")",
      detailEn: "This URL targets a private, loopback, or cloud-metadata IP range (SSRF / local-network exposure risk).",
      detailBn: "এই লিংকটি প্রাইভেট নেটওয়ার্ক, লোকালহোস্ট বা ক্লাউড মেটাডাটা IP-কে নির্দেশ করছে (SSRF ঝুঁকি)।"
    });
  }

  // 1. Userinfo @ trick
  const authorityPart = raw.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "").split(/[/?#]/)[0];
  if (parsed.username || parsed.password || authorityPart.includes("@") || /%40/i.test(authorityPart)) {
    signals.push({
      id: "at-userinfo-trick",
      severity: "high",
      weight: 45,
      titleEn: "Credential / '@' redirect trick detected",
      titleBn: "'@' চিহ্ন ব্যবহার করে ডোমেইন লুকানোর কৌশল ধরা পড়েছে",
      detailEn: "Browsers treat everything before '@' as credentials and actually navigate to '" + unicodeHostname + "'. Attackers use this to disguise phishing domains.",
      detailBn: "ব্রাউজার '@' চিহ্নের আগের অংশ উপেক্ষা করে আসলে '" + unicodeHostname + "' সাইটে নিয়ে যায়। ফিশিং লিংকে এটি খুব প্রচলিত কৌশল।"
    });
  }

  // 2. Raw IPv4 / IPv6 host
  if (isIpv4(hostname) || isIpv6(hostname)) {
    signals.push({
      id: "raw-ip-host",
      severity: "high",
      weight: 40,
      titleEn: "Raw IP address used instead of a domain name",
      titleBn: "ডোমেইন নামের বদলে সরাসরি IP অ্যাড্রেস ব্যবহার করা হয়েছে",
      detailEn: "Legitimate banks, MFS services, and major platforms use registered domain names, not raw IP addresses.",
      detailBn: "বৈধ ব্যাংক, বিকাশ/নগদ বা পরিচিত প্ল্যাটফর্ম কখনো সরাসরি IP অ্যাড্রেসে লগইন পেজ দেয় না।"
    });
  }

  // 3. Punycode / IDN detection (cautious Medium signal alone)
  if (isPunycode) {
    signals.push({
      id: "punycode-idn",
      severity: "medium",
      weight: 26,
      titleEn: "Internationalized Domain Name / Punycode (" + hostname + " -> " + unicodeHostname + ")",
      titleBn: "ভিন্ন বর্ণমালার ডোমেইন / Punycode (" + hostname + " -> " + unicodeHostname + ")",
      detailEn: "Decoded Unicode hostname is '" + unicodeHostname + "'. While legitimate international domains exist, attackers frequently abuse IDN/Punycode for homograph spoofing.",
      detailBn: "ডিকোড করা ইউনিকোড ডোমেইন হলো '" + unicodeHostname + "'। বৈধ আন্তর্জাতিক ডোমেইন থাকলেও হ্যাকাররা অনেক সময় দেখতে একই রকম অক্ষর দিয়ে নকল ডোমেইন বানায়।"
    });
  }

  // 4. Mixed-script detection in any single label
  if (scriptInfo.mixedScript) {
    const descEn = scriptInfo.mixedScriptLabels.map((m) => "'" + m.label + "' mixes " + m.scripts.join(" + ")).join("; ");
    signals.push({
      id: "mixed-script-label",
      severity: "high",
      weight: 35,
      titleEn: "Mixed Unicode scripts in domain label (" + descEn + ")",
      titleBn: "একই ডোমেইন লেবেলে মিশ্র বর্ণমালা শনাক্ত হয়েছে (" + descEn + ")",
      detailEn: "Combining Latin with Cyrillic, Greek, or Armenian characters in the same label is a strong indicator of an IDN homograph phishing attack.",
      detailBn: "একই ডোমেইনে ল্যাটিন ও সিরিলিক/গ্রিক অক্ষর একসাথে ব্যবহার করা সাধারণত হোমোগ্রাফ ফিশিং আক্রমণের স্পষ্ট লক্ষণ।"
    });
  }

  // 5. Brand Impersonation / Homograph / Typosquatting
  const brandResult = detectBrandImpersonation({
    unicodeHostname,
    isPunycode,
    registrableDomain,
    subdomain,
    sld,
    decodedSplit,
    pathQueryHash: decodedPathQueryHash
  });

  let impersonation = null;

  if (brandResult && !brandResult.isOfficial) {
    impersonation = {
      brandName: brandResult.brand.name,
      officialDomain: brandResult.brand.domain,
      region: brandResult.brand.region,
      type: brandResult.type
    };
    const isHomograph = brandResult.type.includes("homograph");
    const weightMap = {
      "homograph": 65,
      "homograph-subdomain": 65,
      "homograph-combo": 65,
      "brand-in-subdomain": 55,
      "lookalike-confusable": 55,
      "brand-combo-domain": 50,
      "homoglyph-or-tld-swap": 55,
      "typosquatting": 48,
      "brand-in-path-lure": 35
    };
    const weight = weightMap[brandResult.type] ?? 45;
    signals.push({
      id: "brand-" + brandResult.type,
      severity: "high",
      weight,
      titleEn: isHomograph
        ? "IDN Homograph impersonation of " + brandResult.brand.name + " (" + brandResult.type + ")"
        : "Possible " + brandResult.brand.name + " impersonation (" + brandResult.type + ")",
      titleBn: isHomograph
        ? brandResult.brand.name + "-এর হোমোগ্রাফ ফিশিং নকল (" + brandResult.type + ")"
        : "সম্ভাব্য " + brandResult.brand.name + " নকল/ফিশিং ডোমেইন (" + brandResult.type + ")",
      detailEn: isHomograph
        ? "Decoded domain '" + unicodeHostname + "' uses lookalike Unicode characters to visually mimic " + brandResult.brand.name + " (official: '" + brandResult.brand.domain + "'), while actually resolving to '" + hostname + "'."
        : "This link resembles " + brandResult.brand.name + ", whose official domain is '" + brandResult.brand.domain + "', but actually points to '" + registrableDomain + "'.",
      detailBn: isHomograph
        ? "ডিকোড করা ডোমেইন '" + unicodeHostname + "' দেখতে হুবহু " + brandResult.brand.name + " (অফিসিয়াল: '" + brandResult.brand.domain + "')-এর মতো হলেও এতে ভিন্ন বর্ণমালার অক্ষর লুকানো আছে (আসল Punycode: '" + hostname + "')।"
        : "এই লিংকটি " + brandResult.brand.name + "-এর মতো দেখালেও আসল ডোমেইন '" + brandResult.brand.domain + "' নয়; এটি আসলে '" + registrableDomain + "' সাইটে নিয়ে যাচ্ছে।"
    });
  } else if (brandResult && brandResult.isOfficial) {
    signals.push({
      id: "official-known-brand",
      severity: "info",
      weight: 0,
      titleEn: "Matches verified official " + brandResult.brand.name + " domain (" + registrableDomain + ")",
      titleBn: brandResult.brand.name + "-এর যাচাইকৃত অফিসিয়াল ডোমেইনের (" + registrableDomain + ") সাথে মিলেছে",
      detailEn: "The registrable domain matches our verified official allowlist. Still check HTTPS and page context before entering credentials.",
      detailBn: "মূল ডোমেইনটি যাচাইকৃত অফিসিয়াল তালিকার সাথে মিলেছে। তবু পাসওয়ার্ড বা OTP দেওয়ার আগে HTTPS ও পেজের কনটেক্সট দেখে নিন।"
    });
  }

  // 6. URL Shortener
  if (URL_SHORTENERS.has(registrableDomain)) {
    signals.push({
      id: "url-shortener",
      severity: "medium",
      weight: 25,
      titleEn: "URL shortener service (" + registrableDomain + ")",
      titleBn: "শর্ট লিংক সার্ভিস (" + registrableDomain + ")",
      detailEn: "Shortened links hide the true destination website. Because SecInspector works 100% offline, it does not follow redirects — verify the final destination carefully.",
      detailBn: "শর্ট লিংক আসল গন্তব্য লুকিয়ে রাখে। SecInspector সম্পূর্ণ অফলাইনে কাজ করে বলে রিডাইরেক্ট ফলো করে না — ক্লিক করার আগে সতর্ক থাকুন।"
    });
  }

  // 7. High-risk / frequently abused TLD
  if (tld && HIGH_RISK_TLD_WEIGHTS[tld]) {
    signals.push({
      id: "high-risk-tld",
      severity: "medium",
      weight: HIGH_RISK_TLD_WEIGHTS[tld],
      titleEn: "Frequently abused top-level domain (." + tld + ")",
      titleBn: "ফিশিংয়ে বেশি ব্যবহৃত TLD (." + tld + ")",
      detailEn: "The '." + tld + "' extension is often used in disposable phishing campaigns because registration is free or very cheap.",
      detailBn: "'." + tld + "' ডোমেইন এক্সটেনশন ফ্রি বা খুব সস্তা হওয়ায় ফিশিং ক্যাম্পেইনে তুলনামূলক বেশি ব্যবহৃত হয়।"
    });
  }

  // 8. Open-redirect query parameter pointing to an external domain
  const openRedirectHits = [];
  for (const [k, v] of queryParams) {
    if (OPEN_REDIRECT_PARAMS.has(k.toLowerCase())) {
      const val = safeDecodeUri(v.trim()).trim();
      if (/^(https?:\/\/|\/\/)/i.test(val)) {
        try {
          const targetUrl = new URL(val.startsWith("//") ? "https:" + val : val);
          const targetReg = splitDomain(targetUrl.hostname).registrableDomain;
          if (targetReg && targetReg !== registrableDomain) {
            openRedirectHits.push(k + " -> " + targetReg);
          }
        } catch {
          // ignore malformed param
        }
      }
    }
  }
  if (openRedirectHits.length > 0) {
    signals.push({
      id: "open-redirect-param",
      severity: "medium",
      weight: 28,
      titleEn: "External redirect parameter detected (" + openRedirectHits[0] + ")",
      titleBn: "বাইরের ডোমেইনে রিডাইরেক্ট প্যারামিটার পাওয়া গেছে (" + openRedirectHits[0] + ")",
      detailEn: "Query parameters redirecting to a different domain are often abused to bounce victims from a trusted site to a phishing page.",
      detailBn: "লিংকের প্যারামিটারে অন্য ডোমেইনে রিডাইরেক্ট দেওয়া আছে, যা অনেক সময় ভুয়া সাইটে নিয়ে যেতে ব্যবহৃত হয়।"
    });
  }

  // 9. Double-encoding or excessive percent-encoding
  const pctMatches = raw.match(/%[0-9a-fA-F]{2}/g) || [];
  const hasDoubleEncoding = /%25[0-9a-fA-F]{2}/i.test(raw);
  if (hasDoubleEncoding || pctMatches.length >= 6) {
    signals.push({
      id: "excessive-percent-encoding",
      severity: "medium",
      weight: hasDoubleEncoding ? 22 : 14,
      titleEn: hasDoubleEncoding
        ? "Double URL percent-encoding (%25xx) detected"
        : "Excessive URL percent-encoding (" + pctMatches.length + " encoded sequences)",
      titleBn: hasDoubleEncoding
        ? "ডাবল URL এনকোডিং (%25xx) শনাক্ত হয়েছে"
        : "অতিরিক্ত URL এনকোডিং (" + pctMatches.length + "টি এনকোডেড অংশ)",
      detailEn: "Obfuscating URLs with heavy or double percent-encoding is a common technique to evade basic inspection.",
      detailBn: "অতিরিক্ত বা ডাবল এনকোডিং ব্যবহার করে অনেক সময় সন্দেহজনক লিংক লুকানোর চেষ্টা করা হয়।"
    });
  }

  // 10. Protocol check (HTTP) & Sensitive Lure Keywords (English + Bangla)
  const fullInspectText = hostname + decodedPathQueryHash;
  const matchedEn = SENSITIVE_KEYWORDS_EN.filter((kw) => fullInspectText.includes(kw));
  const matchedBn = SENSITIVE_KEYWORDS_BN.filter((kw) => decodedPathQueryHash.includes(kw));
  const matchedKeywords = [...matchedEn, ...matchedBn];

  if (hasExplicitScheme && parsed.protocol === "http:") {
    const hasSensitive = matchedKeywords.length > 0;
    signals.push({
      id: "insecure-http",
      severity: hasSensitive ? "high" : "medium",
      weight: hasSensitive ? 28 : 12,
      titleEn: hasSensitive ? "Unencrypted HTTP on sensitive/login URL" : "Unencrypted HTTP connection",
      titleBn: hasSensitive ? "লগইন বা সংবেদনশীল লিংকে অনিরাপদ HTTP" : "অনিরাপদ HTTP সংযোগ (HTTPS নেই)",
      detailEn: "Traffic over HTTP is not encrypted. Never enter passwords, PINs, or OTPs on an HTTP page.",
      detailBn: "HTTP সংযোগ এনক্রিপ্টেড নয়। এমন পেজে কখনো পাসওয়ার্ড, পিন বা OTP দেবেন না।"
    });
  }

  // 11. Excessive subdomains
  const subLabels = subdomain ? subdomain.split(".").filter(Boolean) : [];
  if (subLabels.length >= 3) {
    signals.push({
      id: "excessive-subdomains",
      severity: "medium",
      weight: 16,
      titleEn: "Excessive subdomain depth (" + subLabels.length + " levels)",
      titleBn: "অতিরিক্ত সাবডোমেইন (" + subLabels.length + " স্তর)",
      detailEn: "Deeply nested subdomains are frequently used to push the true domain out of view on mobile screens.",
      detailBn: "মোবাইল স্ক্রিনে আসল ডোমেইন আড়াল করার জন্য অনেকগুলো সাবডোমেইন ব্যবহার করা হয়।"
    });
  }

  // 12. Non-standard port
  if (parsed.port && !["80", "443"].includes(parsed.port)) {
    signals.push({
      id: "non-standard-port",
      severity: "medium",
      weight: 15,
      titleEn: "Non-standard port (:" + parsed.port + ")",
      titleBn: "অস্বাভাবিক পোর্ট নম্বর (:" + parsed.port + ")",
      detailEn: "Public websites normally run on standard web ports (80/443). Unusual ports can indicate temporary or rogue servers.",
      detailBn: "সাধারণ পাবলিক ওয়েবসাইট ৮০/৪৪৩ পোর্টে চলে। অস্বাভাবিক পোর্ট অস্থায়ী বা সন্দেহজনক সার্ভারের ইঙ্গিত হতে পারে।"
    });
  }

  // 13. Phishing lure keywords on non-official domain
  if (matchedKeywords.length > 0 && !(brandResult && brandResult.isOfficial)) {
    const lureWeight = matchedKeywords.length >= 2 ? 18 : 10;
    signals.push({
      id: "sensitive-lure-keywords",
      severity: matchedKeywords.length >= 2 ? "medium" : "low",
      weight: lureWeight,
      titleEn: "Sensitive action keywords found (" + matchedKeywords.slice(0, 4).join(", ") + ")",
      titleBn: "সংবেদনশীল শব্দ পাওয়া গেছে (" + matchedKeywords.slice(0, 4).join(", ") + ")",
      detailEn: "Urgent login, OTP, verification, KYC, or bonus/claim words are common social-engineering triggers.",
      detailBn: "লগইন, ভেরিফিকেশন, OTP, KYC বা বোনাস/ক্লেইম জাতীয় শব্দ ফিশিং ফাঁদে বেশি ব্যবহার হয়।"
    });
  }

  // 14. Excess hyphens or very long URL
  const hyphenCount = (decodedSplit.sld.match(/-/g) || []).length;
  if (hyphenCount >= 3 || raw.length > 130) {
    signals.push({
      id: "obfuscated-length-hyphens",
      severity: "low",
      weight: 10,
      titleEn: "Unusually long URL or hyphen-stuffed domain",
      titleBn: "অস্বাভাবিক লম্বা লিংক বা ডোমেইনে অতিরিক্ত হাইফেন",
      detailEn: "Overly complex domains and long parameter strings are sometimes used to obscure malicious destinations.",
      detailBn: "অতিরিক্ত হাইফেন বা খুব লম্বা লিংক অনেক সময় আসল গন্তব্য আড়াল করতে ব্যবহার করা হয়।"
    });
  }

  const rawScore = signals.reduce((sum, s) => sum + s.weight, 0);
  const score = Math.min(100, Math.max(0, rawScore));
  const verdict = score >= 55 ? "high" : score >= 25 ? "medium" : "low";

  const advice = verdict === "high"
    ? {
        en: [
          "Do NOT enter any password, bKash/Nagad PIN, OTP, or card details on this link.",
          impersonation
            ? "Visit the official site directly by typing https://" + impersonation.officialDomain + " in your browser."
            : "Verify the sender through an independent official channel before opening."
        ],
        bn: [
          "এই লিংকে কোনোভাবেই পাসওয়ার্ড, বিকাশ/নগদ পিন, OTP বা কার্ডের তথ্য দেবেন না।",
          impersonation
            ? "অফিসিয়াল সাইটে যেতে ব্রাউজারে নিজে টাইপ করুন: https://" + impersonation.officialDomain
            : "ক্লিক করার আগে ভিন্ন অফিসিয়াল মাধ্যমে প্রেরকের পরিচয় যাচাই করুন।"
        ]
      }
    : verdict === "medium"
      ? {
          en: [
            "Proceed with caution — verify the destination domain and HTTPS certificate before signing in.",
            "Avoid sharing OTPs or sensitive personal information unless you independently trust the site."
          ],
          bn: [
            "সতর্ক থাকুন — লগইন করার আগে আসল ডোমেইন ও HTTPS সার্টিফিকেট যাচাই করুন।",
            "নিশ্চিত না হয়ে কোনো OTP বা ব্যক্তিগত তথ্য দেবেন না।"
          ]
        }
      : {
          en: [
            "No major structural phishing red flags were found in this URL.",
            "Offline heuristic checks cannot guarantee a site is safe — always verify HTTPS and page context before entering credentials."
          ],
          bn: [
            "এই লিংকের গঠনে বড় কোনো ফিশিং ঝুঁকি পাওয়া যায়নি।",
            "অফলাইন বিশ্লেষণ কখনো শতভাগ নিরাপত্তার গ্যারান্টি নয় — পাসওয়ার্ড বা তথ্য দেওয়ার আগে সবসময় HTTPS ও পেজের কনটেক্সট যাচাই করুন।"
          ]
        };

  return {
    input: raw,
    normalized: parsed.href,
    score,
    verdict,
    anatomy,
    characterAnalysis: scriptInfo.characterAnalysis,
    impersonation,
    signals,
    advice
  };
}
