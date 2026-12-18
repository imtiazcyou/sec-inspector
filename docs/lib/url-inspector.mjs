/**
 * SecInspector — Phishing & Suspicious URL Inspector
 * Offline heuristic + brand lookalike engine (Bangladesh + Global targets).
 * Defensive security & awareness tool only.
 */

const MULTI_PART_SUFFIXES = new Set([
  "com.bd", "gov.bd", "org.bd", "edu.bd", "net.bd", "ac.bd", "mil.bd", "info.bd",
  "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
  "co.in", "net.in", "org.in", "gov.in", "com.sg", "com.my", "com.pk", "co.jp", "com.br"
]);

export const PROTECTED_BRANDS = [
  // Bangladesh targets
  { name: "bKash", domain: "bkash.com", region: "BD", keywords: ["bkash"] },
  { name: "Nagad", domain: "nagad.com.bd", region: "BD", keywords: ["nagad"] },
  { name: "Dutch-Bangla Bank", domain: "dutchbanglabank.com", region: "BD", keywords: ["dutchbangla", "dutchbanglabank", "dbbl"] },
  { name: "Sonali Bank", domain: "sonalibank.com.bd", region: "BD", keywords: ["sonalibank"] },
  { name: "BRAC Bank", domain: "bracbank.com", region: "BD", keywords: ["bracbank"] },
  { name: "City Bank", domain: "citybankplc.com", region: "BD", keywords: ["citybank", "citybankplc", "thecitybank"] },
  { name: "Bangladesh NID Wing", domain: "nidw.gov.bd", region: "BD", keywords: ["nidw", "nidbd", "bdnid"] },
  { name: "Daraz Bangladesh", domain: "daraz.com.bd", region: "BD", keywords: ["daraz"] },
  { name: "Islami Bank", domain: "islamibankbd.com", region: "BD", keywords: ["islamibank", "islamibankbd"] },
  { name: "Upay", domain: "upaybd.com", region: "BD", keywords: ["upaybd"] },
  { name: "Pathao", domain: "pathao.com", region: "BD", keywords: ["pathao"] },
  { name: "Grameenphone", domain: "grameenphone.com", region: "BD", keywords: ["grameenphone", "mygp"] },
  // Global targets
  { name: "Google", domain: "google.com", region: "Global", keywords: ["google", "gmail"] },
  { name: "Facebook", domain: "facebook.com", region: "Global", keywords: ["facebook"] },
  { name: "PayPal", domain: "paypal.com", region: "Global", keywords: ["paypal"] },
  { name: "Binance", domain: "binance.com", region: "Global", keywords: ["binance"] },
  { name: "GitHub", domain: "github.com", region: "Global", keywords: ["github"] },
  { name: "Microsoft", domain: "microsoft.com", region: "Global", keywords: ["microsoft", "outlook", "office365", "onedrive"] },
  { name: "Apple", domain: "apple.com", region: "Global", keywords: ["apple", "icloud"] },
  { name: "Amazon", domain: "amazon.com", region: "Global", keywords: ["amazon"] },
  { name: "WhatsApp", domain: "whatsapp.com", region: "Global", keywords: ["whatsapp"] },
  { name: "Instagram", domain: "instagram.com", region: "Global", keywords: ["instagram"] }
];

const URL_SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "shorturl.at",
  "rebrand.ly", "goo.gl", "ow.ly", "tiny.cc", "bl.ink", "buff.ly", "s.id", "v.gd"
]);

const HIGH_RISK_TLDS = new Set([
  "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "zip", "mov",
  "cfd", "sbs", "work", "buzz", "loan", "quest", "icu", "rest", "cyou", "monster"
]);

// Note: some legitimate sites use .xyz or .cyou; this is a mild risk signal, never decisive alone.
const HIGH_RISK_TLD_WEIGHTS = {
  tk: 22, ml: 22, ga: 22, cf: 22, gq: 22,
  zip: 22, mov: 20, click: 18, top: 18, cfd: 18, sbs: 18,
  xyz: 14, work: 14, buzz: 14, loan: 18, quest: 14, icu: 14, rest: 14, monster: 14
};

const SENSITIVE_KEYWORDS = [
  "login", "signin", "sign-in", "verify", "verification", "account", "secure",
  "update", "confirm", "banking", "wallet", "otp", "pin", "kyc", "password",
  "suspend", "suspended", "urgent", "claim", "bonus", "prize", "reward", "gift", "unlock"
];

const CONFUSABLE_MAP = {
  "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "$": "s", "@": "a",
  // Cyrillic / Greek common homoglyphs
  "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
  "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u04cf": "l", "\u0455": "s",
  "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03b5": "e", "\u03b9": "i"
};

export function normalizeConfusables(str) {
  let out = str.toLowerCase();
  out = out.replace(/rn/g, "m").replace(/vv/g, "w");
  let mapped = "";
  for (const ch of out) {
    mapped += CONFUSABLE_MAP[ch] ?? ch;
  }
  return mapped;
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
  const clean = hostname.toLowerCase().replace(/\.$/, "");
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

function detectBrandImpersonation(hostname, registrableDomain, subdomain, sld, pathAndQuery) {
  // Exact official domain match -> safe
  for (const brand of PROTECTED_BRANDS) {
    if (registrableDomain === brand.domain) {
      return { isOfficial: true, brand };
    }
  }

  const normHost = normalizeConfusables(hostname);
  const normSub = normalizeConfusables(subdomain);
  const normSld = normalizeConfusables(sld);
  const normPath = normalizeConfusables(pathAndQuery);

  for (const brand of PROTECTED_BRANDS) {
    const brandSld = splitDomain(brand.domain).sld;

    // 1. Brand domain or brand keyword placed in subdomain (e.g. login.bkash.com.evil.tk)
    if (normSub && (normSub.includes(brand.domain) || brand.keywords.some((kw) => kw.length >= 4 && normSub.includes(kw)))) {
      return {
        isOfficial: false,
        type: "brand-in-subdomain",
        brand,
        matchedToken: subdomain
      };
    }

    // 2. Brand keyword embedded in another registrable domain (e.g. bkash-verify.xyz, nagad-offer.top)
    for (const kw of brand.keywords) {
      if (kw.length >= 4 && normSld.includes(kw) && registrableDomain !== brand.domain) {
        return {
          isOfficial: false,
          type: "brand-combo-domain",
          brand,
          matchedToken: registrableDomain
        };
      }
    }

    // 3. Typosquatting / Homoglyph lookalike against brand SLD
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
      if (dist === 0 && registrableDomain !== brand.domain) {
        return {
          isOfficial: false,
          type: "homoglyph-or-tld-swap",
          brand,
          distance: 0,
          matchedToken: registrableDomain
        };
      }
    }

    // 4. Brand keyword in path on unrelated domain with login/verify lure
    if (brand.keywords.some((kw) => kw.length >= 5 && normPath.includes(kw))) {
      const hasLure = SENSITIVE_KEYWORDS.some((w) => normPath.includes(w));
      if (hasLure) {
        return {
          isOfficial: false,
          type: "brand-in-path-lure",
          brand,
          matchedToken: pathAndQuery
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

  const lowerRaw = raw.toLowerCase();
  const signals = [];

  // Dangerous non-web schemes
  if (/^(javascript|data|vbscript|file):/i.test(lowerRaw)) {
    const scheme = lowerRaw.split(":")[0] + ":";
    signals.push({
      id: "dangerous-scheme",
      severity: "high",
      weight: 95,
      titleEn: `Dangerous URI scheme (${scheme})`,
      titleBn: `বিপজ্জনক URI স্কিম (${scheme})`,
      detailEn: "This link executes script or embedded payload directly in the browser instead of opening a normal website.",
      detailBn: "এই লিংকটি সাধারণ ওয়েবসাইট খোলার বদলে সরাসরি ব্রাউজারে কোড বা ডেটা চালাতে পারে।"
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
        port: "",
        subdomain: "",
        registrableDomain: "",
        tld: "",
        path: raw.slice(scheme.length),
        queryParams: [],
        hash: ""
      },
      impersonation: null,
      signals,
      advice: {
        en: ["Do not open or paste this link into your browser address bar.", "Delete suspicious messages containing javascript: or data: links."],
        bn: ["এই লিংকটি কখনো ব্রাউজারে খুলবেন না বা পেস্ট করবেন না।", "সন্দেহজনক মেসেজে javascript: বা data: লিংক থাকলে সাথে সাথে মুছে ফেলুন।"]
      }
    };
  }

  const hasExplicitScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw);
  const normalizedInput = hasExplicitScheme ? raw : `https://${raw}`;

  let parsed;
  try {
    parsed = new URL(normalizedInput);
  } catch {
    throw new Error("Invalid URL format. Please check the link and try again.");
  }

  const hostname = parsed.hostname.toLowerCase();
  const userinfo = parsed.username ? (parsed.password ? `${parsed.username}:****` : parsed.username) : "";
  const { subdomain, registrableDomain, sld, tld } = splitDomain(hostname);
  const queryParams = Array.from(parsed.searchParams.entries());
  const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();

  const anatomy = {
    protocol: parsed.protocol,
    userinfo,
    hostname,
    port: parsed.port || "",
    subdomain,
    registrableDomain,
    tld,
    path: parsed.pathname || "/",
    queryParams,
    hash: parsed.hash || ""
  };

  // 1. Userinfo @ trick
  if (parsed.username || parsed.password || raw.includes("@")) {
    const beforePath = raw.replace(/^[a-zA-Z]+:\/\//, "").split(/[/?#]/)[0];
    if (beforePath.includes("@")) {
      signals.push({
        id: "at-userinfo-trick",
        severity: "high",
        weight: 45,
        titleEn: "Credential / '@' redirect trick detected",
        titleBn: "'@' চিহ্ন ব্যবহার করে ডোমেইন লুকানোর কৌশল ধরা পড়েছে",
        detailEn: `Browsers ignore everything before '@' as a username and actually navigate to '${hostname}'. Attackers use this to disguise phishing domains.`,
        detailBn: `ব্রাউজার '@' চিহ্নের আগের অংশ উপেক্ষা করে আসলে '${hostname}' সাইটে নিয়ে যায়। ফিশিং লিংকে এটি খুব প্রচলিত কৌশল।`
      });
    }
  }

  // 2. Raw IP host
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

  // 3. Punycode / IDN homograph
  const hasNonAsciiHost = /[^\x00-\x7F]/.test(raw.replace(/^[a-zA-Z]+:\/\//, "").split(/[/?#]/)[0]);
  if (hostname.includes("xn--") || hasNonAsciiHost) {
    signals.push({
      id: "punycode-idn",
      severity: "high",
      weight: 35,
      titleEn: "Punycode / Internationalized Domain Name (IDN) detected",
      titleBn: "Punycode / ভিন্ন বর্ণমালার (IDN) ডোমেইন শনাক্ত হয়েছে",
      detailEn: `Encoded hostname '${hostname}' may use lookalike Unicode characters (homograph attack) to mimic a trusted brand.`,
      detailBn: `'${hostname}' ডোমেইনে দেখতে একই রকম ভিন্ন বর্ণমালার অক্ষর (homograph attack) ব্যবহার করে আসল ব্র্যান্ডের নকল করা হতে পারে।`
    });
  }

  // 4. Brand Impersonation / Typosquatting
  const brandResult = detectBrandImpersonation(hostname, registrableDomain, subdomain, sld, pathAndQuery);
  let impersonation = null;

  if (brandResult && !brandResult.isOfficial) {
    impersonation = {
      brandName: brandResult.brand.name,
      officialDomain: brandResult.brand.domain,
      region: brandResult.brand.region,
      type: brandResult.type
    };
    const weightMap = {
      "brand-in-subdomain": 55,
      "brand-combo-domain": 50,
      "homoglyph-or-tld-swap": 55,
      "typosquatting": 48,
      "brand-in-path-lure": 32
    };
    const weight = weightMap[brandResult.type] ?? 45;
    signals.push({
      id: `brand-${brandResult.type}`,
      severity: "high",
      weight,
      titleEn: `Possible ${brandResult.brand.name} impersonation (${brandResult.type})`,
      titleBn: `সম্ভাব্য ${brandResult.brand.name} নকল/ফিশিং ডোমেইন (${brandResult.type})`,
      detailEn: `This link resembles ${brandResult.brand.name}, whose official domain is '${brandResult.brand.domain}', but actually points to '${registrableDomain}'.`,
      detailBn: `এই লিংকটি ${brandResult.brand.name}-এর মতো দেখালেও আসল ডোমেইন '${brandResult.brand.domain}' নয়; এটি আসলে '${registrableDomain}' সাইটে নিয়ে যাচ্ছে।`
    });
  } else if (brandResult && brandResult.isOfficial) {
    signals.push({
      id: "official-known-brand",
      severity: "info",
      weight: 0,
      titleEn: `Matches official ${brandResult.brand.name} domain (${brandResult.brand.domain})`,
      titleBn: `${brandResult.brand.name}-এর আসল ডোমেইনের (${brandResult.brand.domain}) সাথে মিলেছে`,
      detailEn: "The registrable domain matches our verified official domain registry. Still verify HTTPS and page context before entering credentials.",
      detailBn: "মূল ডোমেইনটি পরিচিত অফিসিয়াল ডোমেইনের সাথে মিলেছে। তবু পাসওয়ার্ড বা OTP দেওয়ার আগে HTTPS ও পেজের কনটেক্সট যাচাই করুন।"
    });
  }

  // 5. URL Shortener
  if (URL_SHORTENERS.has(registrableDomain)) {
    signals.push({
      id: "url-shortener",
      severity: "medium",
      weight: 25,
      titleEn: `URL shortener service (${registrableDomain})`,
      titleBn: `শর্ট লিংক সার্ভিস (${registrableDomain})`,
      detailEn: "Shortened links hide the real destination website. Expand and inspect the final URL before clicking.",
      detailBn: "শর্ট লিংক আসল গন্তব্য লুকিয়ে রাখে। ক্লিক করার আগে আসল পূর্ণ লিংকটি যাচাই করুন।"
    });
  }

  // 6. High-risk / frequently abused TLD
  if (tld && HIGH_RISK_TLD_WEIGHTS[tld]) {
    signals.push({
      id: "high-risk-tld",
      severity: "medium",
      weight: HIGH_RISK_TLD_WEIGHTS[tld],
      titleEn: `Frequently abused top-level domain (.${tld})`,
      titleBn: `ফিশিংয়ে বেশি ব্যবহৃত TLD (.${tld})`,
      detailEn: `The '.${tld}' extension is often used in disposable phishing campaigns because registration is free or very cheap.`,
      detailBn: `'.${tld}' ডোমেইন এক্সটেনশন ফ্রি বা খুব সস্তা হওয়ায় ফিশিং ক্যাম্পেইনে তুলনামূলক বেশি ব্যবহৃত হয়।`
    });
  }

  // 7. Protocol check (HTTP)
  const fullInspectText = `${hostname}${pathAndQuery}`;
  const matchedKeywords = SENSITIVE_KEYWORDS.filter((kw) => fullInspectText.includes(kw));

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

  // 8. Excessive subdomains
  const subLabels = subdomain ? subdomain.split(".").filter(Boolean) : [];
  if (subLabels.length >= 3) {
    signals.push({
      id: "excessive-subdomains",
      severity: "medium",
      weight: 16,
      titleEn: `Excessive subdomain depth (${subLabels.length} levels)`,
      titleBn: `অতিরিক্ত সাবডোমেইন (${subLabels.length} স্তর)`,
      detailEn: "Deeply nested subdomains are frequently used to push the true domain out of view on mobile screens.",
      detailBn: "মোবাইল স্ক্রিনে আসল ডোমেইন আড়াল করার জন্য অনেকগুলো সাবডোমেইন ব্যবহার করা হয়।"
    });
  }

  // 9. Non-standard port
  if (parsed.port && !["80", "443"].includes(parsed.port)) {
    signals.push({
      id: "non-standard-port",
      severity: "medium",
      weight: 15,
      titleEn: `Non-standard port (:${parsed.port})`,
      titleBn: `অস্বাভাবিক পোর্ট নম্বর (:${parsed.port})`,
      detailEn: "Public websites normally run on standard web ports (80/443). Unusual ports can indicate temporary or rogue servers.",
      detailBn: "সাধারণ পাবলিক ওয়েবসাইট ৮০/৪৪৩ পোর্টে চলে। অস্বাভাবিক পোর্ট অস্থায়ী বা সন্দেহজনক সার্ভারের ইঙ্গিত হতে পারে।"
    });
  }

  // 10. Phishing lure keywords on non-official domain
  if (matchedKeywords.length > 0 && !(brandResult && brandResult.isOfficial)) {
    const lureWeight = matchedKeywords.length >= 2 ? 18 : 10;
    signals.push({
      id: "sensitive-lure-keywords",
      severity: matchedKeywords.length >= 2 ? "medium" : "low",
      weight: lureWeight,
      titleEn: `Sensitive action keywords found (${matchedKeywords.slice(0, 4).join(", ")})`,
      titleBn: `সংবেদনশীল শব্দ পাওয়া গেছে (${matchedKeywords.slice(0, 4).join(", ")})`,
      detailEn: "Urgent login, OTP, verification, or bonus/claim words are common social-engineering triggers.",
      detailBn: "লগইন, ভেরিফিকেশন, OTP বা বোনাস/ক্লেইম জাতীয় শব্দ ফিশিং ফাঁদে বেশি ব্যবহার হয়।"
    });
  }

  // 11. Excess hyphens or very long URL
  const hyphenCount = (sld.match(/-/g) || []).length;
  if (hyphenCount >= 3 || raw.length > 130) {
    signals.push({
      id: "obfuscated-length-hyphens",
      severity: "low",
      weight: 10,
      titleEn: "Unusually long URL or excessive hyphens in domain",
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
            ? `Visit the official site directly by typing https://${impersonation.officialDomain} in your browser.`
            : "Verify the sender through an independent official channel before opening."
        ],
        bn: [
          "এই লিংকে কোনোভাবেই পাসওয়ার্ড, বিকাশ/নগদ পিন, OTP বা কার্ডের তথ্য দেবেন না।",
          impersonation
            ? `অফিসিয়াল সাইটে যেতে ব্রাউজারে নিজে টাইপ করুন: https://${impersonation.officialDomain}`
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
            "No major structural phishing red flags detected in this URL.",
            "Heuristic checks are not a guarantee — always verify page content and HTTPS before logging in."
          ],
          bn: [
            "এই লিংকের গঠনে বড় কোনো ফিশিং ঝুঁকি পাওয়া যায়নি।",
            "তবে এটি শতভাগ গ্যারান্টি নয় — লগইন করার আগে সবসময় HTTPS ও পেজের কনটেক্সট দেখে নিন।"
          ]
        };

  return {
    input: raw,
    normalized: parsed.href,
    score,
    verdict,
    anatomy,
    impersonation,
    signals,
    advice
  };
}
