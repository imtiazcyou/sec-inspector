/**
 * SEC Inspector v2.0 — Domain Age (RDAP), Certificate Transparency, IP/SSRF & Optional BYOK Safe Browsing
 * Author: Md. Imtiaz (https://github.com/imtiazcyou)
 * License: MIT
 *
 * Strictly honest, privacy-first intelligence:
 * - Never fabricates results when public APIs rate-limit or block CORS.
 * - Includes strict IPv4/IPv6 private/reserved SSRF protection.
 */

import { normalizeDomain, queryDoh } from "./domain-audit.mjs";

const INTEL_CACHE = new Map();
const INTEL_CACHE_TTL_MS = 120_000;
const INTEL_CACHE_MAX = 128;

export function clearIntelCache() {
  INTEL_CACHE.clear();
}

function getCached(key) {
  const item = INTEL_CACHE.get(key);
  if (item && item.expiresAt > Date.now()) return item.value;
  if (item) INTEL_CACHE.delete(key);
  return null;
}

function setCached(key, value) {
  if (INTEL_CACHE.size >= INTEL_CACHE_MAX) {
    const oldest = INTEL_CACHE.keys().next().value;
    if (oldest) INTEL_CACHE.delete(oldest);
  }
  INTEL_CACHE.set(key, { value, expiresAt: Date.now() + INTEL_CACHE_TTL_MS });
}

/**
 * Checks whether an IPv4 or IPv6 address belongs to a private, loopback,
 * link-local, CGNAT, multicast, or otherwise reserved SSRF-sensitive range.
 */
export function isPrivateOrReservedIp(ipRaw) {
  const ip = String(ipRaw ?? "").trim().replace(/^\[|\]$/g, "").toLowerCase();
  if (!ip) return { valid: false, isPrivate: true, reason: "Empty IP address" };

  // IPv4 check
  const ipv4Match = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map((n) => Number(n));
    if (octets.some((o) => o < 0 || o > 255)) {
      return { valid: false, isPrivate: true, reason: "Invalid IPv4 octet" };
    }
    const [a, b, c] = octets;
    if (a === 0) return { valid: true, version: 4, isPrivate: true, reason: "Unspecified / current network (0.0.0.0/8)" };
    if (a === 10) return { valid: true, version: 4, isPrivate: true, reason: "RFC 1918 private network (10.0.0.0/8)" };
    if (a === 100 && b >= 64 && b <= 127) return { valid: true, version: 4, isPrivate: true, reason: "Carrier-Grade NAT (100.64.0.0/10)" };
    if (a === 127) return { valid: true, version: 4, isPrivate: true, reason: "Loopback address (127.0.0.0/8)" };
    if (a === 169 && b === 254) return { valid: true, version: 4, isPrivate: true, reason: "Link-local / cloud metadata range (169.254.0.0/16)" };
    if (a === 172 && b >= 16 && b <= 31) return { valid: true, version: 4, isPrivate: true, reason: "RFC 1918 private network (172.16.0.0/12)" };
    if (a === 192 && b === 0 && c === 0) return { valid: true, version: 4, isPrivate: true, reason: "IETF protocol assignments (192.0.0.0/24)" };
    if (a === 192 && b === 0 && c === 2) return { valid: true, version: 4, isPrivate: true, reason: "TEST-NET-1 documentation range" };
    if (a === 192 && b === 168) return { valid: true, version: 4, isPrivate: true, reason: "RFC 1918 private network (192.168.0.0/16)" };
    if (a === 198 && (b === 18 || b === 19)) return { valid: true, version: 4, isPrivate: true, reason: "Benchmarking range (198.18.0.0/15)" };
    if (a >= 224) return { valid: true, version: 4, isPrivate: true, reason: "Multicast or reserved IPv4 range (224.0.0.0+)" };
    return { valid: true, version: 4, isPrivate: false, reason: "Public routable IPv4" };
  }

  // IPv6 check
  if (ip.includes(":") && /^[0-9a-f:.]+$/.test(ip)) {
    if (ip === "::" || ip === "::1" || ip === "0:0:0:0:0:0:0:1") {
      return { valid: true, version: 6, isPrivate: true, reason: "IPv6 loopback or unspecified" };
    }
    if (ip.startsWith("::ffff:")) {
      const mapped = ip.slice(7);
      const inner = isPrivateOrReservedIp(mapped);
      return { valid: inner.valid, version: 6, isPrivate: inner.isPrivate, reason: "IPv4-mapped IPv6: " + inner.reason };
    }
    if (/^(fc|fd)[0-9a-f]{2}:/i.test(ip)) {
      return { valid: true, version: 6, isPrivate: true, reason: "IPv6 Unique Local Address (fc00::/7)" };
    }
    if (/^fe[89ab][0-9a-f]:/i.test(ip)) {
      return { valid: true, version: 6, isPrivate: true, reason: "IPv6 Link-Local Address (fe80::/10)" };
    }
    if (/^ff[0-9a-f]{2}:/i.test(ip)) {
      return { valid: true, version: 6, isPrivate: true, reason: "IPv6 Multicast Address (ff00::/8)" };
    }
    if (/^2001:db8:/i.test(ip)) {
      return { valid: true, version: 6, isPrivate: true, reason: "IPv6 Documentation range (2001:db8::/32)" };
    }
    return { valid: true, version: 6, isPrivate: false, reason: "Public routable IPv6" };
  }

  return { valid: false, isPrivate: true, reason: "Unrecognized IP format" };
}

async function fetchJsonWithTimeout(url, options = {}) {
  const fetchImpl = options.fetch ?? globalThis.fetch;
  const timeoutMs = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : 6000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method: options.method ?? "GET",
      headers: options.headers ?? { Accept: "application/json" },
      body: options.body,
      signal: controller.signal
    });
    if (!res.ok) {
      throw new Error("HTTP " + res.status);
    }
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

export async function lookupDomainRdap(inputDomain, options = {}) {
  const domain = normalizeDomain(inputDomain);
  const useCache = options.useCache !== false && !options.fetch;
  const cacheKey = "rdap:" + domain;
  if (useCache) {
    const cached = getCached(cacheKey);
    if (cached) return cached;
  }

  try {
    const data = await fetchJsonWithTimeout("https://rdap.org/domain/" + encodeURIComponent(domain), {
      fetch: options.fetch,
      timeoutMs: options.timeoutMs ?? 6000,
      headers: { Accept: "application/rdap+json, application/json" }
    });

    const events = Array.isArray(data.events) ? data.events : [];
    const findEvent = (action) => events.find((e) => String(e.eventAction).toLowerCase() === action)?.eventDate ?? null;
    const createdAt = findEvent("registration") || findEvent("created");
    const expiresAt = findEvent("expiration");
    const updatedAt = findEvent("last changed") || findEvent("last update of rdap database");

    let ageDays = null;
    let ageRisk = "unknown";
    if (createdAt) {
      const createdMs = Date.parse(createdAt);
      if (!Number.isNaN(createdMs)) {
        ageDays = Math.max(0, Math.floor((Date.now() - createdMs) / 86_400_000));
        ageRisk = ageDays < 30 ? "high" : ageDays < 90 ? "medium" : "low";
      }
    }

    let registrar = null;
    const entities = Array.isArray(data.entities) ? data.entities : [];
    const regEntity = entities.find((e) => Array.isArray(e.roles) && e.roles.includes("registrar"));
    if (regEntity && Array.isArray(regEntity.vcardArray) && Array.isArray(regEntity.vcardArray[1])) {
      const fnEntry = regEntity.vcardArray[1].find((item) => Array.isArray(item) && item[0] === "fn");
      if (fnEntry && fnEntry[3]) registrar = String(fnEntry[3]);
    }

    const result = {
      available: true,
      domain,
      registrar,
      createdAt,
      expiresAt,
      updatedAt,
      ageDays,
      ageRisk,
      status: Array.isArray(data.status) ? data.status.slice(0, 8) : [],
      source: "rdap.org",
      error: null
    };
    if (useCache) setCached(cacheKey, result);
    return result;
  } catch (err) {
    return {
      available: false,
      domain,
      registrar: null,
      createdAt: null,
      expiresAt: null,
      updatedAt: null,
      ageDays: null,
      ageRisk: "unknown",
      status: [],
      source: "rdap.org",
      error: "RDAP lookup unavailable or rate-limited (" + (err?.message || "network/CORS error") + ")."
    };
  }
}

export async function lookupCertificateTransparency(inputDomain, options = {}) {
  const domain = normalizeDomain(inputDomain);
  const useCache = options.useCache !== false && !options.fetch;
  const cacheKey = "ct:" + domain;
  if (useCache) {
    const cached = getCached(cacheKey);
    if (cached) return cached;
  }

  try {
    const rows = await fetchJsonWithTimeout(
      "https://crt.sh/?q=" + encodeURIComponent(domain) + "&output=json",
      { fetch: options.fetch, timeoutMs: options.timeoutMs ?? 6000 }
    );
    if (!Array.isArray(rows) || rows.length === 0) {
      return {
        available: true,
        domain,
        certificateCount: 0,
        issuers: [],
        latestNotBefore: null,
        latestNotAfter: null,
        source: "crt.sh",
        error: null
      };
    }

    const issuers = new Set();
    let latestNotBefore = null;
    let latestNotAfter = null;

    for (const row of rows.slice(0, 100)) {
      if (row.issuer_name) {
        const cnMatch = String(row.issuer_name).match(/O=([^,]+)/);
        issuers.add((cnMatch ? cnMatch[1] : String(row.issuer_name)).trim());
      }
      if (row.not_before && (!latestNotBefore || row.not_before > latestNotBefore)) {
        latestNotBefore = row.not_before;
      }
      if (row.not_after && (!latestNotAfter || row.not_after > latestNotAfter)) {
        latestNotAfter = row.not_after;
      }
    }

    const result = {
      available: true,
      domain,
      certificateCount: rows.length,
      issuers: Array.from(issuers).slice(0, 6),
      latestNotBefore,
      latestNotAfter,
      source: "crt.sh",
      error: null
    };
    if (useCache) setCached(cacheKey, result);
    return result;
  } catch (err) {
    return {
      available: false,
      domain,
      certificateCount: 0,
      issuers: [],
      latestNotBefore: null,
      latestNotAfter: null,
      source: "crt.sh",
      error: "Certificate Transparency lookup unavailable or CORS/rate-limited (" + (err?.message || "network error") + ")."
    };
  }
}

export async function lookupIpIntel(ip, options = {}) {
  const check = isPrivateOrReservedIp(ip);
  if (!check.valid) {
    return { available: false, ip, isPrivate: true, reason: check.reason, network: null, country: null, handle: null, error: check.reason };
  }
  if (check.isPrivate) {
    return {
      available: true,
      ip,
      version: check.version,
      isPrivate: true,
      reason: check.reason,
      network: "Private / Reserved (SSRF blocked)",
      country: null,
      handle: null,
      error: null
    };
  }

  const useCache = options.useCache !== false && !options.fetch;
  const cacheKey = "ip:" + ip;
  if (useCache) {
    const cached = getCached(cacheKey);
    if (cached) return cached;
  }

  try {
    const data = await fetchJsonWithTimeout("https://rdap.org/ip/" + encodeURIComponent(ip), {
      fetch: options.fetch,
      timeoutMs: options.timeoutMs ?? 6000,
      headers: { Accept: "application/rdap+json, application/json" }
    });
    const result = {
      available: true,
      ip,
      version: check.version,
      isPrivate: false,
      reason: check.reason,
      network: data.name || data.handle || null,
      country: data.country || null,
      handle: data.handle || null,
      cidr: data.startAddress && data.endAddress ? data.startAddress + " - " + data.endAddress : null,
      source: "rdap.org",
      error: null
    };
    if (useCache) setCached(cacheKey, result);
    return result;
  } catch (err) {
    return {
      available: false,
      ip,
      version: check.version,
      isPrivate: false,
      reason: check.reason,
      network: null,
      country: null,
      handle: null,
      source: "rdap.org",
      error: "IP RDAP unavailable (" + (err?.message || "network/CORS error") + ")."
    };
  }
}

/**
 * Optional BYOK (Bring Your Own Key) Google Safe Browsing v4 check.
 * Key is sent ONLY to safebrowsing.googleapis.com and never persisted by this module.
 */
export async function checkGoogleSafeBrowsing(urlToCheck, apiKey, options = {}) {
  const key = String(apiKey ?? "").trim();
  const target = String(urlToCheck ?? "").trim();
  if (!key) {
    return {
      checked: false,
      flagged: false,
      matches: [],
      error: "Optional Google Safe Browsing API key not provided."
    };
  }
  if (!target) {
    throw new Error("Please provide a URL to check.");
  }

  try {
    const endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + encodeURIComponent(key);
    const body = JSON.stringify({
      client: { clientId: "sec-inspector", clientVersion: "2.0.0" },
      threatInfo: {
        threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
        platformTypes: ["ANY_PLATFORM"],
        threatEntryTypes: ["URL"],
        threatEntries: [{ url: target }]
      }
    });
    const json = await fetchJsonWithTimeout(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body,
      fetch: options.fetch,
      timeoutMs: options.timeoutMs ?? 6000
    });
    const matches = Array.isArray(json.matches) ? json.matches : [];
    return {
      checked: true,
      flagged: matches.length > 0,
      matches: matches.map((m) => ({
        threatType: m.threatType || "UNKNOWN",
        platformType: m.platformType || "ANY_PLATFORM"
      })),
      error: null
    };
  } catch (err) {
    return {
      checked: false,
      flagged: false,
      matches: [],
      error: "Google Safe Browsing request failed (" + (err?.message || "network error") + ")."
    };
  }
}

export async function gatherDomainIntel(inputDomain, options = {}) {
  const domain = normalizeDomain(inputDomain);
  const fetchImpl = options.fetch ?? globalThis.fetch;

  const [rdap, ct, aRes, aaaaRes] = await Promise.all([
    lookupDomainRdap(domain, options),
    lookupCertificateTransparency(domain, options),
    queryDoh(domain, "A", fetchImpl).catch(() => ({ answers: [] })),
    queryDoh(domain, "AAAA", fetchImpl).catch(() => ({ answers: [] }))
  ]);

  const ipv4 = (aRes.answers || []).filter((r) => r.type === 1).map((r) => r.data);
  const ipv6 = (aaaaRes.answers || []).filter((r) => r.type === 28).map((r) => r.data);
  const primaryIp = ipv4[0] || ipv6[0] || null;
  const ipIntel = primaryIp ? await lookupIpIntel(primaryIp, options) : null;

  return {
    domain,
    rdap,
    certificateTransparency: ct,
    ips: { ipv4, ipv6 },
    ipIntel
  };
}
