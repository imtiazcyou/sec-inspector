/**
 * SEC Inspector v2.0 — Open-Source Website, Email, Phishing & Threat Intel Platform
 * Tagline: "Inspect. Detect. Protect."
 * Author: Md. Imtiaz (https://github.com/imtiazcyou)
 * License: MIT
 */

export { inspectUrl, splitDomain, normalizeConfusables, levenshtein, PROTECTED_BRANDS } from "./url-inspector.mjs";
export { decodePunycode, decodeHostname, buildSkeleton, analyzeHostnameScripts, UNICODE_CONFUSABLES } from "./punycode.mjs";
export { auditDomain, normalizeDomain, queryDoh, clearDohCache, parseSpf, parseDmarc, scoreToGrade } from "./domain-audit.mjs";
export { analyzePasswordOffline, checkPasswordBreach, auditPassword, sha1HexUpper, formatCrackTime } from "./password-audit.mjs";
export {
  analyzeEmailHeaders,
  parseRawHeaders,
  extractDomainFromAddress,
  SAMPLE_PHISHING_HEADER,
  SAMPLE_LEGIT_HEADER
} from "./email-headers.mjs";
export {
  isPrivateOrReservedIp,
  lookupDomainRdap,
  lookupCertificateTransparency,
  lookupIpIntel,
  checkGoogleSafeBrowsing,
  gatherDomainIntel,
  clearIntelCache
} from "./intel.mjs";
export {
  isNativeQrDecodingSupported,
  decodeQrFromImageSource,
  analyzeQrPayload
} from "./qr-scanner.mjs";
export { buildSecurityReport, serializeSecurityReport } from "./report-export.mjs";
