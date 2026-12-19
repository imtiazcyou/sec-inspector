/**
 * SecInspector — Open-Source Website, Email & Phishing Link Security Checker
 * Author: Md Imtiaz (https://github.com/imtiazcyou)
 * License: MIT
 */

export { inspectUrl, splitDomain, normalizeConfusables, levenshtein, PROTECTED_BRANDS } from "./url-inspector.mjs";
export { decodePunycode, decodeHostname, buildSkeleton, analyzeHostnameScripts, UNICODE_CONFUSABLES } from "./punycode.mjs";
export { auditDomain, normalizeDomain, queryDoh, parseSpf, parseDmarc, scoreToGrade } from "./domain-audit.mjs";
export { analyzePasswordOffline, checkPasswordBreach, auditPassword, sha1HexUpper, formatCrackTime } from "./password-audit.mjs";
