/**
 * SEC Inspector v2.0 — Structured Security Report Export (JSON & Printable Metadata)
 * Author: Md. Imtiaz (https://github.com/imtiazcyou)
 * License: MIT
 */

export function buildSecurityReport(kind, target, data, meta = {}) {
  return {
    schemaVersion: "2.0.0",
    tool: "SEC Inspector",
    tagline: "Inspect. Detect. Protect.",
    author: "Md. Imtiaz (https://github.com/imtiazcyou/sec-inspector)",
    generatedAt: new Date().toISOString(),
    locale: meta.locale || "en",
    inspectionType: kind,
    target: String(target ?? ""),
    disclaimer:
      "Defensive heuristic and public-record analysis only. Cannot guarantee 100% phishing detection or complete website safety.",
    result: data
  };
}

export function serializeSecurityReport(report) {
  return JSON.stringify(report, null, 2);
}
