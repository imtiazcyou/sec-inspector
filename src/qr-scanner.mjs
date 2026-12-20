/**
 * SEC Inspector v2.0 — 100% Client-Side QR Code URL Security Scanner
 * Author: Md. Imtiaz (https://github.com/imtiazcyou)
 * License: MIT
 *
 * Decodes QR images locally via the browser's native BarcodeDetector API
 * (no image is ever uploaded to a server) and feeds decoded payloads directly
 * into the offline URL & Phishing Inspector.
 */

import { inspectUrl } from "./url-inspector.mjs";

export function isNativeQrDecodingSupported() {
  return typeof globalThis.BarcodeDetector === "function";
}

export async function decodeQrFromImageSource(imageSource) {
  if (!isNativeQrDecodingSupported()) {
    return {
      decoded: false,
      payload: null,
      error: "This browser does not support native BarcodeDetector QR decoding. Use Chrome/Edge or paste the decoded QR text below."
    };
  }
  try {
    const detector = new globalThis.BarcodeDetector({ formats: ["qr_code"] });
    const codes = await detector.detect(imageSource);
    if (!codes || codes.length === 0) {
      return {
        decoded: false,
        payload: null,
        error: "No QR code detected in the provided image. Try a clearer or cropped QR image."
      };
    }
    return {
      decoded: true,
      payload: String(codes[0].rawValue ?? ""),
      error: null
    };
  } catch (err) {
    return {
      decoded: false,
      payload: null,
      error: "QR decoding failed (" + (err?.message || "unreadable image") + ")."
    };
  }
}

export function analyzeQrPayload(rawPayload) {
  const payload = String(rawPayload ?? "").trim();
  if (!payload) {
    throw new Error("QR payload is empty.");
  }

  const lower = payload.toLowerCase();

  // Standard web URLs or dangerous executable schemes -> run full URL inspector
  if (/^(https?:\/\/|javascript:|data:|vbscript:|blob:|file:)/i.test(lower) || /^(?:[a-z0-9-]+\.)+[a-z]{2,24}(?:[/?#].*)?$/i.test(payload)) {
    const urlReport = inspectUrl(payload);
    return {
      payload,
      kind: "url",
      riskLevel: urlReport.verdict,
      score: urlReport.score,
      urlReport,
      warnings: urlReport.signals.map((s) => s.titleEn)
    };
  }

  // Wi-Fi QR code
  if (/^wifi:/i.test(payload)) {
    const ssidMatch = payload.match(/S:([^;]*)/i);
    const encMatch = payload.match(/T:([^;]*)/i);
    const enc = encMatch ? encMatch[1].toUpperCase() : "UNKNOWN";
    const warnings = [];
    let score = 20;
    if (!enc || enc === "NOPASS") {
      warnings.push("Open Wi-Fi network without encryption — traffic can be intercepted.");
      score = 55;
    } else {
      warnings.push("Wi-Fi auto-connect QR (SSID: " + (ssidMatch ? ssidMatch[1] : "unknown") + ", Security: " + enc + "). Only join trusted networks.");
    }
    return {
      payload,
      kind: "wifi",
      riskLevel: score >= 50 ? "high" : "medium",
      score,
      urlReport: null,
      warnings
    };
  }

  // Payment / Call / SMS / Mailto QR payloads
  if (/^(tel:|sms:|smsto:|mailto:|upi:|bitcoin:|ethereum:)/i.test(lower)) {
    const scheme = lower.split(":")[0];
    const isPayment = ["upi", "bitcoin", "ethereum"].includes(scheme);
    return {
      payload,
      kind: isPayment ? "payment" : "action",
      riskLevel: isPayment ? "high" : "medium",
      score: isPayment ? 60 : 30,
      urlReport: null,
      warnings: [
        isPayment
          ? "Payment URI (" + scheme + ":) detected. Verify the recipient address independently before approving any transfer."
          : "Action URI (" + scheme + ":) triggers a phone call, SMS, or email compose action. Verify the recipient before confirming."
      ]
    };
  }

  return {
    payload,
    kind: "text",
    riskLevel: "low",
    score: 0,
    urlReport: null,
    warnings: ["Plain text QR payload (no executable URL or action scheme detected)."]
  };
}
