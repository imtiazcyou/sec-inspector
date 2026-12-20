/**
 * SEC Inspector v2.0 — API Security Engineering Utilities
 * - Strict security response headers
 * - Sliding-window per-IP rate limiter
 * - Constant-time Bearer API key verification
 * - Strict JSON body reader with 64 KB cap
 * - SSRF / Private-IP / Localhost domain guard
 */

import crypto from "node:crypto";
import { isPrivateOrReservedIp } from "../src/intel.mjs";

export const SECURITY_HEADERS = Object.freeze({
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
  "Permissions-Policy": "geolocation=(), microphone=(), camera=()"
});

export function createRateLimiter({ windowMs = 60_000, maxRequests = 60 } = {}) {
  const buckets = new Map();

  return function checkRateLimit(clientKey) {
    const now = Date.now();
    const key = String(clientKey || "unknown");
    const timestamps = (buckets.get(key) || []).filter((ts) => now - ts < windowMs);

    if (timestamps.length >= maxRequests) {
      const oldest = timestamps[0] || now;
      return {
        allowed: false,
        remaining: 0,
        retryAfterSec: Math.max(1, Math.ceil((windowMs - (now - oldest)) / 1000))
      };
    }

    timestamps.push(now);
    buckets.set(key, timestamps);
    if (buckets.size > 2000) {
      const firstKey = buckets.keys().next().value;
      if (firstKey) buckets.delete(firstKey);
    }

    return {
      allowed: true,
      remaining: Math.max(0, maxRequests - timestamps.length),
      retryAfterSec: 0
    };
  };
}

export function verifyApiKey(req, expectedKey) {
  if (!expectedKey) return true;
  const auth = String(req.headers.authorization || "");
  if (!auth.startsWith("Bearer ")) return false;
  const provided = auth.slice(7).trim();
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(String(expectedKey), "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function readJsonBody(req, maxBytes = 65_536) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    let settled = false;

    req.on("data", (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > maxBytes) {
        settled = true;
        const err = new Error("Payload exceeds maximum allowed size (" + maxBytes + " bytes).");
        err.statusCode = 413;
        reject(err);
        req.resume();
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      if (settled) return;
      settled = true;
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) {
        const err = new Error("Request body must be valid JSON.");
        err.statusCode = 400;
        reject(err);
        return;
      }
      try {
        const parsed = JSON.parse(raw);
        if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
          const err = new Error("JSON body must be an object.");
          err.statusCode = 400;
          reject(err);
          return;
        }
        resolve(parsed);
      } catch {
        const err = new Error("Malformed JSON payload.");
        err.statusCode = 400;
        reject(err);
      }
    });

    req.on("error", (err) => {
      if (settled) return;
      settled = true;
      err.statusCode = 400;
      reject(err);
    });
  });
}

export function assertSafeDomainTarget(domain) {
  const lower = String(domain || "").trim().toLowerCase();
  if (!lower) {
    const err = new Error("Domain is required.");
    err.statusCode = 400;
    throw err;
  }
  if (
    lower === "localhost" ||
    lower.endsWith(".localhost") ||
    lower.endsWith(".local") ||
    lower.endsWith(".internal") ||
    lower.endsWith(".lan")
  ) {
    const err = new Error("Internal or localhost domains are blocked (SSRF protection).");
    err.statusCode = 400;
    throw err;
  }
  const ipCheck = isPrivateOrReservedIp(lower);
  if (ipCheck.valid) {
    const err = new Error("Direct IP addresses are not permitted on the domain audit endpoint.");
    err.statusCode = 400;
    throw err;
  }
  return lower;
}
