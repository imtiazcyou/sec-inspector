/**
 * SEC Inspector v2.0 — Public Developer REST API (Zero External Dependencies)
 * Author: Md. Imtiaz (https://github.com/imtiazcyou/sec-inspector)
 * License: MIT
 *
 * Routes:
 *   GET  /api/v1/health
 *   POST /api/v1/inspect/url
 *   POST /api/v1/audit/domain
 *   POST /api/v1/inspect/password
 *   POST /api/v1/analyze/headers
 */

import http from "node:http";
import { pathToFileURL } from "node:url";
import { inspectUrl } from "../src/url-inspector.mjs";
import { auditDomain, normalizeDomain } from "../src/domain-audit.mjs";
import { analyzePasswordOffline } from "../src/password-audit.mjs";
import { analyzeEmailHeaders } from "../src/email-headers.mjs";
import { gatherDomainIntel } from "../src/intel.mjs";
import {
  SECURITY_HEADERS,
  createRateLimiter,
  verifyApiKey,
  readJsonBody,
  assertSafeDomainTarget
} from "./security.mjs";

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    ...SECURITY_HEADERS,
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    ...extraHeaders
  });
  res.end(body);
}

export function createApiServer(options = {}) {
  const apiKey = options.apiKey !== undefined ? options.apiKey : (process.env.SEC_INSPECTOR_API_KEY || "");
  const maxBodyBytes = options.maxBodyBytes ?? 65_536;
  const checkLimit = createRateLimiter({
    windowMs: options.rateWindowMs ?? 60_000,
    maxRequests: options.rateMaxRequests ?? 60
  });
  const fetchImpl = options.fetch;

  return http.createServer(async (req, res) => {
    const clientIp = req.socket?.remoteAddress || "unknown";
    const urlPath = (req.url || "/").split("?")[0];

    // Rate limiting (applies to all routes)
    const limit = checkLimit(clientIp);
    const rateHeaders = {
      "X-RateLimit-Remaining": String(limit.remaining)
    };
    if (!limit.allowed) {
      sendJson(
        res,
        429,
        { error: "Rate limit exceeded. Try again later.", retryAfterSeconds: limit.retryAfterSec },
        { ...rateHeaders, "Retry-After": String(limit.retryAfterSec) }
      );
      return;
    }

    // Health endpoint (always public)
    if (req.method === "GET" && urlPath === "/api/v1/health") {
      sendJson(res, 200, {
        status: "ok",
        service: "sec-inspector-api",
        version: "2.0.0",
        tagline: "Inspect. Detect. Protect.",
        authRequired: Boolean(apiKey),
        timestamp: new Date().toISOString()
      }, rateHeaders);
      return;
    }

    // Optional Bearer API key authentication for inspection endpoints
    if (!verifyApiKey(req, apiKey)) {
      sendJson(res, 401, { error: "Unauthorized. Provide a valid Bearer token." }, rateHeaders);
      return;
    }

    if (req.method !== "POST") {
      sendJson(res, 405, { error: "Method not allowed. Use POST for inspection endpoints." }, rateHeaders);
      return;
    }

    try {
      const body = await readJsonBody(req, maxBodyBytes);

      if (urlPath === "/api/v1/inspect/url") {
        if (typeof body.url !== "string" || !body.url.trim()) {
          sendJson(res, 400, { error: "Field 'url' (non-empty string) is required." }, rateHeaders);
          return;
        }
        const result = inspectUrl(body.url);
        sendJson(res, 200, { apiVersion: "v1", endpoint: "inspect/url", result }, rateHeaders);
        return;
      }

      if (urlPath === "/api/v1/audit/domain") {
        if (typeof body.domain !== "string" || !body.domain.trim()) {
          sendJson(res, 400, { error: "Field 'domain' (non-empty string) is required." }, rateHeaders);
          return;
        }
        const cleanDomain = normalizeDomain(body.domain);
        assertSafeDomainTarget(cleanDomain);
        const dns = await auditDomain(cleanDomain, fetchImpl ? { fetch: fetchImpl } : {});
        const intel = body.includeIntel ? await gatherDomainIntel(cleanDomain, fetchImpl ? { fetch: fetchImpl } : {}) : null;
        sendJson(res, 200, { apiVersion: "v1", endpoint: "audit/domain", result: { dns, intel } }, rateHeaders);
        return;
      }

      if (urlPath === "/api/v1/inspect/password") {
        if (typeof body.password !== "string" || !body.password) {
          sendJson(res, 400, { error: "Field 'password' (non-empty string) is required." }, rateHeaders);
          return;
        }
        const offline = analyzePasswordOffline(body.password);
        sendJson(
          res,
          200,
          {
            apiVersion: "v1",
            endpoint: "inspect/password",
            privacyNotice: "Never transmit real production passwords over untrusted networks. Prefer the 100% browser-side SEC Inspector UI.",
            result: offline
          },
          rateHeaders
        );
        return;
      }

      if (urlPath === "/api/v1/analyze/headers") {
        if (typeof body.headers !== "string" || !body.headers.trim()) {
          sendJson(res, 400, { error: "Field 'headers' (non-empty string) is required." }, rateHeaders);
          return;
        }
        const result = analyzeEmailHeaders(body.headers);
        sendJson(res, 200, { apiVersion: "v1", endpoint: "analyze/headers", result }, rateHeaders);
        return;
      }

      sendJson(res, 404, { error: "Unknown endpoint: " + urlPath }, rateHeaders);
    } catch (err) {
      const code = Number(err?.statusCode) || 400;
      sendJson(res, code, { error: err?.message || "Bad request" }, rateHeaders);
    }
  });
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  const port = Number(process.env.PORT) || 8787;
  const host = process.env.HOST || "127.0.0.1";
  const server = createApiServer();
  server.listen(port, host, () => {
    console.log("SEC Inspector API v2.0 listening on http://" + host + ":" + port + "/api/v1/health");
  });
}
