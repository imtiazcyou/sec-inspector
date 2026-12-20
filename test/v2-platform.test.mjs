import test from "node:test";
import assert from "node:assert/strict";
import {
  inspectUrl,
  analyzeEmailHeaders,
  SAMPLE_PHISHING_HEADER,
  SAMPLE_LEGIT_HEADER,
  isPrivateOrReservedIp,
  lookupDomainRdap,
  lookupCertificateTransparency,
  lookupIpIntel,
  checkGoogleSafeBrowsing,
  analyzeQrPayload,
  buildSecurityReport,
  serializeSecurityReport
} from "../src/index.mjs";
import { SUPPORTED_LOCALES, MESSAGES, t, getLocaleMeta, formatNumber, formatDate } from "../src/i18n/index.mjs";
import { createApiServer } from "../api/server.mjs";

test("URL inspector v2 detects obfuscated IPs, IPv6, SSRF metadata, BiDi chars, and rejects oversized input", () => {
  const hexIp = inspectUrl("http://0x7f000001/login");
  assert.equal(hexIp.verdict, "high");
  assert.ok(hexIp.signals.some((s) => s.id === "obfuscated-ip-host"));
  assert.ok(hexIp.signals.some((s) => s.id === "private-or-loopback-target"));

  const metadata = inspectUrl("http://169.254.169.254/latest/meta-data/");
  assert.ok(metadata.signals.some((s) => s.id === "private-or-loopback-target"));

  const ipv6 = inspectUrl("http://[::1]:8080/admin");
  assert.ok(ipv6.signals.some((s) => s.id === "ipv6-literal-host"));
  assert.ok(ipv6.signals.some((s) => s.id === "private-or-loopback-target"));

  const bidi = inspectUrl("https://example.com/invoice\u202Efdp.exe");
  assert.ok(bidi.signals.some((s) => s.id === "bidi-or-zerowidth-chars"));

  const encodedRedirect = inspectUrl("https://example.com/go?next=https%3A%2F%2Fevil-phish.xyz%2Flogin");
  assert.ok(encodedRedirect.signals.some((s) => s.id === "open-redirect-param"));

  assert.throws(() => inspectUrl("https://example.com/" + "a".repeat(9000)), /maximum supported length/i);
});

test("Email header analyzer distinguishes spoofed phishing headers from legitimate aligned headers", () => {
  const phish = analyzeEmailHeaders(SAMPLE_PHISHING_HEADER);
  assert.equal(phish.verdict, "high");
  assert.equal(phish.authentication.spf, "fail");
  assert.equal(phish.authentication.dmarc, "fail");
  assert.equal(phish.alignment.replyToMatchesFrom, false);
  assert.equal(phish.alignment.returnPathMatchesFrom, false);
  assert.equal(phish.hops.length, 2);
  assert.equal(phish.hops[0].hopNumber, 1);
  assert.ok(phish.hops[1].delaySeconds >= 0);

  const legit = analyzeEmailHeaders(SAMPLE_LEGIT_HEADER);
  assert.equal(legit.verdict, "low");
  assert.equal(legit.authentication.spf, "pass");
  assert.equal(legit.authentication.dkim, "pass");
  assert.equal(legit.authentication.dmarc, "pass");
  assert.equal(legit.alignment.replyToMatchesFrom, true);
  assert.equal(legit.hops[0].usesTls, true);

  assert.throws(() => analyzeEmailHeaders(""), /paste raw email headers/i);
  assert.throws(() => analyzeEmailHeaders("not a valid header line"), /No valid RFC 5322/i);
});

test("isPrivateOrReservedIp accurately blocks IPv4/IPv6 SSRF ranges and allows public IPs", () => {
  for (const priv of ["127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1"]) {
    assert.equal(isPrivateOrReservedIp(priv).isPrivate, true, "Expected private: " + priv);
  }
  for (const pub of ["1.1.1.1", "8.8.8.8", "140.82.121.4", "2606:4700:4700::1111"]) {
    const res = isPrivateOrReservedIp(pub);
    assert.equal(res.valid, true, "Expected valid: " + pub);
    assert.equal(res.isPrivate, false, "Expected public: " + pub);
  }
});

test("Intel lookups (RDAP, CT, IP, BYOK Safe Browsing) parse valid responses and degrade gracefully on errors", async () => {
  const recentDate = new Date(Date.now() - 10 * 86_400_000).toISOString();
  const mockRdapFetch = async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      events: [{ eventAction: "registration", eventDate: recentDate }],
      entities: [{ roles: ["registrar"], vcardArray: ["vcard", [["fn", {}, "text", "Example Registrar"]]] }],
      status: ["client transfer prohibited"]
    })
  });
  const rdap = await lookupDomainRdap("example.com", { fetch: mockRdapFetch });
  assert.equal(rdap.available, true);
  assert.equal(rdap.registrar, "Example Registrar");
  assert.equal(rdap.ageRisk, "high");

  const failFetch = async () => ({ ok: false, status: 429, json: async () => ({}) });
  const ctFail = await lookupCertificateTransparency("example.com", { fetch: failFetch });
  assert.equal(ctFail.available, false);
  assert.match(ctFail.error, /429/);

  const privIp = await lookupIpIntel("127.0.0.1");
  assert.equal(privIp.isPrivate, true);
  assert.match(privIp.network, /SSRF blocked/i);

  const gsbNoKey = await checkGoogleSafeBrowsing("https://example.com", "");
  assert.equal(gsbNoKey.checked, false);

  const gsbFlagged = await checkGoogleSafeBrowsing("https://evil.example", "fake-key", {
    fetch: async () => ({ ok: true, status: 200, json: async () => ({ matches: [{ threatType: "SOCIAL_ENGINEERING", platformType: "ANY_PLATFORM" }] }) })
  });
  assert.equal(gsbFlagged.checked, true);
  assert.equal(gsbFlagged.flagged, true);
  assert.equal(gsbFlagged.matches[0].threatType, "SOCIAL_ENGINEERING");
});

test("QR payload analyzer inspects URLs, Wi-Fi, payment URIs, and plain text", () => {
  const qrPhish = analyzeQrPayload("https://xn--aypal-c5e.com/login");
  assert.equal(qrPhish.kind, "url");
  assert.equal(qrPhish.riskLevel, "high");
  assert.ok(qrPhish.urlReport);

  const openWifi = analyzeQrPayload("WIFI:T:nopass;S:FreeAirportWiFi;;");
  assert.equal(openWifi.kind, "wifi");
  assert.equal(openWifi.riskLevel, "high");

  const payment = analyzeQrPayload("upi://pay?pa=scammer@bank");
  assert.equal(payment.kind, "payment");
  assert.equal(payment.riskLevel, "high");

  const plain = analyzeQrPayload("Hello SEC Inspector");
  assert.equal(plain.kind, "text");
  assert.equal(plain.riskLevel, "low");
});

test("Report export produces valid schema v2.0.0 JSON with honest disclaimer", () => {
  const rep = buildSecurityReport("url", "https://example.com", { score: 0 }, { locale: "en" });
  const json = serializeSecurityReport(rep);
  const parsed = JSON.parse(json);
  assert.equal(parsed.schemaVersion, "2.0.0");
  assert.equal(parsed.tagline, "Inspect. Detect. Protect.");
  assert.match(parsed.disclaimer, /Cannot guarantee 100%/i);
});

test("i18n covers all 6 locales (en, bn, es, fr, ar RTL, hi) with 100% key parity", () => {
  assert.equal(SUPPORTED_LOCALES.length, 6);
  assert.equal(getLocaleMeta("ar").dir, "rtl");
  assert.equal(getLocaleMeta("en").dir, "ltr");

  const enKeys = Object.keys(MESSAGES.en);
  for (const loc of SUPPORTED_LOCALES) {
    assert.ok(MESSAGES[loc.code], "Missing locale dict: " + loc.code);
    for (const k of enKeys) {
      assert.ok(typeof MESSAGES[loc.code][k] === "string" && MESSAGES[loc.code][k].length > 0, `Missing key ${k} in ${loc.code}`);
    }
  }
  assert.equal(t("en", "brandTagline"), "Inspect. Detect. Protect.");
  assert.ok(formatNumber("en", 1234).includes("1"));
  assert.ok(formatDate("en", "2026-12-20T00:00:00Z").length > 0);
});

test("Developer REST API serves v1 endpoints with security headers, auth, SSRF guard, body cap, and rate limiting", async () => {
  const server = createApiServer({
    apiKey: "test-secret-key",
    maxBodyBytes: 1024,
    rateWindowMs: 60_000,
    rateMaxRequests: 8
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    // 1. Health check (public) + security headers
    const health = await fetch(base + "/api/v1/health");
    assert.equal(health.status, 200);
    assert.equal(health.headers.get("x-content-type-options"), "nosniff");
    assert.equal(health.headers.get("x-frame-options"), "DENY");
    assert.equal(health.headers.get("referrer-policy"), "no-referrer");
    assert.match(health.headers.get("content-security-policy"), /default-src 'none'/);
    const healthJson = await health.json();
    assert.equal(healthJson.version, "2.0.0");

    // 2. Auth enforcement (401 without Bearer token)
    const unauth = await fetch(base + "/api/v1/inspect/url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "https://example.com" })
    });
    assert.equal(unauth.status, 401);

    const authHeaders = {
      "Content-Type": "application/json",
      Authorization: "Bearer test-secret-key"
    };

    // 3. URL inspection (200)
    const urlRes = await fetch(base + "/api/v1/inspect/url", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ url: "https://xn--aypal-c5e.com/login" })
    });
    assert.equal(urlRes.status, 200);
    const urlJson = await urlRes.json();
    assert.equal(urlJson.result.verdict, "high");

    // 4. Email header analysis (200)
    const hdrRes = await fetch(base + "/api/v1/analyze/headers", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ headers: SAMPLE_PHISHING_HEADER })
    });
    assert.equal(hdrRes.status, 200);
    const hdrJson = await hdrRes.json();
    assert.equal(hdrJson.result.verdict, "high");

    // 5. Password inspection (200 with privacyNotice)
    const pwdRes = await fetch(base + "/api/v1/inspect/password", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ password: "Correct-Horse-Battery-Staple-2026!" })
    });
    assert.equal(pwdRes.status, 200);
    const pwdJson = await pwdRes.json();
    assert.match(pwdJson.privacyNotice, /Never transmit real production passwords/i);

    // 6. Domain SSRF guard (400 on localhost)
    const ssrfRes = await fetch(base + "/api/v1/audit/domain", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ domain: "localhost" })
    });
    assert.equal(ssrfRes.status, 400);

    // 7. Body size cap (413)
    const bigRes = await fetch(base + "/api/v1/inspect/url", {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ url: "https://example.com/" + "x".repeat(2000) })
    });
    assert.equal(bigRes.status, 413);

    // 8. Rate limiting (429 after 8 requests)
    await fetch(base + "/api/v1/health"); // 8th request
    const limited = await fetch(base + "/api/v1/health"); // 9th request -> 429
    assert.equal(limited.status, 429);
    assert.ok(limited.headers.get("retry-after"));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
