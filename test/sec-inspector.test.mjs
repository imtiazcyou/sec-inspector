import test from "node:test";
import assert from "node:assert/strict";
import {
  inspectUrl,
  splitDomain,
  decodePunycode,
  decodeHostname,
  parseSpf,
  parseDmarc,
  scoreToGrade,
  normalizeDomain,
  analyzePasswordOffline,
  sha1HexUpper,
  auditPassword
} from "../src/index.mjs";

test("splitDomain handles standard and multi-part BD TLDs accurately", () => {
  assert.deepEqual(splitDomain("www.bkash.com"), {
    subdomain: "www",
    registrableDomain: "bkash.com",
    sld: "bkash",
    tld: "com"
  });
  assert.deepEqual(splitDomain("portal.nagad.com.bd"), {
    subdomain: "portal",
    registrableDomain: "nagad.com.bd",
    sld: "nagad",
    tld: "com.bd"
  });
  assert.deepEqual(splitDomain("services.nidw.gov.bd"), {
    subdomain: "services",
    registrableDomain: "nidw.gov.bd",
    sld: "nidw",
    tld: "gov.bd"
  });
});

test("RFC 3492 decodePunycode and decodeHostname decode IDN labels accurately", () => {
  assert.equal(decodePunycode("pypal-4ve"), "p\u0430ypal");
  assert.equal(decodePunycode("mnchen-3ya"), "m\u00FCnchen");
  const dec = decodeHostname("xn--pypal-4ve.com");
  assert.equal(dec.unicodeHostname, "p\u0430ypal.com");
  assert.equal(dec.isPunycode, true);
});

test("inspectUrl recognizes legitimate official BD, Global, and alternate allowlist domains as Low", () => {
  const paypal = inspectUrl("https://www.paypal.com");
  assert.equal(paypal.verdict, "low");
  assert.equal(paypal.score, 0);
  assert.equal(paypal.impersonation, null);

  const imtiaz = inspectUrl("https://imtiaz.cyou");
  assert.equal(imtiaz.verdict, "low");
  assert.equal(imtiaz.impersonation, null);

  const bkash = inspectUrl("https://www.bkash.com/en/products-services");
  assert.equal(bkash.verdict, "low");
  assert.equal(bkash.score, 0);
  assert.equal(bkash.impersonation, null);

  const github = inspectUrl("https://github.com/imtiazcyou");
  assert.equal(github.verdict, "low");
  assert.equal(github.score, 0);

  // Official alternate / country domains from verified allowlist
  for (const officialUrl of [
    "https://google.com.bd",
    "https://mail.gmail.com",
    "https://fb.com/security",
    "https://paypal.me/example"
  ]) {
    const r = inspectUrl(officialUrl);
    assert.equal(r.verdict, "low", "Expected low for " + officialUrl);
    assert.equal(r.impersonation, null, "Expected no impersonation for " + officialUrl);
  }
});

test("inspectUrl detects true Cyrillic homograph attacks (PayPal, raw Punycode, Apple, bKash)", () => {
  // 1. Cyrillic а (U+0430) in PayPal
  const cyrPaypal = inspectUrl("https://p\u0430ypal.com/login");
  assert.equal(cyrPaypal.verdict, "high");
  assert.ok(cyrPaypal.score >= 85, "Expected >= 85, got " + cyrPaypal.score);
  assert.equal(cyrPaypal.impersonation?.brandName, "PayPal");
  assert.equal(cyrPaypal.impersonation?.officialDomain, "paypal.com");
  assert.ok(cyrPaypal.impersonation?.type.includes("homograph"));
  assert.equal(cyrPaypal.anatomy.isPunycode, true);
  assert.equal(cyrPaypal.anatomy.mixedScript, true);
  assert.equal(cyrPaypal.anatomy.unicodeHostname, "p\u0430ypal.com");
  assert.equal(cyrPaypal.anatomy.decodedHostname, "p\u0430ypal.com");
  assert.ok(cyrPaypal.characterAnalysis.some((c) => c.codePoint === "U+0430" && c.script === "Cyrillic" && c.imitates === "a"));

  // 2. Raw Punycode PayPal clone
  const rawPuny = inspectUrl("https://xn--pypal-4ve.com/login");
  assert.equal(rawPuny.verdict, "high");
  assert.ok(rawPuny.score >= 85);
  assert.equal(rawPuny.impersonation?.brandName, "PayPal");
  assert.ok(rawPuny.impersonation?.type.includes("homograph"));
  assert.equal(rawPuny.anatomy.unicodeHostname, "p\u0430ypal.com");

  // 3. Cyrillic а in Apple
  const cyrApple = inspectUrl("https://\u0430pple.com");
  assert.equal(cyrApple.verdict, "high");
  assert.ok(cyrApple.score >= 85);
  assert.equal(cyrApple.impersonation?.brandName, "Apple");
  assert.ok(cyrApple.impersonation?.type.includes("homograph"));

  // 4. Cyrillic а in bKash
  const cyrBkash = inspectUrl("https://bk\u0430sh.com/login");
  assert.equal(cyrBkash.verdict, "high");
  assert.ok(cyrBkash.score >= 85);
  assert.equal(cyrBkash.impersonation?.brandName, "bKash");
  assert.ok(cyrBkash.impersonation?.type.includes("homograph"));
});

test("inspectUrl does not false-positive legitimate non-brand IDN domains", () => {
  const munich = inspectUrl("https://m\u00FCnchen.de");
  assert.notEqual(munich.verdict, "high");
  assert.equal(munich.verdict, "medium");
  assert.equal(munich.impersonation, null);
  assert.equal(munich.anatomy.mixedScript, false);
  assert.equal(munich.anatomy.isPunycode, true);
});

test("inspectUrl detects Bangladesh brand impersonation, subdomain phishing, and lookalikes", () => {
  const subTrick = inspectUrl("https://login.bkash.com.evil.tk/verify-pin");
  assert.equal(subTrick.verdict, "high");
  assert.ok(subTrick.score >= 70);
  assert.equal(subTrick.impersonation?.brandName, "bKash");
  assert.equal(subTrick.impersonation?.type, "brand-in-subdomain");

  const combo = inspectUrl("http://nagad-bonus-claim.xyz/otp");
  assert.equal(combo.verdict, "high");
  assert.equal(combo.impersonation?.brandName, "Nagad");

  const typo = inspectUrl("https://paypa1.com/signin");
  assert.equal(typo.verdict, "high");
  assert.equal(typo.impersonation?.brandName, "PayPal");
});

test("inspectUrl detects @ trick, raw IP, shortener, open-redirect, encoding, and dangerous schemes", () => {
  const atTrick = inspectUrl("https://bkash.com@192.168.1.50/login");
  assert.equal(atTrick.verdict, "high");
  assert.ok(atTrick.signals.some((s) => s.id === "at-userinfo-trick"));
  assert.ok(atTrick.signals.some((s) => s.id === "raw-ip-host"));

  const shortener = inspectUrl("https://bit.ly/3xFakeOffer");
  assert.equal(shortener.verdict, "medium");
  assert.ok(shortener.signals.some((s) => s.id === "url-shortener"));

  const openRedir = inspectUrl("https://example.org/out?redirect=https://evil-phish.tk/login");
  assert.ok(openRedir.signals.some((s) => s.id === "open-redirect-param"));

  const doubleEnc = inspectUrl("https://example.org/auth/%252e%252e/login");
  assert.ok(doubleEnc.signals.some((s) => s.id === "excessive-percent-encoding"));

  const jsScheme = inspectUrl("javascript:alert(document.cookie)");
  assert.equal(jsScheme.verdict, "high");
  assert.ok(jsScheme.score >= 90);

  const dataScheme = inspectUrl("data:text/html,<h1>Fake Login</h1>");
  assert.equal(dataScheme.verdict, "high");
  assert.ok(dataScheme.score >= 90);

  const blobScheme = inspectUrl("blob:https://example.com/550e8400-e29b");
  assert.equal(blobScheme.verdict, "high");
});

test("normalizeDomain strips protocol, www, port, and validates hostnames", () => {
  assert.equal(normalizeDomain("https://www.GitHub.com/imtiazcyou?tab=repos"), "github.com");
  assert.equal(normalizeDomain("IMTIAZ.CYOU."), "imtiaz.cyou");
  assert.throws(() => normalizeDomain("not a domain!!"));
});

test("parseSpf evaluates -all, ~all, +all, multiple SPF, and lookup count", () => {
  const strong = parseSpf(["v=spf1 include:_spf.google.com -all"]);
  assert.equal(strong.present, true);
  assert.equal(strong.status, "pass");
  assert.equal(strong.score, 30);
  assert.equal(strong.allMechanism, "-all");

  const critical = parseSpf(["v=spf1 +all"]);
  assert.equal(critical.status, "fail");
  assert.equal(critical.score, 0);

  const missing = parseSpf(["google-site-verification=abc123"]);
  assert.equal(missing.present, false);
  assert.equal(missing.score, 0);
});

test("parseDmarc evaluates reject, quarantine, none, and missing records", () => {
  const reject = parseDmarc(["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]);
  assert.equal(reject.present, true);
  assert.equal(reject.policy, "reject");
  assert.equal(reject.score, 35);

  const none = parseDmarc(["v=DMARC1; p=none;"]);
  assert.equal(none.policy, "none");
  assert.equal(none.status, "warn");
  assert.equal(none.score, 12);

  const missing = parseDmarc([]);
  assert.equal(missing.present, false);
  assert.equal(missing.score, 0);
});

test("scoreToGrade maps scores accurately", () => {
  assert.equal(scoreToGrade(95), "A+");
  assert.equal(scoreToGrade(85), "A");
  assert.equal(scoreToGrade(74), "B");
  assert.equal(scoreToGrade(60), "C");
  assert.equal(scoreToGrade(45), "D");
  assert.equal(scoreToGrade(20), "F");
});

test("analyzePasswordOffline and sha1HexUpper evaluate strength accurately", async () => {
  const weak = analyzePasswordOffline("123456");
  assert.equal(weak.strength, "very-weak");
  assert.ok(weak.warnings.length >= 2);

  const strong = analyzePasswordOffline("T!ger#92mK$vP8qL@4zW");
  assert.equal(strong.strength, "very-strong");
  assert.ok(strong.entropyBits >= 80);

  const hash = await sha1HexUpper("password");
  assert.equal(hash, "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");

  const mockFetch = async (url) => {
    assert.equal(url, "https://api.pwnedpasswords.com/range/5BAA6");
    return {
      ok: true,
      text: async () => "1E4C9B93F3F0682250B6CF8331B7EE68FD8:9876543\r\n00000000000000000000000000000000000:0"
    };
  };
  const audited = await auditPassword("password", { fetch: mockFetch });
  assert.equal(audited.breach.checked, true);
  assert.equal(audited.breach.prefix, "5BAA6");
  assert.equal(audited.breach.pwned, true);
  assert.equal(audited.breach.breachCount, 9876543);
  assert.equal(audited.strength, "compromised");
});
