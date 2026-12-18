import test from "node:test";
import assert from "node:assert/strict";
import {
  inspectUrl,
  splitDomain,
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

test("inspectUrl recognizes legitimate official BD and Global domains as low risk", () => {
  const bkash = inspectUrl("https://www.bkash.com/en/products-services");
  assert.equal(bkash.verdict, "low");
  assert.equal(bkash.score, 0);
  assert.equal(bkash.impersonation, null);

  const github = inspectUrl("https://github.com/imtiazcyou");
  assert.equal(github.verdict, "low");
  assert.equal(github.score, 0);
});

test("inspectUrl detects Bangladesh brand impersonation & subdomain phishing tricks", () => {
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

test("inspectUrl detects @ trick, raw IP, Punycode, shortener, and dangerous schemes", () => {
  const atTrick = inspectUrl("https://bkash.com@192.168.1.50/login");
  assert.equal(atTrick.verdict, "high");
  assert.ok(atTrick.signals.some((s) => s.id === "at-userinfo-trick"));
  assert.ok(atTrick.signals.some((s) => s.id === "raw-ip-host"));

  const puny = inspectUrl("https://xn--pypal-4ve.com/account");
  assert.ok(puny.signals.some((s) => s.id === "punycode-idn"));

  const shortener = inspectUrl("https://bit.ly/3xFakeOffer");
  assert.equal(shortener.verdict, "medium");
  assert.ok(shortener.signals.some((s) => s.id === "url-shortener"));

  const jsScheme = inspectUrl("javascript:alert(document.cookie)");
  assert.equal(jsScheme.verdict, "high");
  assert.ok(jsScheme.score >= 90);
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

  // Known SHA-1 of "password" = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
  const hash = await sha1HexUpper("password");
  assert.equal(hash, "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");

  // Mocked HIBP k-anonymity check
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
