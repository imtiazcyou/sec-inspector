import { auditDomain, auditPassword, inspectUrl } from "../src/index.mjs";

console.log("=== 1. LIVE DOMAIN & EMAIL SECURITY AUDIT (Cloudflare/Google DoH) ===");
for (const domain of ["google.com", "github.com", "imtiaz.cyou"]) {
  try {
    const res = await auditDomain(domain);
    console.log(`\n[${res.domain}] Grade: ${res.grade} (${res.score}/100) via ${res.provider}`);
    console.log("  A:", res.records.A.slice(0, 3).join(", ") || "none");
    console.log("  MX:", res.records.MX.slice(0, 2).join(", ") || "none");
    console.log("  NS:", res.records.NS.slice(0, 3).join(", ") || "none");
    console.log("  SPF:", res.checks.spf.present ? `${res.checks.spf.status} (${res.checks.spf.allMechanism || "redirect"})` : "missing");
    console.log("  DMARC:", res.checks.dmarc.present ? `${res.checks.dmarc.status} (p=${res.checks.dmarc.policy})` : "missing");
    console.log("  DKIM selectors found:", res.checks.dkim.found.map((d) => d.selector).join(", ") || "none of common selectors");
    console.log("  CAA:", res.checks.caa.present ? res.checks.caa.records.slice(0, 2).join(" | ") : "missing");
    console.log("  DNSSEC AD:", res.checks.dnssec.validated);
    console.log("  Recommendations:", res.recommendations.length);
  } catch (err) {
    console.error(`  ERROR auditing ${domain}:`, err.message);
    process.exitCode = 1;
  }
}

console.log("\n=== 2. LIVE HIBP K-ANONYMITY PASSWORD BREACH CHECK ===");
const pwned = await auditPassword("password123");
console.log("  'password123' -> prefix:", pwned.breach.prefix, "| checked:", pwned.breach.checked, "| pwned:", pwned.breach.pwned, "| count:", pwned.breach.breachCount, "| strength:", pwned.strength);
const uniqueStrong = await auditPassword("SecInsp#2026!Dhaka$94xQ&mL7");
console.log("  strong random -> prefix:", uniqueStrong.breach.prefix, "| checked:", uniqueStrong.breach.checked, "| pwned:", uniqueStrong.breach.pwned, "| entropy:", uniqueStrong.entropyBits, "bits | strength:", uniqueStrong.strength);

console.log("\n=== 3. PHISHING URL INSPECTOR SAMPLE CASES ===");
for (const u of [
  "https://www.bkash.com/",
  "https://login.bkash.com.evil.tk/verify",
  "http://nagad-bonus-claim.xyz/otp",
  "https://paypa1.com/signin"
]) {
  const r = inspectUrl(u);
  console.log(`  ${u} => verdict=${r.verdict.toUpperCase()} score=${r.score} impersonation=${r.impersonation ? r.impersonation.brandName + "(" + r.impersonation.type + ")" : "none"}`);
}
