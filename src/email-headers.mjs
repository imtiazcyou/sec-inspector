/**
 * SEC Inspector v2.0 — 100% Client-Side RFC 5322 Email Header Analyzer
 * Author: Md. Imtiaz (https://github.com/imtiazcyou)
 * License: MIT
 *
 * Parses raw email headers locally (zero network requests):
 * - Received hop chain (chronological order, hop delays, TLS indicators, IP extraction)
 * - From / Reply-To / Return-Path / Message-ID domain alignment & spoofing checks
 * - Authentication-Results & ARC-Authentication-Results (SPF, DKIM, DMARC)
 * - Suspicious patterns & transparent risk score
 */

export const SAMPLE_PHISHING_HEADER = [
  "Return-Path: <bounce-9921@promo-mailer-xyz.top>",
  "Received: from mail.promo-mailer-xyz.top (mail.promo-mailer-xyz.top [185.220.101.42])",
  "        by mx.receiver-example.org with ESMTP id a1b2c3d4",
  "        for <victim@example.org>; Sun, 20 Dec 2026 06:14:22 +0000",
  "Received: from unknown (HELO desktop-local) (10.0.0.15)",
  "        by mail.promo-mailer-xyz.top with SMTP id z9y8x7;",
  "        Sun, 20 Dec 2026 06:12:05 +0000",
  "Authentication-Results: mx.receiver-example.org;",
  "        spf=fail (sender IP 185.220.101.42 is not authorized) smtp.mailfrom=promo-mailer-xyz.top;",
  "        dkim=none;",
  "        dmarc=fail (p=REJECT) header.from=paypal.com",
  "From: PayPal Security <security@paypal.com>",
  "Reply-To: urgent-verify@paypal-support-desk.xyz",
  "To: victim@example.org",
  "Subject: Urgent: Your account has been temporarily suspended",
  "Date: Sun, 20 Dec 2026 06:12:01 +0000",
  "Message-ID: <20261220061201.9812@promo-mailer-xyz.top>"
].join("\n");

export const SAMPLE_LEGIT_HEADER = [
  "Return-Path: <noreply@github.com>",
  "Received: from out-27.smtp.github.com (out-27.smtp.github.com [192.30.252.200])",
  "        by mx.google.com with ESMTPS id k12-2026 (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384)",
  "        for <user@example.com>; Sun, 20 Dec 2026 05:30:04 +0000",
  "Authentication-Results: mx.google.com;",
  "        dkim=pass header.i=@github.com header.s=pf2023;",
  "        spf=pass (google.com: domain of noreply@github.com designates 192.30.252.200 as permitted sender) smtp.mailfrom=noreply@github.com;",
  "        dmarc=pass (p=REJECT sp=REJECT) header.from=github.com",
  "From: GitHub <noreply@github.com>",
  "Reply-To: GitHub <noreply@github.com>",
  "To: user@example.com",
  "Subject: [GitHub] Security alert for your repository",
  "Date: Sun, 20 Dec 2026 05:30:01 +0000",
  "Message-ID: <alert-20261220@github.com>"
].join("\n");

export function parseRawHeaders(rawText) {
  const raw = String(rawText ?? "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  if (!raw.trim()) {
    throw new Error("Please paste raw email headers to analyze.");
  }
  if (raw.length > 131072) {
    throw new Error("Email header input exceeds maximum supported size (128 KB).");
  }

  // Stop at the first blank line if user pasted the entire raw email body too
  const headerBlock = raw.split(/\n\s*\n/)[0];
  const lines = headerBlock.split("\n");
  const unfolded = [];

  for (const line of lines) {
    if (/^[ \t]+/.test(line) && unfolded.length > 0) {
      unfolded[unfolded.length - 1] += " " + line.trim();
    } else if (line.trim()) {
      unfolded.push(line.trim());
    }
  }

  const headers = [];
  for (const entry of unfolded) {
    const colonIdx = entry.indexOf(":");
    if (colonIdx <= 0) continue;
    const name = entry.slice(0, colonIdx).trim();
    const value = entry.slice(colonIdx + 1).trim();
    if (!/^[A-Za-z0-9-]+$/.test(name)) continue;
    headers.push({ name, lowerName: name.toLowerCase(), value });
  }

  if (headers.length === 0) {
    throw new Error("No valid RFC 5322 email headers found. Paste lines like 'From: ...', 'Received: ...', 'Authentication-Results: ...'.");
  }

  return headers;
}

export function extractDomainFromAddress(value) {
  if (!value) return null;
  const str = String(value);
  const angleMatch = str.match(/<([^>]+)>/);
  const candidate = (angleMatch ? angleMatch[1] : str).trim();
  const atMatch = candidate.match(/@([A-Za-z0-9.-]+\.[A-Za-z]{2,63})/);
  return atMatch ? atMatch[1].toLowerCase().replace(/\.$/, "") : null;
}

function getRegistrableBase(domain) {
  if (!domain) return null;
  const parts = domain.toLowerCase().split(".").filter(Boolean);
  if (parts.length <= 2) return domain.toLowerCase();
  const lastTwo = parts.slice(-2).join(".");
  if (/^(co|com|org|net|gov|edu|ac)\.[a-z]{2}$/.test(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

function parseReceivedHop(value, rawIndex) {
  const fromMatch = value.match(/\bfrom\s+([^\s;(]+(?:\s*\([^)]*\))?)/i);
  const byMatch = value.match(/\bby\s+([^\s;(]+)/i);
  const withMatch = value.match(/\bwith\s+([A-Za-z0-9_-]+)/i);
  const ipv4Matches = value.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || [];
  const ipv6Match = value.match(/\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b/);
  const ip = ipv4Matches[0] || (ipv6Match ? ipv6Match[0] : null);
  const usesTls = /\b(ESMTPS|TLS|TLSv?1\.[0-3]|STARTTLS|SSL)\b/i.test(value);

  const semiIdx = value.lastIndexOf(";");
  let timestamp = null;
  let dateStr = null;
  if (semiIdx !== -1) {
    dateStr = value.slice(semiIdx + 1).trim();
    const parsedMs = Date.parse(dateStr);
    if (!Number.isNaN(parsedMs)) {
      timestamp = parsedMs;
    }
  }

  return {
    rawIndex,
    from: fromMatch ? fromMatch[1].trim() : "unknown",
    by: byMatch ? byMatch[1].trim() : "unknown",
    protocol: withMatch ? withMatch[1].toUpperCase() : "unknown",
    ip,
    usesTls,
    dateStr,
    timestamp,
    delaySeconds: null,
    raw: value
  };
}

function parseAuthResults(headers) {
  const authHeaders = headers.filter(
    (h) => h.lowerName === "authentication-results" || h.lowerName === "arc-authentication-results" || h.lowerName === "received-spf"
  );
  const combined = authHeaders.map((h) => h.value).join(" ; ");

  const extractVerdict = (mechanism) => {
    const regex = new RegExp("\\b" + mechanism + "\\s*=\\s*(pass|fail|softfail|neutral|none|temperror|permerror|bestguesspass|policy)", "i");
    const m = combined.match(regex);
    if (m) return m[1].toLowerCase();
    if (mechanism === "spf") {
      const spfHeader = headers.find((h) => h.lowerName === "received-spf");
      if (spfHeader) {
        const sm = spfHeader.value.match(/^(pass|fail|softfail|neutral|none|temperror|permerror)/i);
        if (sm) return sm[1].toLowerCase();
      }
    }
    return "missing";
  };

  return {
    spf: extractVerdict("spf"),
    dkim: extractVerdict("dkim"),
    dmarc: extractVerdict("dmarc"),
    hasArc: headers.some((h) => h.lowerName === "arc-authentication-results"),
    rawCount: authHeaders.length
  };
}

export function analyzeEmailHeaders(rawHeaderText) {
  const headers = parseRawHeaders(rawHeaderText);
  const first = (name) => headers.find((h) => h.lowerName === name)?.value ?? null;

  const from = first("from");
  const replyTo = first("reply-to");
  const returnPath = first("return-path");
  const subject = first("subject");
  const to = first("to");
  const date = first("date");
  const messageId = first("message-id");

  const fromDomain = extractDomainFromAddress(from);
  const replyToDomain = extractDomainFromAddress(replyTo);
  const returnPathDomain = extractDomainFromAddress(returnPath);
  const messageIdDomain = extractDomainFromAddress(messageId);

  const fromBase = getRegistrableBase(fromDomain);
  const replyToBase = getRegistrableBase(replyToDomain);
  const returnPathBase = getRegistrableBase(returnPathDomain);
  const messageIdBase = getRegistrableBase(messageIdDomain);

  // Received headers appear newest-first in RFC 5322; reverse for chronological hop order
  const receivedRaw = headers.filter((h) => h.lowerName === "received");
  const hops = receivedRaw
    .map((h, i) => parseReceivedHop(h.value, i))
    .reverse()
    .map((hop, idx) => ({ ...hop, hopNumber: idx + 1 }));

  for (let i = 1; i < hops.length; i++) {
    if (hops[i].timestamp !== null && hops[i - 1].timestamp !== null) {
      hops[i].delaySeconds = Math.round((hops[i].timestamp - hops[i - 1].timestamp) / 1000);
    }
  }

  const auth = parseAuthResults(headers);
  const signals = [];

  // Authentication verdict checks
  if (auth.spf === "fail") {
    signals.push({
      id: "spf-fail",
      severity: "high",
      weight: 30,
      title: "SPF authentication failed (spf=fail)",
      detail: "The sending IP was not authorized by the sender domain's SPF policy."
    });
  } else if (auth.spf === "softfail" || auth.spf === "none" || auth.spf === "missing") {
    signals.push({
      id: "spf-weak",
      severity: "medium",
      weight: auth.spf === "softfail" ? 18 : 10,
      title: "SPF not passing (spf=" + auth.spf + ")",
      detail: "No passing SPF result was recorded in Authentication-Results."
    });
  }

  if (auth.dkim === "fail") {
    signals.push({
      id: "dkim-fail",
      severity: "high",
      weight: 28,
      title: "DKIM signature failed (dkim=fail)",
      detail: "The cryptographic DKIM signature did not verify, indicating tampering or forgery."
    });
  } else if (auth.dkim === "none" || auth.dkim === "missing") {
    signals.push({
      id: "dkim-missing",
      severity: "medium",
      weight: 12,
      title: "No passing DKIM signature (dkim=" + auth.dkim + ")",
      detail: "Legitimate transactional and corporate emails normally carry a valid DKIM signature."
    });
  }

  if (auth.dmarc === "fail") {
    signals.push({
      id: "dmarc-fail",
      severity: "high",
      weight: 35,
      title: "DMARC alignment failed (dmarc=fail)",
      detail: "The visible From domain failed DMARC alignment — a strong indicator of sender spoofing."
    });
  } else if (auth.dmarc === "none" || auth.dmarc === "missing") {
    signals.push({
      id: "dmarc-missing",
      severity: "medium",
      weight: 10,
      title: "No DMARC pass verdict (dmarc=" + auth.dmarc + ")",
      detail: "DMARC enforcement status could not be confirmed from these headers."
    });
  }

  // Alignment checks
  const replyToMismatch = Boolean(fromBase && replyToBase && fromBase !== replyToBase);
  if (replyToMismatch) {
    signals.push({
      id: "reply-to-mismatch",
      severity: "high",
      weight: 25,
      title: "Reply-To domain differs from From domain (" + replyToDomain + " vs " + fromDomain + ")",
      detail: "Phishing and BEC emails frequently spoof a trusted From address while steering replies to an attacker-controlled domain."
    });
  }

  const returnPathMismatch = Boolean(fromBase && returnPathBase && fromBase !== returnPathBase);
  if (returnPathMismatch) {
    signals.push({
      id: "return-path-mismatch",
      severity: "medium",
      weight: 18,
      title: "Return-Path domain differs from From domain (" + returnPathDomain + " vs " + fromDomain + ")",
      detail: "Envelope sender (Return-Path) does not match the visible From domain. Common in bulk mailers, but suspicious when combined with auth failures."
    });
  }

  const messageIdMismatch = Boolean(fromBase && messageIdBase && fromBase !== messageIdBase);
  if (messageIdMismatch) {
    signals.push({
      id: "message-id-mismatch",
      severity: "low",
      weight: 8,
      title: "Message-ID domain differs from From domain (" + messageIdDomain + ")",
      detail: "The generating mail server's Message-ID domain does not match the visible From domain."
    });
  }

  // Hop checks
  const unencryptedHops = hops.filter((h) => !h.usesTls).length;
  if (hops.length > 0 && unencryptedHops === hops.length) {
    signals.push({
      id: "no-tls-hops",
      severity: "low",
      weight: 8,
      title: "No TLS encryption indicators found in Received hops",
      detail: "None of the recorded Received headers explicitly indicate ESMTPS/TLS transport encryption."
    });
  }

  if (hops.length >= 8) {
    signals.push({
      id: "excessive-hops",
      severity: "medium",
      weight: 12,
      title: "Unusually long relay chain (" + hops.length + " hops)",
      detail: "Excessive mail hops can indicate open relays, forwarding loops, or obfuscated origin routing."
    });
  }

  const negativeDelayHop = hops.find((h) => h.delaySeconds !== null && h.delaySeconds < -300);
  if (negativeDelayHop) {
    signals.push({
      id: "clock-skew-or-forged-hop",
      severity: "medium",
      weight: 12,
      title: "Large negative timestamp jump between hops (" + negativeDelayHop.delaySeconds + "s)",
      detail: "A significant backward clock jump between Received headers can indicate server clock skew or forged relay headers."
    });
  }

  if (signals.length === 0) {
    signals.push({
      id: "headers-clean",
      severity: "info",
      weight: 0,
      title: "Authentication and domain alignment look consistent",
      detail: "SPF, DKIM, and DMARC passed with aligned sender domains. Always verify links and attachments independently."
    });
  }

  const score = Math.min(100, signals.reduce((acc, s) => acc + s.weight, 0));
  const verdict = score >= 60 ? "high" : score >= 25 ? "medium" : "low";

  return {
    headerCount: headers.length,
    score,
    verdict,
    summary: {
      from,
      replyTo,
      returnPath,
      to,
      subject,
      date,
      messageId,
      fromDomain,
      replyToDomain,
      returnPathDomain,
      messageIdDomain
    },
    alignment: {
      replyToMatchesFrom: !replyToMismatch,
      returnPathMatchesFrom: !returnPathMismatch,
      messageIdMatchesFrom: !messageIdMismatch
    },
    authentication: auth,
    hops,
    signals
  };
}
