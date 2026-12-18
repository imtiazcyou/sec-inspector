/**
 * SecInspector — Privacy-Safe Password Strength & Breach Inspector
 * - 100% local entropy, pattern & crack-time estimation
 * - Live Have I Been Pwned (HIBP) k-anonymity API (only first 5 chars of SHA-1 leave device)
 */

const COMMON_PASSWORDS = new Set([
  "123456", "12345678", "123456789", "1234567890", "password", "password1", "password123",
  "qwerty", "qwerty123", "abc123", "admin", "admin123", "letmein", "welcome", "iloveyou",
  "bangladesh", "bangladesh123", "dhaka", "dhaka123", "111111", "000000", "654321",
  "passw0rd", "p@ssw0rd", "p@ssword", "master", "dragon", "football", "monkey", "shadow"
]);

const SEQUENCES = [
  "abcdefghijklmnopqrstuvwxyz",
  "0123456789",
  "qwertyuiop",
  "asdfghjkl",
  "zxcvbnm"
];

function hasSequentialRun(str, minLen = 4) {
  const lower = str.toLowerCase();
  for (const seq of SEQUENCES) {
    const rev = seq.split("").reverse().join("");
    for (let i = 0; i <= seq.length - minLen; i++) {
      const sub = seq.slice(i, i + minLen);
      const revSub = rev.slice(i, i + minLen);
      if (lower.includes(sub) || lower.includes(revSub)) return true;
    }
  }
  return false;
}

export function formatCrackTime(seconds) {
  if (!Number.isFinite(seconds) || seconds < 1) return { en: "Instant (< 1 second)", bn: "তাৎক্ষণিক (< ১ সেকেন্ড)" };
  if (seconds < 60) return { en: `${Math.round(seconds)} seconds`, bn: `${Math.round(seconds)} সেকেন্ড` };
  const mins = seconds / 60;
  if (mins < 60) return { en: `${Math.round(mins)} minutes`, bn: `${Math.round(mins)} মিনিট` };
  const hours = mins / 60;
  if (hours < 24) return { en: `${Math.round(hours)} hours`, bn: `${Math.round(hours)} ঘণ্টা` };
  const days = hours / 24;
  if (days < 365) return { en: `${Math.round(days)} days`, bn: `${Math.round(days)} দিন` };
  const years = days / 365.25;
  if (years < 1000) return { en: `${Math.round(years)} years`, bn: `${Math.round(years)} বছর` };
  if (years < 1e6) return { en: `${(years / 1000).toFixed(1)} thousand years`, bn: `${(years / 1000).toFixed(1)} হাজার বছর` };
  if (years < 1e9) return { en: `${(years / 1e6).toFixed(1)} million years`, bn: `${(years / 1e6).toFixed(1)} মিলিয়ন বছর` };
  return { en: "Billions of years+", bn: "বিলিয়ন বছরের বেশি" };
}

export function analyzePasswordOffline(password) {
  const pwd = String(password ?? "");
  if (!pwd.length) {
    throw new Error("Please enter a password to analyze.");
  }

  const hasLower = /[a-z]/.test(pwd);
  const hasUpper = /[A-Z]/.test(pwd);
  const hasDigit = /[0-9]/.test(pwd);
  const hasSymbol = /[^a-zA-Z0-9\s]/.test(pwd);
  const hasSpace = /\s/.test(pwd);

  let poolSize = 0;
  if (hasLower) poolSize += 26;
  if (hasUpper) poolSize += 26;
  if (hasDigit) poolSize += 10;
  if (hasSymbol) poolSize += 33;
  if (hasSpace) poolSize += 1;
  if (poolSize === 0) poolSize = 10;

  // Raw pool entropy
  const rawEntropy = pwd.length * Math.log2(poolSize);

  // Penalize repeated characters, sequences, years, common passwords
  const uniqueChars = new Set(pwd).size;
  const uniquenessRatio = uniqueChars / pwd.length;
  let effectiveEntropy = rawEntropy * (0.45 + 0.55 * uniquenessRatio);

  const warnings = [];
  const lower = pwd.toLowerCase();

  if (COMMON_PASSWORDS.has(lower)) {
    effectiveEntropy = Math.min(effectiveEntropy, 12);
    warnings.push({
      en: "Matches a widely known common password.",
      bn: "এটি অত্যন্ত পরিচিত ও দুর্বল পাসওয়ার্ডের তালিকায় রয়েছে।"
    });
  }
  if (/(.)\1{2,}/.test(pwd)) {
    effectiveEntropy -= 10;
    warnings.push({
      en: "Contains repeated characters (e.g. 'aaa' or '111').",
      bn: "একই অক্ষর বা সংখ্যা পরপর বারবার ব্যবহার করা হয়েছে।"
    });
  }
  if (hasSequentialRun(pwd, 4)) {
    effectiveEntropy -= 12;
    warnings.push({
      en: "Contains a predictable keyboard or numeric sequence (e.g. '1234', 'abcd', 'qwer').",
      bn: "সহজে অনুমানযোগ্য ক্রম (যেমন 1234, abcd, qwer) রয়েছে।"
    });
  }
  if (/(19[5-9]\d|20[0-2]\d)/.test(pwd)) {
    effectiveEntropy -= 6;
    warnings.push({
      en: "Contains a calendar year, which attackers test early.",
      bn: "পাসওয়ার্ডে সাল (যেমন ১৯৯৮ বা ২০২৫) আছে, যা হ্যাকাররা প্রথমেই পরীক্ষা করে।"
    });
  }
  if (pwd.length < 12) {
    warnings.push({
      en: "Shorter than 12 characters. Aim for 14+ characters or a 4-word random passphrase.",
      bn: "দৈর্ঘ্য ১২ অক্ষরের কম। নিরাপদ থাকতে ১৪+ অক্ষর বা ৪ শব্দের পাসফ্রেজ ব্যবহার করুন।"
    });
  }

  effectiveEntropy = Math.max(0, Math.round(effectiveEntropy * 10) / 10);

  // Average guesses = 2^(entropy - 1)
  const avgGuesses = Math.pow(2, Math.max(0, effectiveEntropy - 1));
  const fastOfflineSec = avgGuesses / 1e10; // GPU fast hash (MD5/SHA1/NTLM)
  const slowOfflineSec = avgGuesses / 1e4;  // Strong KDF (Argon2id/bcrypt)

  let strength = "very-weak";
  if (effectiveEntropy >= 80 && pwd.length >= 14 && !COMMON_PASSWORDS.has(lower)) strength = "very-strong";
  else if (effectiveEntropy >= 60 && pwd.length >= 12) strength = "strong";
  else if (effectiveEntropy >= 45 && pwd.length >= 10) strength = "fair";
  else if (effectiveEntropy >= 28) strength = "weak";

  return {
    length: pwd.length,
    uniqueChars,
    charset: { hasLower, hasUpper, hasDigit, hasSymbol, hasSpace, poolSize },
    rawEntropyBits: Math.round(rawEntropy * 10) / 10,
    entropyBits: effectiveEntropy,
    strength,
    crackTime: {
      fastHash: formatCrackTime(fastOfflineSec),
      slowHash: formatCrackTime(slowOfflineSec)
    },
    warnings
  };
}

export async function sha1HexUpper(text) {
  const bytes = new TextEncoder().encode(text);
  const hashBuffer = await globalThis.crypto.subtle.digest("SHA-1", bytes);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
}

export async function checkPasswordBreach(password, options = {}) {
  const fetchImpl = options.fetch ?? globalThis.fetch;
  const fullHash = await sha1HexUpper(String(password ?? ""));
  const prefix = fullHash.slice(0, 5);
  const suffix = fullHash.slice(5);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);

  try {
    const res = await fetchImpl(`https://api.pwnedpasswords.com/range/${prefix}`, {
      headers: { "Add-Padding": "true" },
      signal: controller.signal
    });
    clearTimeout(timer);
    if (!res.ok) {
      throw new Error(`HIBP API returned HTTP ${res.status}`);
    }
    const body = await res.text();
    let breachCount = 0;
    for (const line of body.split(/\r?\n/)) {
      const [hashSuffix, countStr] = line.trim().split(":");
      if (hashSuffix && hashSuffix.toUpperCase() === suffix) {
        breachCount = parseInt(countStr, 10) || 0;
        break;
      }
    }
    return {
      checked: true,
      prefix,
      pwned: breachCount > 0,
      breachCount
    };
  } catch (err) {
    clearTimeout(timer);
    throw err;
  }
}

export async function auditPassword(password, options = {}) {
  const offline = analyzePasswordOffline(password);
  const checkBreach = options.checkBreach !== false;
  let breach = { checked: false, prefix: null, pwned: false, breachCount: 0 };

  if (checkBreach) {
    try {
      breach = await checkPasswordBreach(password, options);
    } catch (err) {
      breach = { checked: false, error: err.message, prefix: null, pwned: false, breachCount: 0 };
    }
  }

  // Downgrade strength if found in known breaches
  let finalStrength = offline.strength;
  if (breach.pwned) {
    finalStrength = "compromised";
  }

  return {
    ...offline,
    strength: finalStrength,
    breach
  };
}
