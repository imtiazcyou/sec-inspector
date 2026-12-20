/**
 * SecInspector — Dependency-Free RFC 3492 Punycode Decoder,
 * Script Classifier & Confusable Skeleton Engine.
 * Works identically in Node.js 20+ and all modern browsers.
 */

const BASE = 36;
const TMIN = 1;
const TMAX = 26;
const SKEW = 38;
const DAMP = 700;
const INITIAL_BIAS = 72;
const INITIAL_N = 128;
const DELIMITER = "-";
const MAX_INT = 2147483647;

function adapt(delta, numPoints, firstTime) {
  let d = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
  d += Math.floor(d / numPoints);
  let k = 0;
  while (d > (((BASE - TMIN) * TMAX) >> 1)) {
    d = Math.floor(d / (BASE - TMIN));
    k += BASE;
  }
  return k + Math.floor(((BASE - TMIN + 1) * d) / (d + SKEW));
}

function basicToDigit(cp) {
  if (cp >= 0x30 && cp <= 0x39) return cp - 0x30 + 26; // 0-9 -> 26..35
  if (cp >= 0x41 && cp <= 0x5A) return cp - 0x41;      // A-Z -> 0..25
  if (cp >= 0x61 && cp <= 0x7A) return cp - 0x61;      // a-z -> 0..25
  return BASE;
}

/**
 * Decode a single RFC 3492 Punycode string (without the leading "xn--").
 */
export function decodePunycode(input) {
  const str = String(input ?? "");
  const output = [];
  const inputLength = str.length;
  let n = INITIAL_N;
  let i = 0;
  let bias = INITIAL_BIAS;

  let basic = str.lastIndexOf(DELIMITER);
  if (basic < 0) basic = 0;

  for (let j = 0; j < basic; j++) {
    const cp = str.charCodeAt(j);
    if (cp >= 0x80) {
      throw new RangeError("Invalid basic code point in Punycode input");
    }
    output.push(cp);
  }

  for (let index = basic > 0 ? basic + 1 : 0; index < inputLength; ) {
    const oldi = i;
    for (let w = 1, k = BASE; ; k += BASE) {
      if (index >= inputLength) {
        throw new RangeError("Unexpected end of Punycode input");
      }
      const digit = basicToDigit(str.charCodeAt(index++));
      if (digit >= BASE) {
        throw new RangeError("Invalid Punycode digit");
      }
      if (digit > Math.floor((MAX_INT - i) / w)) {
        throw new RangeError("Punycode overflow");
      }
      i += digit * w;
      const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
      if (digit < t) break;
      const baseMinusT = BASE - t;
      if (w > Math.floor(MAX_INT / baseMinusT)) {
        throw new RangeError("Punycode weight overflow");
      }
      w *= baseMinusT;
    }

    const outLen = output.length + 1;
    bias = adapt(i - oldi, outLen, oldi === 0);
    if (Math.floor(i / outLen) > MAX_INT - n) {
      throw new RangeError("Punycode code point overflow");
    }
    n += Math.floor(i / outLen);
    i %= outLen;
    output.splice(i++, 0, n);
  }

  return String.fromCodePoint(...output);
}

/**
 * Decode an ASCII/Punycode hostname (e.g. "xn--pypal-4ve.com") into Unicode ("pаypal.com").
 */
export function decodeHostname(hostname) {
  const asciiHostname = String(hostname ?? "").toLowerCase().replace(/\.$/, "");
  const rawLabels = asciiHostname ? asciiHostname.split(".") : [];
  let isPunycode = false;
  const decodedLabels = rawLabels.map((label) => {
    if (label.startsWith("xn--") && label.length > 4) {
      isPunycode = true;
      try {
        return decodePunycode(label.slice(4));
      } catch {
        return label;
      }
    }
    return label;
  });
  const unicodeHostname = decodedLabels.join(".");
  return {
    asciiHostname,
    unicodeHostname,
    isPunycode: isPunycode || /[^\x00-\x7F]/.test(unicodeHostname),
    labels: decodedLabels
  };
}

/**
 * Map of Unicode confusable characters -> Latin equivalent.
 * Covers Cyrillic, Greek, Armenian, and Latin-extended/IPA lookalikes.
 */
export const UNICODE_CONFUSABLES = {
  // Cyrillic lookalikes
  "\u0430": "a", // а
  "\u0435": "e", // е
  "\u043E": "o", // о
  "\u0440": "p", // р
  "\u0441": "c", // с
  "\u0445": "x", // х
  "\u0443": "y", // у
  "\u0456": "i", // і
  "\u0458": "j", // ј
  "\u0455": "s", // ѕ
  "\u043A": "k", // к
  "\u043C": "m", // м
  "\u043D": "h", // н
  "\u0442": "t", // т
  "\u0432": "b", // в
  "\u04CF": "l", // ӏ
  "\u0451": "e", // ё
  "\u0433": "r", // г
  "\u043F": "n", // п
  "\u0448": "w", // ш
  "\u04BB": "h", // һ
  "\u051B": "q", // ԛ
  "\u051D": "w", // ԝ
  // Greek lookalikes
  "\u03B1": "a", // α
  "\u03BF": "o", // ο
  "\u03C1": "p", // ρ
  "\u03B5": "e", // ε
  "\u03B9": "i", // ι
  "\u03BA": "k", // κ
  "\u03BD": "v", // ν
  "\u03C4": "t", // τ
  "\u03C7": "x", // χ
  "\u03B7": "n", // η
  "\u03C5": "u", // υ
  "\u03C9": "w", // ω
  "\u03B2": "b", // β
  "\u03B3": "y", // γ
  // Armenian lookalikes
  "\u0570": "h", // հ
  "\u0578": "n", // ո
  "\u057C": "n", // ռ
  "\u057D": "u", // ս
  "\u0585": "o", // օ
  "\u0561": "w", // ա
  "\u0563": "q", // գ
  "\u0564": "d", // դ
  "\u0565": "e", // ե
  "\u0566": "q", // զ
  "\u056B": "i", // ի
  "\u0575": "j", // յ
  "\u057A": "u", // պ
  "\u057E": "v", // վ
  // Latin-extended / IPA lookalikes
  "\u0131": "i", // ı (dotless i)
  "\u0261": "g", // ɡ
  "\u0251": "a", // ɑ
  "\u025B": "e", // ɛ
  "\u028B": "v", // ʋ
  "\u026A": "i", // ɪ
  "\u1D04": "c", // ᴄ
  "\u1D07": "e", // ᴇ
  "\u1D0F": "o", // ᴏ
  "\u1D18": "p", // ᴘ
  "\u1D1C": "u"  // ᴜ
};

const DIGIT_CONFUSABLES = {
  "0": "o",
  "1": "l",
  "3": "e",
  "4": "a",
  "5": "s",
  "7": "t",
  "8": "b",
  "$": "s",
  "@": "a"
};

const ZERO_WIDTH_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD]/g;

export function formatCodePoint(cp) {
  return "U+" + cp.toString(16).toUpperCase().padStart(4, "0");
}

export function detectCharScript(char) {
  const cp = char.codePointAt(0);
  if (cp === undefined) return "Common";
  if ((cp >= 0x41 && cp <= 0x5A) || (cp >= 0x61 && cp <= 0x7A) ||
      (cp >= 0x00C0 && cp <= 0x024F) || (cp >= 0x1D00 && cp <= 0x1EFF)) {
    return "Latin";
  }
  if ((cp >= 0x0400 && cp <= 0x052F)) return "Cyrillic";
  if ((cp >= 0x0370 && cp <= 0x03FF) || (cp >= 0x1F00 && cp <= 0x1FFF)) return "Greek";
  if (cp >= 0x0530 && cp <= 0x058F) return "Armenian";
  if (cp >= 0x0980 && cp <= 0x09FF) return "Bengali";
  if (cp >= 0x0600 && cp <= 0x06FF) return "Arabic";
  if (cp >= 0x0900 && cp <= 0x097F) return "Devanagari";
  if (cp >= 0x0590 && cp <= 0x05FF) return "Hebrew";
  if ((cp >= 0x3040 && cp <= 0x30FF) || (cp >= 0x4E00 && cp <= 0x9FFF) || (cp >= 0xAC00 && cp <= 0xD7AF)) {
    return "CJK";
  }
  if (ZERO_WIDTH_RE.test(char)) {
    ZERO_WIDTH_RE.lastIndex = 0;
    return "Format";
  }
  return "Common";
}

/**
 * Build a normalized Latin skeleton from a Unicode string.
 * - NFKC normalization, case-folding, zero-width removal
 * - Unicode confusables mapped to Latin
 * - Optional digit/ligature lookalikes (0->o, 1->l, rn->m, vv->w, cl->d)
 */
export function buildSkeleton(str, options = {}) {
  const { includeDigitConfusables = true, includeLigatures = true } = options;
  const cleaned = String(str ?? "").replace(ZERO_WIDTH_RE, "").normalize("NFKC").toLowerCase();
  let mapped = "";
  for (const ch of cleaned) {
    if (UNICODE_CONFUSABLES[ch]) {
      mapped += UNICODE_CONFUSABLES[ch];
    } else if (includeDigitConfusables && DIGIT_CONFUSABLES[ch]) {
      mapped += DIGIT_CONFUSABLES[ch];
    } else {
      mapped += ch;
    }
  }
  if (includeLigatures) {
    mapped = mapped.replace(/rn/g, "m").replace(/vv/g, "w").replace(/cl/g, "d");
  }
  return mapped;
}

/**
 * Analyze a decoded Unicode hostname for:
 * - mixedScript (any single label mixing Latin with Cyrillic/Greek/Armenian/etc.)
 * - mixedScriptLabels (details of labels mixing scripts)
 * - characterAnalysis (per-character details for suspicious non-ASCII / confusable / zero-width chars)
 */
export function analyzeHostnameScripts(unicodeHostname) {
  const labels = String(unicodeHostname ?? "").split(".");
  const mixedScriptLabels = [];
  const characterAnalysis = [];
  let globalOffset = 0;

  for (const label of labels) {
    const scriptsInLabel = new Set();
    const chars = Array.from(label);

    for (const ch of chars) {
      const sc = detectCharScript(ch);
      if (sc !== "Common" && sc !== "Format") {
        scriptsInLabel.add(sc);
      }
    }

    const isMixed = scriptsInLabel.size > 1;
    if (isMixed) {
      mixedScriptLabels.push({
        label,
        scripts: Array.from(scriptsInLabel)
      });
    }

    for (let i = 0; i < chars.length; i++) {
      const ch = chars[i];
      const cp = ch.codePointAt(0);
      const isNonAscii = cp > 0x7F;
      const lowerCh = ch.toLowerCase();
      const imitates = UNICODE_CONFUSABLES[lowerCh] ?? null;
      const script = detectCharScript(ch);

      if (isNonAscii || script === "Format") {
        const cpStr = formatCodePoint(cp);
        const imitatesCp = imitates ? formatCodePoint(imitates.codePointAt(0)) : null;
        const suspicious = Boolean(imitates || isMixed || script === "Format");
        const summaryEn = imitates
          ? `${ch} (${cpStr}, ${script}) looks like Latin '${imitates}' (${imitatesCp})`
          : script === "Format"
            ? `Invisible format/zero-width character (${cpStr})`
            : `Non-ASCII ${script} character '${ch}' (${cpStr})`;
        const summaryBn = imitates
          ? `${ch} (${cpStr}, ${script}) দেখতে ল্যাটিন '${imitates}' (${imitatesCp})-এর মতো`
          : script === "Format"
            ? `অদৃশ্য ফরম্যাট/জিরো-উইডথ অক্ষর (${cpStr})`
            : `নন-অ্যাসকি ${script} অক্ষর '${ch}' (${cpStr})`;

        characterAnalysis.push({
          index: globalOffset + i,
          label,
          char: ch,
          codePoint: cpStr,
          script,
          imitates,
          imitatesCodePoint: imitatesCp,
          suspicious,
          summaryEn,
          summaryBn
        });
      }
    }

    globalOffset += chars.length + 1; // +1 for dot
  }

  return {
    mixedScript: mixedScriptLabels.length > 0,
    mixedScriptLabels,
    characterAnalysis
  };
}
