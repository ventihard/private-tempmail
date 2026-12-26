// Original minimal helpers for a private receive-only domain inbox.
// No runtime dependencies. Everything here is bounded and defensive because
// incoming email is untrusted input.

export const LIMITS = {
  maxRawBytes: 2_000_000,
  maxStoredTextChars: 200_000,
  maxHtmlChars: 300_000,
  maxParts: 100,
  maxDepth: 8,
  maxHeaderChars: 32_768,
  maxAttachments: 50,
};

const PREFIX_RE = /^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/;
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

// Nama sistem dan nama yang mudah dipakai menyamar sebagai pengelola domain
// tidak boleh menjadi alias pribadi. Alamat utama bawaan "utama" tetap boleh.
export const RESERVED_PREFIXES = new Set([
  "abuse", "admin", "administrator", "billing", "cloudflare", "dmarc",
  "hostmaster", "inbox", "info", "mail", "mailer-daemon", "noreply",
  "no-reply", "postmaster", "root", "security", "support", "sysadmin",
  "webmaster", "www", "_dmarc",
]);

export function isReservedPrefix(value) {
  const prefix = normalizePrefix(value);
  return Boolean(prefix && (RESERVED_PREFIXES.has(prefix) || prefix.startsWith("_")));
}

export function sanitizeDisplayText(value, maxChars = 500) {
  return String(value ?? "")
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, "")
    .slice(0, maxChars);
}

export function normalizeDomain(value) {
  const domain = String(value || "").trim().toLowerCase().replace(/\.$/, "");
  return DOMAIN_RE.test(domain) ? domain : "";
}

export function normalizePrefix(value) {
  const prefix = String(value || "").trim().toLowerCase();
  if (!PREFIX_RE.test(prefix)) return "";
  if (prefix.includes("..")) return "";
  return prefix;
}

export function parseAddress(value) {
  const raw = String(value || "").trim().toLowerCase();
  const match = raw.match(/<([^<>]+)>/);
  const address = (match ? match[1] : raw).trim();
  const at = address.lastIndexOf("@");
  if (at < 1) return null;
  const prefix = normalizePrefix(address.slice(0, at));
  const domain = normalizeDomain(address.slice(at + 1));
  if (!prefix || !domain) return null;
  return { prefix, domain, address: `${prefix}@${domain}` };
}

// acceptMode: "catchall" accepts any valid prefix on the configured domain.
// "allowlist" accepts only the main address, config allowlist, or claimed
// aliases. In subdomain literal routing mode Cloudflare only delivers
// addresses that already have a literal routing rule, so allowlist semantics
// are forced regardless of acceptMode. A retired prefix is always rejected,
// including in catch all mode and even if it is also the main address.
export function isAllowedRecipient({ recipient, mailDomain, acceptMode, routingMode, mainAddress, configAllowlist, registeredPrefixes, retiredPrefixes }) {
  const parsed = parseAddress(recipient);
  const domain = normalizeDomain(mailDomain);
  if (!parsed || !domain || parsed.domain !== domain) return false;
  if (isReservedPrefix(parsed.prefix)) return false;
  const retired = new Set([...(retiredPrefixes || [])].map((p) => normalizePrefix(p)).filter(Boolean));
  if (retired.has(parsed.prefix)) return false;
  const main = parseAddress(mainAddress || "");
  if (main && parsed.address === main.address) return true;
  const allow = new Set(
    String(configAllowlist || "")
      .split(",")
      .map((item) => parseAddress(item)?.address)
      .filter(Boolean),
  );
  if (allow.has(parsed.address)) return true;
  const registered = new Set([...(registeredPrefixes || [])].map((p) => normalizePrefix(p)).filter(Boolean));
  if (registered.has(parsed.prefix)) return true;
  if (routingMode === "subdomain_literal") return false;
  return acceptMode !== "allowlist";
}

export function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function htmlToText(html) {
  let text = String(html || "").slice(0, LIMITS.maxHtmlChars);
  text = text.replace(/<!--[\s\S]*?-->/g, " ");
  text = text.replace(/<(script|style|head|title|noscript|svg|iframe|object|form|button|select|textarea)[\s\S]*?<\/\1\s*>/gi, " ");
  text = text.replace(/<br\s*\/?>/gi, "\n");
  text = text.replace(/<\/(p|div|tr|li|h[1-6]|table|section|article|header|footer)\s*>/gi, "\n");
  text = text.replace(/<li[^>]*>/gi, "- ");
  text = text.replace(/<[^>]+>/g, " ");
  text = decodeHtmlEntities(text);
  return text
    .split("\n")
    .map((line) => line.replace(/[ \t ]+/g, " ").trim())
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

export function decodeHtmlEntities(text) {
  const named = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", copy: "©", reg: "®", hellip: "…", mdash: "—", ndash: "–" };
  return String(text).replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z]+);/g, (whole, body) => {
    if (body.startsWith("#x") || body.startsWith("#X")) {
      const code = parseInt(body.slice(2), 16);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : whole;
    }
    if (body.startsWith("#")) {
      const code = parseInt(body.slice(1), 10);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : whole;
    }
    return named[body.toLowerCase()] ?? whole;
  });
}

const OTP_KEYWORDS = /(otp|kode|code|verifikasi|verification|verify|pin|one[ -]?time|masuk|login|konfirmasi|confirm|keamanan|security|akses|access)/i;

// Conservative OTP extraction. A candidate must sit near a keyword, or be a
// standalone 6 digit line. Years, prices, and long numbers are rejected.
export function extractOtp(text) {
  const source = String(text || "").slice(0, 50_000);
  if (!source) return "";
  const candidates = [];
  const patterns = [
    /\b(\d{3})[ -](\d{3})\b/g,
    /\b(\d{4})[ -](\d{4})\b/g,
    /\b(\d{4,8})\b/g,
    /\b([A-Z0-9]{6,8})\b/g,
  ];
  for (const pattern of patterns) {
    for (const match of source.matchAll(pattern)) {
      const raw = match[0];
      const value = (match[2] ? match[1] + match[2] : match[1]).toUpperCase();
      const index = match.index ?? 0;
      const windowText = source.slice(Math.max(0, index - 90), index + raw.length + 90);
      const nearKeyword = OTP_KEYWORDS.test(windowText);
      const lineStart = source.lastIndexOf("\n", index - 1) + 1;
      const lineEnd = source.indexOf("\n", index);
      const line = source.slice(lineStart, lineEnd === -1 ? source.length : lineEnd).trim();
      const standalone = line === raw && /^\d{6}$/.test(value);
      if (!nearKeyword && !standalone) continue;
      if (/^\d{4}$/.test(value)) {
        const num = Number(value);
        if (num >= 1900 && num <= 2099 && !/(otp|kode|code|pin)/i.test(windowText)) continue;
      }
      if (/^[A-Z]+$/.test(value)) continue;
      if (/^\d+$/.test(value) && /^(\d)\1+$/.test(value)) continue;
      let score = nearKeyword ? 10 : 1;
      if (value.length === 6) score += 5;
      if (standalone) score += 4;
      if (/(otp|kode|code)/i.test(windowText)) score += 5;
      candidates.push({ value, score, index });
    }
  }
  candidates.sort((a, b) => b.score - a.score || a.index - b.index);
  return candidates[0]?.value || "";
}

// ---------- bytes and encoding helpers ----------

export function bytesToLatin1(bytes) {
  let out = "";
  const chunk = 8192;
  for (let i = 0; i < bytes.length; i += chunk) {
    out += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return out;
}

export function latin1ToBytes(text) {
  const bytes = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i += 1) bytes[i] = text.charCodeAt(i) & 0xff;
  return bytes;
}

export function decodeCharset(bytes, charset) {
  const label = String(charset || "utf-8").trim().toLowerCase().replace(/^"|"$/g, "") || "utf-8";
  const aliases = { utf8: "utf-8", "iso-8859-1": "windows-1252", latin1: "windows-1252", ascii: "windows-1252", "us-ascii": "windows-1252" };
  try {
    return new TextDecoder(aliases[label] || label, { fatal: false }).decode(bytes);
  } catch {
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  }
}

export function decodeBase64ToBytes(text) {
  const clean = String(text || "").replace(/[^A-Za-z0-9+/=]/g, "");
  if (!clean) return new Uint8Array();
  try {
    const binary = atob(clean);
    return latin1ToBytes(binary);
  } catch {
    return new Uint8Array();
  }
}

export function decodeQuotedPrintableToBytes(text) {
  const input = String(text || "").replace(/=\r?\n/g, "");
  const bytes = [];
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (ch === "=" && /^[0-9A-Fa-f]{2}$/.test(input.slice(i + 1, i + 3))) {
      bytes.push(parseInt(input.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(ch.charCodeAt(0) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

export function decodeEncodedWords(value) {
  return String(value || "").slice(0, 2_000).replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, (whole, charset, encoding, data) => {
    try {
      const bytes = encoding.toLowerCase() === "b"
        ? decodeBase64ToBytes(data)
        : decodeQuotedPrintableToBytes(data.replaceAll("_", " "));
      return decodeCharset(bytes, charset);
    } catch {
      return whole;
    }
  }).replace(/\?=\s+=\?/g, "?==?");
}

// ---------- MIME parsing ----------

function splitHeadersBody(raw) {
  const match = raw.match(/\r\n\r\n|\n\n|\r\r/);
  if (!match) return { headerText: raw.slice(0, LIMITS.maxHeaderChars), body: "" };
  const index = match.index;
  return {
    headerText: raw.slice(0, Math.min(index, LIMITS.maxHeaderChars)),
    body: raw.slice(index + match[0].length),
  };
}

function parseHeaders(headerText) {
  const headers = new Map();
  const unfolded = String(headerText || "").replace(/\r?\n[ \t]+/g, " ");
  for (const line of unfolded.split(/\r?\n/)) {
    const colon = line.indexOf(":");
    if (colon < 1) continue;
    const name = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (!headers.has(name)) headers.set(name, value);
  }
  return headers;
}

function parseContentType(value) {
  const raw = String(value || "text/plain").slice(0, 2_000);
  const [typePart, ...rest] = raw.split(";");
  const params = {};
  for (const part of rest) {
    const eq = part.indexOf("=");
    if (eq < 1) continue;
    const key = part.slice(0, eq).trim().toLowerCase();
    let val = part.slice(eq + 1).trim();
    if (val.startsWith('"') && val.endsWith('"')) val = val.slice(1, -1);
    params[key] = val;
  }
  // RFC 2231 continuation, simplified: filename*0, filename*1
  for (const key of Object.keys(params)) {
    const m = key.match(/^(.*)\*(\d+)\*?$/);
    if (m) {
      params[m[1]] = (params[m[1]] || "") + params[key];
      delete params[key];
    }
  }
  if (params["filename*"]) {
    const decoded = params["filename*"].replace(/^[^']*'[^']*'/, "");
    try { params.filename = decodeURIComponent(decoded); } catch { params.filename = decoded; }
    delete params["filename*"];
  }
  if (params["name*"]) {
    const decoded = params["name*"].replace(/^[^']*'[^']*'/, "");
    try { params.name = decodeURIComponent(decoded); } catch { params.name = decoded; }
    delete params["name*"];
  }
  return { type: typePart.trim().toLowerCase() || "text/plain", params };
}

function decodeBodyBytes(bodyLatin1, transferEncoding) {
  const encoding = String(transferEncoding || "").trim().toLowerCase();
  if (encoding === "base64") return decodeBase64ToBytes(bodyLatin1);
  if (encoding === "quoted-printable") return decodeQuotedPrintableToBytes(bodyLatin1);
  return latin1ToBytes(bodyLatin1);
}

function walkPart(raw, depth, state) {
  if (depth > LIMITS.maxDepth || state.parts >= LIMITS.maxParts) return;
  state.parts += 1;
  const { headerText, body } = splitHeadersBody(raw);
  const headers = parseHeaders(headerText);
  const { type, params } = parseContentType(headers.get("content-type"));
  const disposition = String(headers.get("content-disposition") || "").toLowerCase();
  const filename = sanitizeDisplayText(decodeEncodedWords(params.filename || params.name || ""), 255);
  const isAttachment = disposition.startsWith("attachment") || (filename && !type.startsWith("text/") && !type.startsWith("multipart/"));
  const addAttachment = (item) => {
    if (state.attachments.length < LIMITS.maxAttachments) {
      state.attachments.push({ ...item, contentType: sanitizeDisplayText(item.contentType, 100) });
    }
  };

  if (type.startsWith("multipart/") && params.boundary) {
    const boundary = String(params.boundary).slice(0, 70);
    // Boundary sangat pendek bisa membuat jutaan potongan bila memakai split.
    // Pindai berurutan dan berhenti pada batas jumlah part.
    if (boundary.length < 4) return;
    const marker = `--${boundary}`;
    let cursor = body.indexOf(marker);
    while (cursor !== -1 && state.parts < LIMITS.maxParts) {
      const segmentStart = cursor + marker.length;
      if (body.startsWith("--", segmentStart)) break;
      const next = body.indexOf(marker, segmentStart);
      const segment = body.slice(segmentStart, next === -1 ? body.length : next);
      const cleaned = segment.replace(/^\r?\n/, "").replace(/\r?\n$/, "");
      if (cleaned.trim()) walkPart(cleaned, depth + 1, state);
      if (next === -1) break;
      cursor = next;
    }
    return;
  }

  if (type === "message/rfc822") {
    walkPart(body, depth + 1, state);
    return;
  }

  const bytes = decodeBodyBytes(body, headers.get("content-transfer-encoding"));

  if (isAttachment || (!type.startsWith("text/") && type !== "application/octet-stream" ? filename : false)) {
    addAttachment({
      filename: filename || "lampiran-tanpa-nama",
      contentType: type,
      size: bytes.length,
    });
    return;
  }
  if (type === "application/octet-stream" && filename) {
    addAttachment({ filename, contentType: type, size: bytes.length });
    return;
  }
  if (type === "text/plain" || (type.startsWith("text/") && type !== "text/html")) {
    const remaining = LIMITS.maxStoredTextChars - state.textChars;
    if (remaining > 0) {
      const decoded = decodeCharset(bytes, params.charset).slice(0, remaining);
      state.textParts.push(decoded);
      state.textChars += decoded.length;
    }
  } else if (type === "text/html") {
    const remaining = LIMITS.maxHtmlChars - state.htmlChars;
    if (remaining > 0) {
      const decoded = decodeCharset(bytes, params.charset).slice(0, remaining);
      state.htmlParts.push(decoded);
      state.htmlChars += decoded.length;
    }
  } else if (filename) {
    addAttachment({ filename, contentType: type, size: bytes.length });
  }
}

// Cloudflare menambahkan Authentication-Results sebagai header pertama.
// Header buatan pengirim sesudahnya tidak boleh dipercaya. Hasil ini hanya
// label peringatan di inbox, bukan bukti mutlak isi email aman.
export function parseAuthenticationResults(value) {
  const raw = String(value || "").slice(0, 2_000).trim();
  const match = raw.match(/^mx\.cloudflare\.net\s*;(.*)$/i);
  if (!match) return { status: "unknown", spf: "", dkim: "", dmarc: "" };
  const results = { spf: [], dkim: [], dmarc: [] };
  for (const part of match[1].split(";")) {
    const item = part.trim().match(/^(spf|dkim|dmarc)\s*=\s*([a-z]+)/i);
    if (item) results[item[1].toLowerCase()].push(item[2].toLowerCase());
  }
  const first = (name) => results[name][0] || "";
  let status = "unknown";
  if (first("dmarc") === "pass") status = "verified";
  else if (first("dmarc") === "fail" || results.spf.includes("fail") || results.dkim.includes("fail")) status = "warning";
  else if (results.spf.includes("pass") || results.dkim.includes("pass")) status = "partial";
  return { status, spf: first("spf"), dkim: first("dkim"), dmarc: first("dmarc") };
}

export function parseMime(input) {
  const bytes = input instanceof Uint8Array ? input : new TextEncoder().encode(String(input || ""));
  const bounded = bytes.subarray(0, LIMITS.maxRawBytes);
  const raw = bytesToLatin1(bounded);
  const { headerText } = splitHeadersBody(raw);
  const headers = parseHeaders(headerText);
  const state = { parts: 0, textParts: [], htmlParts: [], attachments: [], textChars: 0, htmlChars: 0 };
  walkPart(raw, 0, state);

  let text = state.textParts.join("\n\n").trim();
  if (!text && state.htmlParts.length) {
    text = state.htmlParts.map((html) => htmlToText(html)).filter(Boolean).join("\n\n").trim();
  }
  text = text.replace(/\r\n/g, "\n").slice(0, LIMITS.maxStoredTextChars);

  const authentication = parseAuthenticationResults(headers.get("authentication-results") || "");
  return {
    subject: sanitizeDisplayText(decodeEncodedWords(headers.get("subject") || "(tanpa subjek)"), 500),
    fromHeader: sanitizeDisplayText(decodeEncodedWords(headers.get("from") || ""), 500),
    dateHeader: sanitizeDisplayText(headers.get("date") || "", 200),
    messageId: sanitizeDisplayText(headers.get("message-id") || "", 500),
    authentication,
    authStatus: authentication.status,
    text: sanitizeDisplayText(text, LIMITS.maxStoredTextChars),
    attachments: state.attachments.slice(0, LIMITS.maxAttachments),
    truncated: bytes.length > LIMITS.maxRawBytes,
  };
}

// ---------- crypto: password hash and signed session ----------

export function base64UrlEncode(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 8192) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function base64UrlDecode(text) {
  const raw = String(text || "");
  if (!raw || raw.length > 2_000 || !/^[A-Za-z0-9_-]+$/.test(raw)) throw new Error("invalid_base64url");
  const clean = raw.replaceAll("-", "+").replaceAll("_", "/");
  const padded = clean + "=".repeat((4 - (clean.length % 4)) % 4);
  return latin1ToBytes(atob(padded));
}

export function timingSafeEqual(a, b) {
  const left = a instanceof Uint8Array ? a : new TextEncoder().encode(String(a));
  const right = b instanceof Uint8Array ? b : new TextEncoder().encode(String(b));
  let diff = left.length ^ right.length;
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i += 1) {
    diff |= (left[i] || 0) ^ (right[i] || 0);
  }
  return diff === 0;
}

const WORKERS_PBKDF2_MAX_ITERATIONS = 100_000;
export const PASSWORD_HASH_ITERATIONS = 600_000;

async function pbkdf2Once(passwordBytes, salt, iterations) {
  const key = await crypto.subtle.importKey("raw", passwordBytes, "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    key,
    256,
  );
  return new Uint8Array(bits);
}

// Runtime Cloudflare menolak satu panggilan PBKDF2 di atas 100.000 iterasi.
// Rantai beberapa panggilan membuat total kerja tetap 600.000 iterasi tanpa
// melewati batas per panggilan. Hasil tahap sebelumnya menjadi masukan tahap
// berikutnya dengan salt yang sama.
async function pbkdf2(password, salt, iterations) {
  let material = new TextEncoder().encode(String(password));
  let remaining = iterations;
  while (remaining > 0) {
    const chunk = Math.min(WORKERS_PBKDF2_MAX_ITERATIONS, remaining);
    material = await pbkdf2Once(material, salt, chunk);
    remaining -= chunk;
  }
  return material;
}

export async function hashPassword(password, iterations = PASSWORD_HASH_ITERATIONS) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await pbkdf2(String(password), salt, iterations);
  return `pbkdf2-sha256$${iterations}$${base64UrlEncode(salt)}$${base64UrlEncode(hash)}`;
}

export async function verifyPassword(password, stored) {
  try {
    const [scheme, iterationsText, saltText, hashText] = String(stored || "").split("$");
    if (scheme !== "pbkdf2-sha256") return false;
    const iterations = Number(iterationsText);
    if (!Number.isInteger(iterations) || iterations < 100_000 || iterations > 1_200_000) return false;
    const salt = base64UrlDecode(saltText);
    const expected = base64UrlDecode(hashText);
    if (salt.length < 16 || expected.length !== 32) return false;
    const actual = await pbkdf2(String(password), salt, iterations);
    return timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

async function hmac(secret, data) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(String(secret)),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(String(data)));
  return new Uint8Array(signature);
}

export async function createSession(secret, ttlSeconds = 12 * 60 * 60, nowSeconds = Math.floor(Date.now() / 1000)) {
  const payload = {
    iat: nowSeconds,
    exp: nowSeconds + ttlSeconds,
    nonce: base64UrlEncode(crypto.getRandomValues(new Uint8Array(12))),
  };
  const body = base64UrlEncode(new TextEncoder().encode(JSON.stringify(payload)));
  const signature = base64UrlEncode(await hmac(secret, body));
  return `${body}.${signature}`;
}

export async function verifySession(secret, token, nowSeconds = Math.floor(Date.now() / 1000)) {
  try {
    const [body, signature, extra] = String(token || "").split(".");
    if (!body || !signature || extra) return null;
    const expected = await hmac(secret, body);
    if (!timingSafeEqual(base64UrlDecode(signature), expected)) return null;
    const payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(body)));
    if (!payload || typeof payload.exp !== "number" || payload.exp <= nowSeconds) return null;
    if (typeof payload.iat !== "number" || payload.iat > nowSeconds + 300) return null;
    if (payload.exp - payload.iat > 24 * 60 * 60 || payload.iat < nowSeconds - 24 * 60 * 60) return null;
    if (typeof payload.nonce !== "string" || payload.nonce.length < 16 || payload.nonce.length > 64) return null;
    return payload;
  } catch {
    return null;
  }
}

export async function csrfToken(secret, sessionToken) {
  return base64UrlEncode(await hmac(secret, `csrf:${sessionToken}`));
}

export async function sha256Base64Url(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(value)));
  return base64UrlEncode(new Uint8Array(digest));
}

export async function hashForRateLimit(secret, value) {
  return base64UrlEncode(await hmac(secret, `rate:${value}`));
}

// A retired alias must never be handed out again. Only pool rows still marked
// available can be claimed.
export function nextAvailableAlias(aliases) {
  return (aliases || []).find((alias) => alias && alias.status === "available" && normalizePrefix(alias.prefix)) || null;
}

export function randomPrefix(words = ["kotak", "surat", "toko", "kerja", "daftar", "promo", "ujian", "tiket", "belanja", "akun"]) {
  const word = words[crypto.getRandomValues(new Uint8Array(1))[0] % words.length];
  const suffix = base64UrlEncode(crypto.getRandomValues(new Uint8Array(4))).toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 6);
  return normalizePrefix(`${word}.${suffix}`) || `kotak.${suffix}`;
}
