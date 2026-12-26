import {
  LIMITS,
  csrfToken,
  createSession,
  escapeHtml,
  extractOtp,
  hashForRateLimit,
  hashPassword,
  isAllowedRecipient,
  isReservedPrefix,
  normalizeDomain,
  normalizePrefix,
  parseAddress,
  parseMime,
  sanitizeDisplayText,
  sha256Base64Url,
  timingSafeEqual,
  verifyPassword,
  verifySession,
} from "./lib.js";

const SESSION_COOKIE = "__Host-inbox_session";
const SESSION_TTL_SECONDS = 12 * 60 * 60;
const LOGIN_WINDOW_SECONDS = 15 * 60;
const LOGIN_MAX_FAILURES = 5;
const LOGIN_GLOBAL_MAX_FAILURES = 60;
const SETUP_WINDOW_SECONDS = 15 * 60;
const SETUP_MAX_FAILURES = 5;
const SETUP_GLOBAL_MAX_FAILURES = 20;
const SETUP_PASSWORD_SETTING = "inbox_password_hash";
const SETUP_WEAK_WORDS = ["password", "cloudflare", "inbox", "tempmail", "123456", "qwerty"];
const MAX_STORED_EMAILS = 5_000;
const MAX_EMAILS_PER_HOUR = 300;
const MAX_EMAILS_PER_RECIPIENT_HOUR = 60;
const MAX_EMAILS_PER_SENDER_HOUR = 60;

function config(env) {
  return {
    mailDomain: normalizeDomain(env.MAIL_DOMAIN || ""),
    mainAddress: String(env.MAIN_ADDRESS || "").trim().toLowerCase(),
    // Salah ketik konfigurasi harus menutup akses, bukan membuka catch all.
    acceptMode: String(env.ACCEPT_MODE || "allowlist").toLowerCase() === "catchall" ? "catchall" : "allowlist",
    routingMode: String(env.ROUTING_MODE || "root_catchall").toLowerCase() === "root_catchall"
      ? "root_catchall"
      : "subdomain_literal",
    configAllowlist: String(env.ALLOWED_ADDRESSES || ""),
    retentionDays: clampInt(env.RETENTION_DAYS, 30, 1, 90),
    maxRawBytes: clampInt(env.MAX_RAW_BYTES, LIMITS.maxRawBytes, 10_000, LIMITS.maxRawBytes),
  };
}

function clampInt(value, fallback, min, max) {
  const number = Number(value);
  if (!Number.isFinite(number)) return fallback;
  return Math.min(max, Math.max(min, Math.floor(number)));
}

function securityHeaders(nonce) {
  return {
    "Content-Security-Policy": [
      "default-src 'none'",
      `script-src 'nonce-${nonce}'`,
      `style-src 'nonce-${nonce}'`,
      "connect-src 'self'",
      "img-src data:",
      "object-src 'none'",
      "worker-src 'none'",
      "manifest-src 'none'",
      "base-uri 'none'",
      "form-action 'self'",
      "frame-ancestors 'none'",
    ].join("; "),
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
  };
}

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
      "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "Cross-Origin-Resource-Policy": "same-origin",
      ...extraHeaders,
    },
  });
}

function parseCookies(request) {
  const header = request.headers.get("cookie") || "";
  const cookies = {};
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 1) continue;
    cookies[part.slice(0, eq).trim()] = part.slice(eq + 1).trim();
  }
  return cookies;
}

function sessionCookie(value, maxAge) {
  return `${SESSION_COOKIE}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Strict`;
}

async function requireAuth(request, env) {
  if (!env.SESSION_SECRET || String(env.SESSION_SECRET).length < 43) return null;
  const token = parseCookies(request)[SESSION_COOKIE] || "";
  if (!token || token.length > 1_000) return null;
  const payload = await verifySession(env.SESSION_SECRET, token);
  if (!payload) return null;
  const tokenHash = await sha256Base64Url(token);
  const row = await env.DB.prepare(
    "SELECT token_hash FROM sessions WHERE token_hash = ? AND expires_at > ?",
  ).bind(tokenHash, Math.floor(Date.now() / 1000)).first();
  if (!row) return null;
  return { token, tokenHash, payload, csrf: await csrfToken(env.SESSION_SECRET, token) };
}

function sameOrigin(request) {
  const origin = request.headers.get("origin");
  if (!origin) return true;
  try {
    return new URL(origin).origin === new URL(request.url).origin;
  } catch {
    return false;
  }
}

async function checkCsrf(request, auth) {
  const supplied = request.headers.get("x-csrf-token") || "";
  return timingSafeEqual(supplied, auth.csrf);
}

async function readJson(request) {
  const contentType = String(request.headers.get("content-type") || "").toLowerCase();
  if (!contentType.startsWith("application/json")) throw new Error("invalid_content_type");
  const length = Number(request.headers.get("content-length") || 0);
  if (!Number.isFinite(length) || length < 0 || length > 20_000) throw new Error("body_too_large");
  const text = await request.text();
  if (new TextEncoder().encode(text).length > 20_000) throw new Error("body_too_large");
  const parsed = text ? JSON.parse(text) : {};
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("invalid_json");
  return parsed;
}

function clientIp(request) {
  // Header forwarded bisa dipalsukan di luar Cloudflare. Di Worker ini hanya
  // alamat yang ditetapkan Cloudflare yang dipercaya.
  return request.headers.get("cf-connecting-ip") || "unknown";
}

function hasValidSessionSecret(env) {
  return Boolean(env.SESSION_SECRET && String(env.SESSION_SECRET).length >= 43);
}

function envPasswordHash(env) {
  const value = typeof env.INBOX_PASSWORD_HASH === "string" ? env.INBOX_PASSWORD_HASH.trim() : "";
  return value || "";
}

async function settingsPasswordHash(env) {
  const row = await env.DB.prepare(
    "SELECT value FROM settings WHERE key = ?",
  ).bind(SETUP_PASSWORD_SETTING).first();
  const value = typeof row?.value === "string" ? row.value.trim() : "";
  return value || "";
}

async function resolvedPasswordHash(env) {
  // Hash dari environment selalu menang. Hash D1 hanya dipakai bila jalur
  // setup web dipilih dan INBOX_PASSWORD_HASH memang tidak dipasang.
  return envPasswordHash(env) || settingsPasswordHash(env);
}

function setupCodeHash(env) {
  const value = typeof env.SETUP_CODE_HASH === "string" ? env.SETUP_CODE_HASH.trim() : "";
  return /^[A-Za-z0-9_-]{43}$/.test(value) ? value : "";
}

async function setupStatus(env) {
  const setupRequired = !envPasswordHash(env)
    && !(await settingsPasswordHash(env))
    && Boolean(setupCodeHash(env));
  return json({ setupRequired });
}

async function setup(request, env) {
  if (!sameOrigin(request)) return json({ error: "Permintaan tidak valid." }, 403);
  if (!hasValidSessionSecret(env)) {
    return json({ error: "Inbox belum siap. Secret belum dipasang." }, 503);
  }
  let body;
  try {
    body = await readJson(request);
  } catch {
    return json({ error: "Permintaan tidak valid." }, 400);
  }

  const now = Math.floor(Date.now() / 1000);
  const ipHash = await hashForRateLimit(env.SESSION_SECRET, clientIp(request));
  const windowStart = now - SETUP_WINDOW_SECONDS;
  const counts = await env.DB.prepare(
    `SELECT
       SUM(CASE WHEN ip_hash = ? AND success != 1 AND created_at >= ? THEN 1 ELSE 0 END) AS setup_ip_failures,
       SUM(CASE WHEN success != 1 AND created_at >= ? THEN 1 ELSE 0 END) AS setup_global_failures
     FROM setup_attempts`,
  ).bind(ipHash, windowStart, windowStart).first();
  if (
    (counts?.setup_ip_failures || 0) >= SETUP_MAX_FAILURES
    || (counts?.setup_global_failures || 0) >= SETUP_GLOBAL_MAX_FAILURES
  ) {
    return json({ error: "Terlalu banyak percobaan setup. Tunggu 15 menit." }, 429, { "Retry-After": "900" });
  }

  // Catat percobaan sebelum kode setup diverifikasi. Reservasi bernilai -1
  // ikut terhitung sebagai kegagalan sampai hasil akhirnya diketahui.
  const reservation = await env.DB.prepare(
    "INSERT INTO setup_attempts (ip_hash, success, created_at) VALUES (?, -1, ?)",
  ).bind(ipHash, now).run();
  const attemptId = reservation?.meta?.last_row_id;
  const finishAttempt = async (success) => {
    if (!attemptId) return;
    await env.DB.prepare("UPDATE setup_attempts SET success = ? WHERE id = ?")
      .bind(success ? 1 : 0, attemptId).run();
  };

  if (envPasswordHash(env) || await settingsPasswordHash(env)) {
    await finishAttempt(false);
    return json({ error: "Password inbox sudah dibuat. Setup pertama sudah selesai." }, 409);
  }

  const expectedCodeHash = setupCodeHash(env);
  if (!expectedCodeHash) {
    await finishAttempt(false);
    return json({ error: "Setup pertama belum siap. Kode setup belum dipasang." }, 503);
  }

  const setupCode = typeof body.setupCode === "string" ? body.setupCode : "";
  const password = typeof body.password === "string" ? body.password : "";
  const passwordConfirmation = typeof body.passwordConfirmation === "string" ? body.passwordConfirmation : "";
  if (!setupCode || setupCode.length > 256) {
    await finishAttempt(false);
    return json({ error: "Kode setup tidak valid." }, 401);
  }

  const suppliedCodeHash = await sha256Base64Url(setupCode);
  if (!timingSafeEqual(suppliedCodeHash, expectedCodeHash)) {
    await finishAttempt(false);
    return json({ error: "Kode setup tidak valid." }, 401);
  }

  if (
    password.length < 10
    || password.length > 256
    || new Set(password).size < 8
    || SETUP_WEAK_WORDS.some((word) => password.toLowerCase().includes(word))
  ) {
    await finishAttempt(false);
    return json({
      error: "Password belum cukup kuat. Pakai password unik 10 sampai 256 karakter, minimal 8 karakter berbeda, dan jangan memakai nama domain, nama layanan, atau pola umum.",
    }, 400);
  }
  if (password !== passwordConfirmation) {
    await finishAttempt(false);
    return json({ error: "Password dan ulangannya tidak sama." }, 400);
  }

  const passwordHash = await hashPassword(password);
  const inserted = await env.DB.prepare(
    "INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)",
  ).bind(SETUP_PASSWORD_SETTING, passwordHash, now).run();
  if ((inserted?.meta?.changes || 0) !== 1) {
    await finishAttempt(false);
    return json({ error: "Password inbox sudah dibuat. Setup pertama sudah selesai." }, 409);
  }

  await finishAttempt(true);
  return json({ ok: true });
}

async function login(request, env) {
  if (!sameOrigin(request)) return json({ error: "Permintaan tidak valid." }, 403);
  if (!hasValidSessionSecret(env)) {
    return json({ error: "Inbox belum siap. Secret belum dipasang." }, 503);
  }
  const passwordHash = await resolvedPasswordHash(env);
  if (!passwordHash) {
    return json({ error: "Inbox belum siap. Password pertama belum dibuat." }, 503);
  }
  let body;
  try {
    body = await readJson(request);
  } catch {
    return json({ error: "Permintaan tidak valid." }, 400);
  }
  const password = typeof body.password === "string" ? body.password : "";
  if (!password || password.length > 256) return json({ error: "Password salah." }, 401);

  const now = Math.floor(Date.now() / 1000);
  const ipHash = await hashForRateLimit(env.SESSION_SECRET, clientIp(request));
  const windowStart = now - LOGIN_WINDOW_SECONDS;
  const counts = await env.DB.prepare(
    `SELECT
       SUM(CASE WHEN ip_hash = ? AND success != 1 AND created_at >= ? AND created_at > COALESCE(
         (SELECT MAX(created_at) FROM login_attempts WHERE ip_hash = ? AND success = 1), 0
       ) THEN 1 ELSE 0 END) AS ip_failures,
       SUM(CASE WHEN success != 1 AND created_at >= ? THEN 1 ELSE 0 END) AS global_failures
     FROM login_attempts`,
  ).bind(ipHash, windowStart, ipHash, windowStart).first();
  if ((counts?.ip_failures || 0) >= LOGIN_MAX_FAILURES || (counts?.global_failures || 0) >= LOGIN_GLOBAL_MAX_FAILURES) {
    return json({ error: "Terlalu banyak percobaan gagal. Tunggu 15 menit." }, 429, { "Retry-After": "900" });
  }

  // Catat percobaan sebelum verifikasi password. Permintaan bersamaan ikut
  // terhitung, jadi batas tidak bisa dilewati dengan mengirim banyak sekaligus.
  const reservation = await env.DB.prepare(
    "INSERT INTO login_attempts (ip_hash, success, created_at) VALUES (?, -1, ?)",
  ).bind(ipHash, now).run();
  const attemptId = reservation?.meta?.last_row_id;
  const ok = await verifyPassword(password, passwordHash);
  if (attemptId) {
    await env.DB.prepare("UPDATE login_attempts SET success = ? WHERE id = ?")
      .bind(ok ? 1 : 0, attemptId).run();
  }

  if (!ok) return json({ error: "Password salah." }, 401);
  const token = await createSession(env.SESSION_SECRET, SESSION_TTL_SECONDS, now);
  const tokenHash = await sha256Base64Url(token);
  await env.DB.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(now).run();
  await env.DB.prepare(
    "INSERT INTO sessions (token_hash, created_at, expires_at) VALUES (?, ?, ?)",
  ).bind(tokenHash, now, now + SESSION_TTL_SECONDS).run();
  // Batasi sesi aktif. Sesi paling lama dicabut bila sudah terlalu banyak.
  await env.DB.prepare(
    `DELETE FROM sessions WHERE token_hash IN (
       SELECT token_hash FROM sessions ORDER BY created_at DESC LIMIT -1 OFFSET 10
     )`,
  ).run();
  return json({ ok: true }, 200, { "Set-Cookie": sessionCookie(token, SESSION_TTL_SECONDS) });
}

async function listEmails(request, env) {
  const url = new URL(request.url);
  const q = sanitizeDisplayText(String(url.searchParams.get("q") || "").trim(), 50);
  const prefix = normalizePrefix(url.searchParams.get("prefix") || "");
  const unreadOnly = url.searchParams.get("unread") === "1";
  const limit = clampInt(url.searchParams.get("limit"), 50, 1, 100);
  const offset = clampInt(url.searchParams.get("offset"), 0, 0, 5_000);

  const clauses = [];
  const binds = [];
  if (q) {
    clauses.push("(subject LIKE ? ESCAPE '\\' OR sender LIKE ? ESCAPE '\\' OR sender_header LIKE ? ESCAPE '\\' OR body_text LIKE ? ESCAPE '\\' OR recipient LIKE ? ESCAPE '\\')");
    const like = `%${q.replaceAll("\\", "\\\\").replaceAll("%", "\\%").replaceAll("_", "\\_")}%`;
    binds.push(like, like, like, like, like);
  }
  if (prefix) {
    clauses.push("recipient_prefix = ?");
    binds.push(prefix);
  }
  if (unreadOnly) clauses.push("is_read = 0");
  const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";

  const countRow = await env.DB.prepare(
    `SELECT COUNT(*) AS total FROM emails ${where}`,
  ).bind(...binds).first();
  const { results } = await env.DB.prepare(
    `SELECT id, recipient, recipient_prefix, sender, sender_header, subject, otp, auth_status, is_read, received_at,
            substr(body_text, 1, 220) AS preview
     FROM emails ${where}
     ORDER BY received_at DESC, id DESC
     LIMIT ? OFFSET ?`,
  ).bind(...binds, limit, offset).all();
  return json({ emails: results || [], total: countRow?.total || 0, limit, offset });
}

async function getEmail(env, id) {
  const row = await env.DB.prepare(
    `SELECT id, recipient, recipient_prefix, sender, sender_header, subject, body_text, otp, auth_status,
            attachments_json, is_read, received_at, raw_size, truncated
     FROM emails WHERE id = ?`,
  ).bind(id).first();
  if (!row) return json({ error: "Email tidak ditemukan." }, 404);
  let attachments = [];
  try { attachments = JSON.parse(row.attachments_json || "[]"); } catch { attachments = []; }
  return json({ email: { ...row, attachments, attachments_json: undefined } });
}

async function handleApi(request, env, url) {
  if (url.pathname === "/api/setup/status" && request.method === "GET") return setupStatus(env);
  if (url.pathname === "/api/setup" && request.method === "POST") return setup(request, env);
  if (url.pathname === "/api/login" && request.method === "POST") return login(request, env);

  const auth = await requireAuth(request, env);
  if (!auth) return json({ error: "Belum login." }, 401);

  if (request.method !== "GET" && (!sameOrigin(request) || !(await checkCsrf(request, auth)))) {
    return json({ error: "Token keamanan tidak valid. Muat ulang halaman." }, 403);
  }

  const cfg = config(env);

  if (url.pathname === "/api/logout" && request.method === "POST") {
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(auth.tokenHash).run();
    return json({ ok: true }, 200, { "Set-Cookie": sessionCookie("", 0) });
  }

  if (url.pathname === "/api/session" && request.method === "GET") {
    return json({
      mailDomain: cfg.mailDomain,
      mainAddress: cfg.mainAddress,
      acceptMode: cfg.acceptMode,
      routingMode: cfg.routingMode,
      retentionDays: cfg.retentionDays,
      csrf: auth.csrf,
    });
  }

  if (url.pathname === "/api/emails" && request.method === "GET") return listEmails(request, env);

  if (url.pathname === "/api/emails/bulk" && request.method === "POST") {
    let body = {};
    try { body = await readJson(request); } catch { return json({ error: "Permintaan tidak valid." }, 400); }
    const action = body.action;
    const ids = [...new Set(Array.isArray(body.ids) ? body.ids.map(Number) : [])]
      .filter((id) => Number.isSafeInteger(id) && id > 0);
    if (!["read", "delete"].includes(action) || !ids.length || ids.length > 100) {
      return json({ error: "Pilihan email tidak valid." }, 400);
    }
    const placeholders = ids.map(() => "?").join(",");
    const result = action === "delete"
      ? await env.DB.prepare(`DELETE FROM emails WHERE id IN (${placeholders})`).bind(...ids).run()
      : await env.DB.prepare(`UPDATE emails SET is_read = 1 WHERE id IN (${placeholders})`).bind(...ids).run();
    return json({ ok: true, changed: result?.meta?.changes ?? ids.length });
  }

  const emailMatch = url.pathname.match(/^\/api\/emails\/(\d+)$/);
  if (emailMatch && request.method === "GET") return getEmail(env, Number(emailMatch[1]));
  if (emailMatch && request.method === "DELETE") {
    await env.DB.prepare("DELETE FROM emails WHERE id = ?").bind(Number(emailMatch[1])).run();
    return json({ ok: true });
  }

  const readMatch = url.pathname.match(/^\/api\/emails\/(\d+)\/read$/);
  if (readMatch && request.method === "POST") {
    let body = {};
    try { body = await readJson(request); } catch { return json({ error: "Permintaan tidak valid." }, 400); }
    await env.DB.prepare("UPDATE emails SET is_read = ? WHERE id = ?")
      .bind(body.read === false ? 0 : 1, Number(readMatch[1])).run();
    return json({ ok: true });
  }

  if (url.pathname === "/api/addresses" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      `SELECT recipient_prefix AS prefix, COUNT(*) AS total,
              SUM(CASE WHEN is_read = 0 THEN 1 ELSE 0 END) AS unread
       FROM emails GROUP BY recipient_prefix ORDER BY MAX(received_at) DESC LIMIT 10000`,
    ).all();
    return json({ addresses: results || [] });
  }

  if (url.pathname === "/api/aliases" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      "SELECT prefix, label, status, created_at, claimed_at, retired_at FROM aliases ORDER BY status ASC, prefix ASC LIMIT 10000",
    ).all();
    return json({ aliases: results || [] });
  }

  if (url.pathname === "/api/aliases/claim" && request.method === "POST") {
    let body = {};
    try { body = await readJson(request); } catch { return json({ error: "Permintaan tidak valid." }, 400); }
    const label = sanitizeDisplayText(String(body.label || "").trim(), 80);
    const wanted = body.prefix ? normalizePrefix(body.prefix) : "";
    if (body.prefix && !wanted) return json({ error: "Alamat tidak valid." }, 400);
    if (wanted && isReservedPrefix(wanted)) return json({ error: "Alamat itu dicadangkan untuk sistem." }, 400);
    const now = Math.floor(Date.now() / 1000);
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const row = wanted
        ? await env.DB.prepare("SELECT prefix FROM aliases WHERE prefix = ? AND status = 'available'").bind(wanted).first()
        : await env.DB.prepare("SELECT prefix FROM aliases WHERE status = 'available' ORDER BY RANDOM() LIMIT 1").first();
      if (!row) return json({ error: wanted ? "Alamat itu tidak tersedia. Mungkin sudah dipakai atau sudah pensiun." : "Pool alamat habis. Buat pool baru saat pemasangan berikutnya." }, 409);
      const result = await env.DB.prepare(
        "UPDATE aliases SET status = 'claimed', label = ?, claimed_at = ? WHERE prefix = ? AND status = 'available'",
      ).bind(label, now, row.prefix).run();
      if ((result?.meta?.changes || 0) === 1) {
        return json({ ok: true, prefix: row.prefix, label, address: cfg.mailDomain ? `${row.prefix}@${cfg.mailDomain}` : row.prefix });
      }
      if (wanted) break;
    }
    return json({ error: "Alamat baru saja diambil. Coba lagi." }, 409);
  }

  const aliasAction = url.pathname.match(/^\/api\/aliases\/([a-z0-9._-]+)\/(label|retire)$/);
  if (aliasAction && request.method === "POST") {
    const prefix = normalizePrefix(decodeURIComponent(aliasAction[1]));
    if (!prefix) return json({ error: "Alamat tidak valid." }, 400);
    let body = {};
    try { body = await readJson(request); } catch { return json({ error: "Permintaan tidak valid." }, 400); }
    if (aliasAction[2] === "label") {
      const label = sanitizeDisplayText(String(body.label || "").trim(), 80);
      const result = await env.DB.prepare(
        "UPDATE aliases SET label = ? WHERE prefix = ? AND status = 'claimed'",
      ).bind(label, prefix).run();
      if ((result?.meta?.changes || 0) !== 1) return json({ error: "Alamat aktif tidak ditemukan." }, 404);
      return json({ ok: true, prefix, label });
    }
    const result = await env.DB.prepare(
      "UPDATE aliases SET status = 'retired', retired_at = ? WHERE prefix = ? AND status IN ('claimed', 'available')",
    ).bind(Math.floor(Date.now() / 1000), prefix).run();
    if ((result?.meta?.changes || 0) !== 1) return json({ error: "Alamat aktif atau tersedia tidak ditemukan." }, 404);
    return json({ ok: true, prefix, status: "retired" });
  }

  if (url.pathname === "/api/aliases" && request.method === "POST") {
    if (cfg.routingMode === "subdomain_literal") {
      return json({ error: "Di mode subdomain, alamat hanya bisa diambil dari pool yang sudah dibuatkan aturan literal." }, 400);
    }
    let body;
    try { body = await readJson(request); } catch { return json({ error: "Permintaan tidak valid." }, 400); }
    const prefix = normalizePrefix(body.prefix || "");
    const label = sanitizeDisplayText(String(body.label || "").trim(), 80);
    if (!prefix) return json({ error: "Nama depan alamat tidak valid. Pakai huruf kecil, angka, titik, garis bawah, atau tanda hubung." }, 400);
    if (isReservedPrefix(prefix)) return json({ error: "Nama depan itu dicadangkan untuk sistem dan tidak bisa dipakai." }, 400);
    const existing = await env.DB.prepare("SELECT status, label FROM aliases WHERE prefix = ?").bind(prefix).first();
    if (existing?.status === "retired") {
      return json({ error: "Alamat itu sudah pensiun dan tidak dipakai lagi." }, 409);
    }
    if (!existing) {
      const count = await env.DB.prepare("SELECT COUNT(*) AS total FROM aliases").first();
      if ((count?.total || 0) >= 10_000) return json({ error: "Batas pengaman 10000 alamat terdaftar tercapai." }, 400);
    }
    const now = Math.floor(Date.now() / 1000);
    const result = await env.DB.prepare(
      `INSERT INTO aliases (prefix, label, status, created_at, claimed_at) VALUES (?, ?, 'claimed', ?, ?)
       ON CONFLICT(prefix) DO UPDATE SET
         label = CASE WHEN excluded.label != '' THEN excluded.label ELSE aliases.label END,
         status = 'claimed',
         claimed_at = COALESCE(aliases.claimed_at, excluded.claimed_at)
       WHERE aliases.status != 'retired'`,
    ).bind(prefix, label, now, now).run();
    if ((result?.meta?.changes || 0) !== 1) {
      return json({ error: "Alamat itu sudah pensiun dan tidak dipakai lagi." }, 409);
    }
    return json({
      ok: true,
      prefix,
      label: label || existing?.label || "",
      status: "claimed",
      address: cfg.mailDomain ? `${prefix}@${cfg.mailDomain}` : prefix,
    });
  }

  const aliasMatch = url.pathname.match(/^\/api\/aliases\/([a-z0-9._-]+)$/);
  if (aliasMatch && request.method === "DELETE") {
    const prefix = normalizePrefix(decodeURIComponent(aliasMatch[1]));
    if (!prefix) return json({ error: "Alamat tidak valid." }, 400);
    const now = Math.floor(Date.now() / 1000);
    await env.DB.prepare(
      `INSERT INTO aliases (prefix, label, status, created_at, retired_at)
       VALUES (?, '', 'retired', ?, ?)
       ON CONFLICT(prefix) DO UPDATE SET status = 'retired',
         retired_at = COALESCE(aliases.retired_at, excluded.retired_at)`,
    ).bind(prefix, now, now).run();
    return json({ ok: true, prefix, status: "retired" });
  }

  return json({ error: "Tidak ditemukan." }, 404);
}

function pageHtml(nonce) {
  return `<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="referrer" content="no-referrer">
<title>Private Temp Mail</title>
<style nonce="${nonce}">
:root{color-scheme:light dark;--bg:#f4f6fa;--card:#fff;--surface:#f8fafc;--text:#17202a;--muted:#667085;--line:#dde3ec;--accent:#1463d8;--accent-soft:#e8f1fe;--danger:#b42318;--danger-soft:#fff1f0;--ok:#067647;--code-green:#087f5b;--code-blue:#1463d8;--code-soft:#e6f7ef;--shadow:0 10px 30px rgba(16,24,40,.07)}
@media(prefers-color-scheme:dark){:root{--bg:#0e1319;--card:#161e27;--surface:#1b2531;--text:#edf2f7;--muted:#a7b0bd;--line:#2b3542;--accent:#6aa6ff;--accent-soft:#1d3355;--danger:#ff8a80;--danger-soft:#3a2222;--ok:#5fd3a5;--code-green:#52d273;--code-blue:#6aa6ff;--code-soft:#143322;--shadow:0 12px 32px rgba(0,0,0,.24)}}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);background-image:linear-gradient(color-mix(in srgb,var(--code-blue) 4%,transparent) 1px,transparent 1px),linear-gradient(90deg,color-mix(in srgb,var(--code-green) 3%,transparent) 1px,transparent 1px);background-size:28px 28px;color:var(--text);font-size:15px}
main{max-width:1040px;margin:0 auto;padding:20px 14px 48px}h1{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:25px;letter-spacing:-.03em;margin:8px 0 4px;color:var(--code-blue)}h1::before{content:"> ";color:var(--code-green)}h2{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:17px;margin:0 0 10px;color:var(--text)}h2::before{content:"// ";color:var(--code-green)}h3{font-size:20px;line-height:1.3;margin:14px 0 6px;overflow-wrap:anywhere}
.muted{color:var(--muted);font-size:14px}.card{background:var(--card);border:1px solid var(--line);border-top:2px solid color-mix(in srgb,var(--code-green) 55%,var(--line));border-radius:16px;padding:16px;margin:14px 0;box-shadow:var(--shadow)}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.spaced{margin-top:8px}.warning{color:var(--danger);font-weight:650}.grow{flex:1 1 220px}
label{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;color:var(--code-green)}input,select,button{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13.5px;border-radius:10px;border:1px solid var(--line);padding:9px 11px;background:var(--card);color:var(--text)}
button{background:var(--accent);border-color:var(--accent);color:#fff;cursor:pointer;font-weight:600}button.secondary{background:transparent;color:var(--text)}button.danger{background:var(--danger-soft);border-color:var(--danger);color:var(--danger)}
button{transition:transform .16s ease,box-shadow .16s ease,background .16s ease,border-color .16s ease}button:hover:not(:disabled){filter:brightness(1.04);transform:translateY(-1px);box-shadow:0 6px 18px color-mix(in srgb,var(--code-blue) 22%,transparent)}button:active:not(:disabled){transform:translateY(0) scale(.98)}button:focus-visible,input:focus-visible,select:focus-visible,tr[tabindex]:focus-visible{outline:3px solid var(--accent-soft);outline-offset:2px}
button:disabled{opacity:.45;cursor:not-allowed}.hidden{display:none!important}.error{color:var(--danger);min-height:20px}.ok{color:var(--ok)}
.table-wrap{overflow-x:auto;border:1px solid color-mix(in srgb,var(--code-blue) 24%,var(--line));border-radius:16px;margin-top:12px;background:linear-gradient(145deg,color-mix(in srgb,var(--code-blue) 5%,var(--card)),var(--card) 42%,color-mix(in srgb,var(--code-green) 4%,var(--card)));box-shadow:inset 0 1px 0 color-mix(in srgb,#fff 8%,transparent),0 14px 34px rgba(0,0,0,.16)}
table{width:100%;border-collapse:collapse;font-size:13.5px;line-height:1.35}th{background:linear-gradient(90deg,color-mix(in srgb,var(--code-green) 10%,var(--surface)),color-mix(in srgb,var(--code-blue) 10%,var(--surface)));color:var(--code-green);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;letter-spacing:.04em;text-align:left;text-transform:none;padding:8px 10px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:9px 10px;border-bottom:1px solid color-mix(in srgb,var(--line) 72%,transparent);vertical-align:middle}tbody tr:last-child td{border-bottom:0}tbody tr{transition:background .18s ease,box-shadow .18s ease,filter .18s ease}.alias-table tbody tr:hover{background:linear-gradient(90deg,color-mix(in srgb,var(--code-green) 8%,transparent),color-mix(in srgb,var(--code-blue) 7%,transparent));box-shadow:inset 3px 0 0 var(--code-green)}
.email-row{cursor:pointer;outline:none}.email-row td:first-child{box-shadow:inset 3px 0 0 transparent;transition:box-shadow .18s ease}.email-row.unread{background:linear-gradient(90deg,color-mix(in srgb,var(--code-green) 9%,transparent),color-mix(in srgb,var(--code-blue) 8%,transparent) 58%,transparent)}.email-row.unread td:first-child{box-shadow:inset 3px 0 0 var(--code-green),inset 10px 0 18px color-mix(in srgb,var(--code-green) 12%,transparent)}
.email-row:hover,.email-row:focus-visible,.email-row.selected{background:linear-gradient(90deg,color-mix(in srgb,var(--code-green) 15%,transparent),color-mix(in srgb,var(--code-blue) 16%,transparent) 62%,color-mix(in srgb,var(--code-blue) 5%,transparent));box-shadow:inset 0 1px 0 color-mix(in srgb,var(--code-green) 28%,transparent),inset 0 -1px 0 color-mix(in srgb,var(--code-blue) 24%,transparent),0 0 22px color-mix(in srgb,var(--code-blue) 14%,transparent)}
.email-row:hover td:first-child,.email-row:focus-visible td:first-child,.email-row.selected td:first-child{box-shadow:inset 4px 0 0 var(--code-green),inset 14px 0 24px color-mix(in srgb,var(--code-green) 20%,transparent)}
.email-row:active{filter:brightness(1.08)}.email-row:hover .subject,.email-row:focus-visible .subject,.email-row.selected .subject{color:var(--code-blue)}.email-row:hover .code-pill,.email-row:focus-visible .code-pill,.email-row.selected .code-pill{box-shadow:0 0 14px color-mix(in srgb,var(--code-green) 42%,transparent);border-color:var(--code-green)}
.email-preview-row{transition:background .18s ease,box-shadow .18s ease}.email-row:hover + .email-preview-row,.email-row:focus-visible + .email-preview-row,.email-row.selected + .email-preview-row,.email-preview-row:hover,.email-preview-row.selected{background:linear-gradient(90deg,color-mix(in srgb,var(--code-green) 12%,transparent),color-mix(in srgb,var(--code-blue) 12%,transparent));box-shadow:inset 4px 0 0 var(--code-green)}
@keyframes statusPulse{0%,100%{box-shadow:0 0 0 3px var(--code-soft),0 0 8px color-mix(in srgb,var(--code-green) 45%,transparent)}50%{box-shadow:0 0 0 5px color-mix(in srgb,var(--code-green) 14%,transparent),0 0 16px color-mix(in srgb,var(--code-green) 70%,transparent)}}.unread .status-dot{animation:statusPulse 2.2s ease-in-out infinite}@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
.status-dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--line);margin-right:6px}.unread .status-dot{background:var(--code-green);box-shadow:0 0 0 3px var(--code-soft)}
.status-text{color:var(--muted);font-size:12px;white-space:nowrap}.unread .status-text{color:var(--accent);font-weight:700}
.subject{font-weight:650;overflow-wrap:anywhere}.sender-name,.sender-address{overflow-wrap:anywhere;line-height:1.35}.recipient-line{display:none;color:var(--code-green);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;line-height:1.35;overflow-wrap:anywhere;margin-top:1px}.recipient-line::before{content:"Ke ";color:var(--muted)}.sender-address{color:var(--code-blue);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px}.unread .subject{font-weight:800;color:var(--code-blue)}.sender,.preview,.alias-label{color:var(--muted);font-size:12.5px;margin-top:2px;overflow-wrap:anywhere}
.recipient,.time{color:var(--muted);overflow-wrap:anywhere}.time{white-space:nowrap}.code-pill{display:inline-block;background:var(--code-soft);color:var(--code-green);border:1px solid color-mix(in srgb,var(--code-green) 35%,transparent);border-radius:999px;padding:3px 8px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-weight:750;letter-spacing:.04em;white-space:nowrap}
.email-preview-row{display:none}.mobile-preview{color:var(--muted);font-size:12.5px;line-height:1.45;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;overflow-wrap:anywhere}.mobile-preview::before{content:"// ";color:var(--code-green);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-weight:700}.alias-address{font-weight:700;overflow-wrap:anywhere;color:var(--code-blue);text-align:left}.alias-prefix{color:var(--text)}.alias-domain{color:var(--code-green)}.alias-label::before{content:"# ";color:var(--code-green);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}#domainLabel{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:var(--code-green);overflow-wrap:anywhere}.pagination-info{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}.alias-actions{display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end}.compact-btn{padding:6px 9px;border-radius:8px;font-size:13px;min-height:34px}
.pagination{display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-top:12px}.pagination-info{color:var(--muted);font-size:13px;margin-right:auto}.page-btn{min-width:36px;padding:7px 9px}.page-btn.current{background:linear-gradient(135deg,var(--code-blue),color-mix(in srgb,var(--code-green) 72%,var(--code-blue)));border-color:transparent;color:#fff;box-shadow:0 0 18px color-mix(in srgb,var(--code-blue) 38%,transparent)}
.email-select-bar{display:grid;grid-template-columns:1fr auto 1fr;align-items:center;gap:8px;margin-top:12px}.select-toggle{justify-self:start;padding:6px 10px;border-radius:999px;font-size:12px;min-height:34px}.select-toggle.active{background:linear-gradient(135deg,var(--code-blue),color-mix(in srgb,var(--code-green) 70%,var(--code-blue)));border-color:transparent;color:#fff;box-shadow:0 0 16px color-mix(in srgb,var(--code-blue) 34%,transparent)}.select-actions{display:flex;gap:7px;justify-content:center}.select-actions.hidden{display:none}.icon-btn{width:36px;height:36px;padding:7px;border-radius:11px;display:grid;place-items:center}.icon-btn svg{width:19px;height:19px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}.icon-btn.read-action{color:var(--code-green);border-color:color-mix(in srgb,var(--code-green) 55%,var(--line));background:color-mix(in srgb,var(--code-green) 9%,transparent)}.icon-btn.delete-action{color:var(--danger);border-color:color-mix(in srgb,var(--danger) 55%,var(--line));background:var(--danger-soft)}.select-count{justify-self:end;color:var(--muted);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}.row-checkbox,.select-all-checkbox{display:none;width:17px;height:17px;accent-color:var(--code-green);cursor:pointer}.email-table.select-mode .row-checkbox,.email-table.select-mode .select-all-checkbox{display:inline-block}.email-table.select-mode .status-dot,.email-table.select-mode .status-text{display:none}.email-row.bulk-selected,.email-preview-row.bulk-selected{background:linear-gradient(90deg,color-mix(in srgb,var(--code-green) 17%,transparent),color-mix(in srgb,var(--code-blue) 15%,transparent));box-shadow:inset 4px 0 0 var(--code-green)}
.detail-header{display:flex;align-items:center;gap:8px}.detail-header .spacer{flex:1}.meta{color:var(--muted);font-size:13px;margin-top:3px;overflow-wrap:anywhere}
.otp{font-size:30px;font-weight:800;letter-spacing:3px;margin:8px 0}.body{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.55;background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:14px;margin-top:14px}
code{overflow-wrap:anywhere}.empty-cell{text-align:center;color:var(--muted);padding:24px 12px}
@media(max-width:720px){
main{padding:12px 10px 40px}h1{font-size:22px;line-height:1.2;overflow-wrap:anywhere}h2{font-size:16px}.card{padding:13px;border-radius:14px}.muted{font-size:13px;line-height:1.5}
button,input,select{min-height:42px;min-width:0}.compact-btn{min-height:36px}.row{gap:7px}.grow{flex:1 1 100%}
.alias-controls input,.email-controls input,.email-controls select{flex:1 1 100%;width:100%}#domainLabel{flex:1 1 100%;font-size:13px}.alias-controls button{flex:1 1 30%;padding:8px 5px;font-size:12px;line-height:1.3;min-height:52px}.email-controls .check-label{display:flex;align-items:center;gap:7px;flex:1 1 auto;min-height:42px}.email-controls input[type=checkbox]{width:18px;height:18px;min-height:18px;flex:0 0 auto}.email-controls button{flex:0 1 auto}
.table-wrap{overflow:hidden}table{font-size:13px;table-layout:fixed}th,td{padding:8px 6px;min-width:0}
.alias-table th:nth-child(1),.alias-table td:nth-child(1){width:57%}.alias-table th:nth-child(2),.alias-table td:nth-child(2){width:43%}.alias-table td{vertical-align:top}.alias-address{display:block;width:100%;white-space:normal;line-height:1.4;padding:7px 8px;font-size:12.5px;overflow-wrap:anywhere}.alias-prefix,.alias-domain{display:block}.alias-label{line-height:1.4}.alias-actions{display:grid;grid-template-columns:1fr 1fr;gap:5px}.alias-actions .compact-btn{width:100%;padding:6px 1px;font-size:10.5px;letter-spacing:-.02em;line-height:1.2;white-space:normal;overflow-wrap:anywhere}
.email-table th{font-size:11px;letter-spacing:.02em}.email-table th.status-col{font-size:0;color:transparent}.recipient-col,.preview{display:none}.status-text{display:none}.email-table{width:100%}.email-table col.status-col{width:7%}.email-table col.email-col{width:53%}.email-table col.recipient-col{width:0;visibility:collapse}.email-table col.code-col{width:21%}.email-table col.time-col{width:19%}.email-table thead tr{background:linear-gradient(90deg,color-mix(in srgb,var(--code-green) 10%,var(--surface)),color-mix(in srgb,var(--code-blue) 10%,var(--surface)))}.subject{display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;line-height:1.35}.sender{display:block;line-height:1.35}.recipient-line{display:block}.code-pill{padding:2px 5px;font-size:12px;letter-spacing:.01em}.time{font-size:11.5px;line-height:1.3;white-space:normal;overflow-wrap:anywhere}.email-row td{border-bottom:0;padding-bottom:3px}.email-preview-row{display:table-row;cursor:pointer}.email-preview-row td{padding-top:2px;padding-bottom:9px}.email-preview-row.unread{background:var(--accent-soft)}
.pagination{gap:5px}.pagination-info{flex:1 1 100%;font-size:12px}.pagination button{padding:7px 6px}.pagination .page-nav{flex:1 1 0;min-width:0;white-space:nowrap}.pagination .page-number{flex:0 0 40px;min-width:40px}.otp{font-size:26px}.detail-header button{flex:0 1 auto}
}
</style>
</head>
<body>
<main>
  <div class="row"><div class="grow"><h1>Private Temp Mail</h1><div class="muted">Inbox pribadi terima saja untuk alamat di domain kamu.</div></div>
  <button id="logout" class="secondary hidden" type="button">Keluar</button></div>

  <section id="setupCard" class="card hidden">
    <h2>Buat Password Pertama</h2>
    <p class="muted">Inbox ini belum punya password. Masukkan kode setup dari pemasang, lalu buat password unik minimal 10 karakter. Password hanya dikirim ke inbox ini dan tidak ditampilkan lagi. Setelah berhasil, kamu masuk memakai password baru itu.</p>
    <form id="setupForm" method="post" action="/api/setup">
      <label for="setupCode">Kode setup</label>
      <div class="row spaced"><input id="setupCode" class="grow" type="password" autocomplete="off" maxlength="256" required></div>
      <label for="setupPassword">Password baru</label>
      <div class="row spaced"><input id="setupPassword" class="grow" type="password" autocomplete="new-password" minlength="10" maxlength="256" required></div>
      <label for="setupPasswordConfirmation">Ulangi password baru</label>
      <div class="row spaced"><input id="setupPasswordConfirmation" class="grow" type="password" autocomplete="new-password" minlength="10" maxlength="256" required>
      <button type="submit">Buat password</button></div>
      <p id="setupError" class="error"></p>
    </form>
  </section>

  <section id="loginCard" class="card hidden">
    <h2>Masuk</h2>
    <form id="loginForm" method="post" action="/api/login">
      <label for="password">Password inbox</label>
      <div class="row spaced"><input id="password" class="grow" type="password" autocomplete="current-password" required>
      <button type="submit">Masuk</button></div>
      <p id="loginError" class="error"></p>
    </form>
  </section>

  <div id="app" class="hidden">
    <section class="card">
      <h2>Alamat Penerima</h2>
      <p id="modeInfo" class="muted"></p>
      <div class="row alias-controls">
        <input id="prefixInput" class="grow" autocomplete="off" placeholder="Nama Depan, Contoh Toko.Satu">
        <span id="domainLabel"></span>
        <button id="randomAlias" type="button" class="secondary">Buat Acak</button>
        <button id="copyAlias" type="button">Salin Alamat</button>
        <button id="saveAlias" type="button" class="secondary">Simpan Alamat</button>
      </div>
      <div id="claimRow" class="row hidden spaced">
        <input id="aliasLabel" class="grow" autocomplete="off" placeholder="Label Alamat Baru, Contoh Toko Utama">
        <button id="claimAlias" type="button">Ambil Alamat Baru Dari Pool</button>
      </div>
      <p id="poolInfo" class="muted"></p>
      <p id="aliasMessage" class="muted"></p>
      <div id="aliasList"></div>
      <div id="aliasPagination" class="pagination" aria-label="Halaman daftar alamat"></div>
    </section>

    <section class="card" aria-label="Kotak email masuk">
      <div id="emailListView">
        <h2>Email Masuk</h2>
        <div class="row email-controls">
          <input id="search" class="grow" type="search" placeholder="Cari Pengirim, Subjek, Isi, Alamat">
          <select id="prefixFilter"><option value="">Semua Alamat</option></select>
          <label class="check-label"><input id="unreadOnly" type="checkbox"> Belum Dibaca</label>
          <button id="refresh" type="button" class="secondary">Muat Ulang</button>
        </div>
        <div class="email-select-bar" aria-label="Menu Pilih Email">
          <button id="toggleSelect" type="button" class="secondary select-toggle" aria-pressed="false">☐ Select</button>
          <div id="selectActions" class="select-actions hidden">
            <button id="bulkRead" type="button" class="secondary icon-btn read-action" title="Tandai Dibaca" aria-label="Tandai Dibaca"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/></svg></button>
            <button id="bulkDelete" type="button" class="secondary icon-btn delete-action" title="Hapus Terpilih" aria-label="Hapus Terpilih"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M9 7V4h6v3M7 7l1 13h8l1-13M10 11v5M14 11v5"/></svg></button>
          </div>
          <div id="selectCount" class="select-count"></div>
        </div>
        <div id="emailList"></div>
        <div id="emailPagination" class="pagination" aria-label="Halaman email masuk"></div>
        <p id="listMessage" class="muted"></p>
      </div>

      <div id="detailView" class="hidden">
        <div class="detail-header">
          <button id="backToList" type="button" class="secondary">Kembali</button>
          <div class="spacer"></div>
          <button id="deleteEmail" type="button" class="danger">Hapus</button>
        </div>
        <h3 id="detailSubject"></h3>
        <p id="detailMeta" class="meta"></p>
        <p id="authWarning" class="warning hidden"></p>
        <div id="otpBox" class="hidden"><div class="muted">Kode Yang Terdeteksi</div><div id="otpValue" class="otp"></div>
        <button id="copyOtp" type="button">Salin Kode</button></div>
        <p id="attachmentInfo" class="muted"></p>
        <p id="detailMessage" class="muted"></p>
        <div id="detailBody" class="body"></div>
      </div>
    </section>
  </div>
</main>
<script nonce="${nonce}">
const $ = (id) => document.getElementById(id);
let csrf = "";
let session = null;
let currentEmail = null;
let currentEmails = [];
let aliases = [];
const PAGE_SIZE = 10;
let emailPage = 1;
let emailTotalPages = 1;
let aliasPage = 1;
let selectMode = false;
const selectedEmailIds = new Set();

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.method && options.method !== "GET") headers["x-csrf-token"] = csrf;
  if (options.body) headers["content-type"] = "application/json";
  const response = await fetch(path, { ...options, headers, credentials: "same-origin" });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "Permintaan gagal.");
  return data;
}

function updateSelectBar() {
  const toggle = $("toggleSelect");
  toggle.classList.toggle("active", selectMode);
  toggle.setAttribute("aria-pressed", String(selectMode));
  toggle.textContent = selectMode ? "☑ Select" : "☐ Select";
  $("selectActions").classList.toggle("hidden", !selectMode);
  $("selectCount").textContent = selectMode && selectedEmailIds.size ? selectedEmailIds.size + " Dipilih" : "";
  $("bulkRead").disabled = !selectedEmailIds.size;
  $("bulkDelete").disabled = !selectedEmailIds.size;
}

function setSelectMode(enabled) {
  selectMode = enabled;
  if (!enabled) selectedEmailIds.clear();
  updateSelectBar();
  loadEmails().catch((error) => { $("listMessage").textContent = error.message; });
}

function showLogin(message = "") {
  $("setupCard").classList.add("hidden");
  $("loginCard").classList.remove("hidden");
  $("app").classList.add("hidden");
  $("logout").classList.add("hidden");
  $("loginError").textContent = message;
}

function showSetup(message = "") {
  $("setupCard").classList.remove("hidden");
  $("loginCard").classList.add("hidden");
  $("app").classList.add("hidden");
  $("logout").classList.add("hidden");
  $("setupError").textContent = message;
}

async function copyText(text, messageElement, successText) {
  try {
    await navigator.clipboard.writeText(text);
    messageElement.textContent = successText;
  } catch {
    const area = document.createElement("textarea");
    area.value = text;
    document.body.appendChild(area);
    area.select();
    document.execCommand("copy");
    area.remove();
    messageElement.textContent = successText;
  }
}

function currentAddress() {
  const prefix = $("prefixInput").value.trim().toLowerCase();
  return prefix && session?.mailDomain ? prefix + "@" + session.mailDomain : "";
}

function randomPrefix() {
  const words = ["kotak","surat","toko","kerja","daftar","promo","tiket","belanja","akun","layanan"];
  const bytes = new Uint8Array(4);
  crypto.getRandomValues(bytes);
  const suffix = [...bytes].map((b) => b.toString(36).padStart(2, "0")).join("").slice(0, 6);
  return words[bytes[0] % words.length] + "." + suffix;
}

function renderPagination(container, page, totalPages, totalItems, label, onPage) {
  container.replaceChildren();
  const info = document.createElement("span");
  info.className = "pagination-info";
  info.textContent = label + " Halaman " + page + " dari " + totalPages + " · " + totalItems + " Total";
  container.appendChild(info);
  const previous = document.createElement("button");
  previous.type = "button";
  previous.className = "secondary page-btn page-nav";
  previous.textContent = "Sebelumnya";
  previous.disabled = page <= 1;
  previous.addEventListener("click", () => onPage(page - 1));
  container.appendChild(previous);
  let start = Math.max(1, Math.min(page - 2, totalPages - 4));
  let end = Math.min(totalPages, start + 4);
  start = Math.max(1, end - 4);
  for (let number = start; number <= end; number += 1) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "secondary page-btn page-number" + (number === page ? " current" : "");
    button.textContent = String(number);
    button.setAttribute("aria-label", label + " Halaman " + number);
    if (number === page) button.setAttribute("aria-current", "page");
    button.addEventListener("click", () => onPage(number));
    container.appendChild(button);
  }
  const next = document.createElement("button");
  next.type = "button";
  next.className = "secondary page-btn page-nav";
  next.textContent = "Berikutnya";
  next.disabled = page >= totalPages;
  next.addEventListener("click", () => onPage(page + 1));
  container.appendChild(next);
}

function showEmailList() {
  $("detailView").classList.add("hidden");
  $("emailListView").classList.remove("hidden");
}

function showEmailDetail() {
  $("emailListView").classList.add("hidden");
  $("detailView").classList.remove("hidden");
}

async function loadAliases(focusPrefix = "") {
  const data = await api("/api/aliases");
  aliases = data.aliases || [];
  const list = $("aliasList");
  list.replaceChildren();
  const claimed = aliases.filter((a) => a.status === "claimed");
  const available = aliases.filter((a) => a.status === "available");
  const retired = aliases.filter((a) => a.status === "retired");
  if (session.routingMode === "subdomain_literal") {
    $("poolInfo").textContent = "Pool tersisa " + available.length + " alamat belum dipakai, " + claimed.length + " aktif, " + retired.length + " pensiun dan tidak akan dipakai lagi.";
  } else {
    $("poolInfo").textContent = retired.length ? retired.length + " alamat pensiun tidak akan dipakai lagi." : "";
  }
  const totalPages = Math.max(1, Math.ceil(claimed.length / PAGE_SIZE));
  if (focusPrefix) {
    const focusIndex = claimed.findIndex((alias) => alias.prefix === focusPrefix);
    if (focusIndex >= 0) aliasPage = Math.floor(focusIndex / PAGE_SIZE) + 1;
  }
  aliasPage = Math.min(Math.max(1, aliasPage), totalPages);
  const pageAliases = claimed.slice((aliasPage - 1) * PAGE_SIZE, aliasPage * PAGE_SIZE);

  const wrap = document.createElement("div");
  wrap.className = "table-wrap";
  const table = document.createElement("table");
  table.className = "alias-table";
  table.setAttribute("aria-label", "Daftar alamat aktif");
  const thead = document.createElement("thead");
  const headRow = document.createElement("tr");
  for (const title of ["Alamat Aktif", "Aksi"]) {
    const th = document.createElement("th");
    th.scope = "col";
    th.textContent = title;
    headRow.appendChild(th);
  }
  const selectAll = document.createElement("input");
  selectAll.type = "checkbox";
  selectAll.className = "select-all-checkbox";
  selectAll.title = "Pilih Semua Di Halaman Ini";
  selectAll.setAttribute("aria-label", "Pilih Semua Di Halaman Ini");
  selectAll.checked = currentEmails.length > 0 && currentEmails.every((email) => selectedEmailIds.has(email.id));
  selectAll.addEventListener("change", () => {
    for (const email of currentEmails) {
      if (selectAll.checked) selectedEmailIds.add(email.id);
      else selectedEmailIds.delete(email.id);
    }
    updateSelectBar();
    loadEmails().catch((error) => { $("listMessage").textContent = error.message; });
  });
  headRow.children[0].appendChild(selectAll);
  thead.appendChild(headRow);
  const tbody = document.createElement("tbody");

  async function filterByAlias(alias) {
    $("prefixInput").value = alias.prefix;
    await loadAddresses();
    $("prefixFilter").value = alias.prefix;
    emailPage = 1;
    showEmailList();
    await loadEmails();
  }

  for (const alias of pageAliases) {
    const address = alias.prefix + "@" + session.mailDomain;
    const row = document.createElement("tr");
    const addressCell = document.createElement("td");
    const addressButton = document.createElement("button");
    addressButton.type = "button";
    addressButton.className = "secondary compact-btn alias-address";
    const addressPrefix = document.createElement("span");
    addressPrefix.className = "alias-prefix";
    addressPrefix.textContent = alias.prefix + "@";
    const addressDomain = document.createElement("span");
    addressDomain.className = "alias-domain";
    addressDomain.textContent = session.mailDomain;
    addressButton.append(addressPrefix, addressDomain);
    addressButton.title = "Lihat email untuk alamat ini";
    addressButton.addEventListener("click", () => filterByAlias(alias).catch((e) => { $("aliasMessage").textContent = e.message; }));
    addressCell.appendChild(addressButton);
    if (alias.label) {
      const label = document.createElement("div");
      label.className = "alias-label";
      label.textContent = alias.label;
      addressCell.appendChild(label);
    }

    const actionCell = document.createElement("td");
    const actions = document.createElement("div");
    actions.className = "alias-actions";
    const copy = document.createElement("button");
    copy.type = "button"; copy.className = "secondary compact-btn"; copy.textContent = "Salin";
    copy.addEventListener("click", () => copyText(address, $("aliasMessage"), "Alamat disalin: " + address));
    const filter = document.createElement("button");
    filter.type = "button"; filter.className = "secondary compact-btn"; filter.textContent = "Lihat Email";
    filter.addEventListener("click", () => filterByAlias(alias).catch((e) => { $("aliasMessage").textContent = e.message; }));
    const labelBtn = document.createElement("button");
    labelBtn.type = "button"; labelBtn.className = "secondary compact-btn"; labelBtn.textContent = "Label";
    labelBtn.addEventListener("click", async () => {
      const label = prompt("Label untuk " + address, alias.label || "");
      if (label === null) return;
      await api("/api/aliases/" + encodeURIComponent(alias.prefix) + "/label", { method: "POST", body: JSON.stringify({ label }) });
      await loadAliases(alias.prefix);
    });
    const retire = document.createElement("button");
    retire.type = "button"; retire.className = "danger compact-btn"; retire.textContent = "Pensiunkan";
    retire.addEventListener("click", async () => {
      if (!confirm("Pensiunkan " + address + "? Alamat ini tidak akan dipakai lagi dan email baru ke alamat ini ditolak.")) return;
      await api("/api/aliases/" + encodeURIComponent(alias.prefix) + "/retire", { method: "POST", body: "{}" });
      if ($("prefixInput").value === alias.prefix) $("prefixInput").value = "";
      $("aliasMessage").textContent = "Alamat dipensiunkan: " + address;
      await loadAliases();
    });
    actions.append(copy, filter, labelBtn, retire);
    actionCell.appendChild(actions);
    row.append(addressCell, actionCell);
    tbody.appendChild(row);
  }

  if (!pageAliases.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 2;
    cell.className = "empty-cell";
    cell.textContent = session.routingMode === "subdomain_literal"
      ? "Belum ada alamat aktif. Ambil satu dari pool."
      : "Belum ada alamat tersimpan.";
    row.appendChild(cell);
    tbody.appendChild(row);
  }

  table.append(thead, tbody);
  wrap.appendChild(table);
  list.appendChild(wrap);
  renderPagination($("aliasPagination"), aliasPage, totalPages, claimed.length, "Alamat", async (page) => {
    aliasPage = page;
    await loadAliases();
  });
}

async function loadAddresses() {
  const data = await api("/api/addresses");
  const select = $("prefixFilter");
  const selected = select.value;
  const totals = new Map();
  for (const item of data.addresses || []) totals.set(item.prefix, item.total || 0);
  for (const alias of aliases) {
    if (alias.status === "claimed" && !totals.has(alias.prefix)) totals.set(alias.prefix, 0);
  }
  select.replaceChildren(new Option("Semua Alamat", ""));
  for (const [prefix, total] of totals) {
    select.appendChild(new Option(prefix + "@" + session.mailDomain + " (" + total + ")", prefix));
  }
  select.value = selected;
}

function formatDate(seconds) {
  return new Date(seconds * 1000).toLocaleString("id-ID", { dateStyle: "medium", timeStyle: "short" });
}

function formatTableDate(seconds) {
  return new Date(seconds * 1000).toLocaleString("id-ID", {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
  });
}

async function openEmail(id) {
  const data = await api("/api/emails/" + id);
  currentEmail = data.email;
  $("detailMessage").textContent = "";
  if (!currentEmail.is_read) {
    try {
      await api("/api/emails/" + currentEmail.id + "/read", {
        method: "POST",
        body: JSON.stringify({ read: true }),
      });
      currentEmail.is_read = 1;
      const listed = currentEmails.find((email) => email.id === currentEmail.id);
      if (listed) listed.is_read = 1;
      await loadAddresses();
    } catch (error) {
      $("detailMessage").textContent = "Email terbuka, tetapi status dibaca belum tersimpan. " + error.message;
    }
  }
  $("detailSubject").textContent = currentEmail.subject || "(tanpa subjek)";
  $("detailMeta").textContent = "Dari " + (currentEmail.sender_header || currentEmail.sender || "-") + " · envelope " + (currentEmail.sender || "-") + " · ke " + currentEmail.recipient + " · " + formatDate(currentEmail.received_at);
  $("detailBody").textContent = currentEmail.body_text || "(isi email kosong)";
  const authWarning = $("authWarning");
  if (currentEmail.auth_status === "verified") {
    authWarning.textContent = "Pengirim terverifikasi DMARC oleh Cloudflare. Isi email tetap harus dibaca hati hati.";
    authWarning.classList.remove("hidden");
  } else if (currentEmail.auth_status === "warning") {
    authWarning.textContent = "Peringatan. Pengirim gagal verifikasi email. Jangan percaya kode atau tautan di email ini sebelum cocok dengan layanan aslinya.";
    authWarning.classList.remove("hidden");
  } else if (currentEmail.auth_status === "partial") {
    authWarning.textContent = "Pengirim hanya terverifikasi sebagian. Cocokkan kode dan tautan dengan layanan aslinya.";
    authWarning.classList.remove("hidden");
  } else {
    authWarning.textContent = "Status pengirim tidak diketahui. Cocokkan kode dan tautan dengan layanan aslinya.";
    authWarning.classList.remove("hidden");
  }
  if (currentEmail.otp) {
    $("otpBox").classList.remove("hidden");
    $("otpValue").textContent = currentEmail.otp;
  } else {
    $("otpBox").classList.add("hidden");
  }
  const attachments = currentEmail.attachments || [];
  $("attachmentInfo").textContent = attachments.length
    ? "Lampiran hanya dicatat, tidak disimpan: " + attachments.map((a) => a.filename + " (" + a.contentType + ", " + a.size + " byte)").join(", ")
    : "";
  showEmailDetail();
}

async function loadEmails() {
  const params = new URLSearchParams();
  if ($("search").value.trim()) params.set("q", $("search").value.trim());
  if ($("prefixFilter").value) params.set("prefix", $("prefixFilter").value);
  if ($("unreadOnly").checked) params.set("unread", "1");
  params.set("limit", String(PAGE_SIZE));
  params.set("offset", String((emailPage - 1) * PAGE_SIZE));
  const data = await api("/api/emails?" + params.toString());
  const total = Number.isFinite(data.total) ? data.total : (data.emails || []).length;
  emailTotalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  if (emailPage > emailTotalPages) {
    emailPage = emailTotalPages;
    return loadEmails();
  }
  currentEmails = data.emails || [];
  const list = $("emailList");
  list.replaceChildren();

  const wrap = document.createElement("div");
  wrap.className = "table-wrap";
  const table = document.createElement("table");
  table.className = "email-table" + (selectMode ? " select-mode" : "");
  table.setAttribute("aria-label", "Daftar email masuk");
  const colgroup = document.createElement("colgroup");
  for (const className of ["status-col", "email-col", "recipient-col", "code-col", "time-col"]) {
    const col = document.createElement("col");
    col.className = className;
    colgroup.appendChild(col);
  }
  table.appendChild(colgroup);
  const thead = document.createElement("thead");
  const headRow = document.createElement("tr");
  const headings = [
    ["Status", "status-col"],
    ["Email", ""],
    ["Penerima", "recipient-col"],
    ["Kode", ""],
    ["Waktu", ""],
  ];
  for (const [title, className] of headings) {
    const th = document.createElement("th");
    th.scope = "col";
    th.className = className;
    th.textContent = title;
    headRow.appendChild(th);
  }
  const selectAll = document.createElement("input");
  selectAll.type = "checkbox";
  selectAll.className = "select-all-checkbox";
  selectAll.title = "Pilih Semua Di Halaman Ini";
  selectAll.setAttribute("aria-label", "Pilih Semua Di Halaman Ini");
  selectAll.checked = currentEmails.length > 0 && currentEmails.every((email) => selectedEmailIds.has(email.id));
  selectAll.addEventListener("change", () => {
    for (const email of currentEmails) {
      if (selectAll.checked) selectedEmailIds.add(email.id);
      else selectedEmailIds.delete(email.id);
    }
    updateSelectBar();
    loadEmails().catch((error) => { $("listMessage").textContent = error.message; });
  });
  headRow.children[0].appendChild(selectAll);
  thead.appendChild(headRow);
  const tbody = document.createElement("tbody");

  for (const email of currentEmails) {
    const row = document.createElement("tr");
    row.className = "email-row" + (email.is_read ? "" : " unread") + (selectedEmailIds.has(email.id) ? " bulk-selected" : "");
    row.tabIndex = 0;
    row.setAttribute("role", "button");
    row.setAttribute("aria-label", "Buka email " + (email.subject || "tanpa subjek"));

    const statusCell = document.createElement("td");
    const dot = document.createElement("span");
    dot.className = "status-dot";
    dot.setAttribute("aria-hidden", "true");
    const status = document.createElement("span");
    status.className = "status-text";
    status.textContent = email.is_read ? "Dibaca" : "Baru";
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.className = "row-checkbox";
    checkbox.checked = selectedEmailIds.has(email.id);
    checkbox.setAttribute("aria-label", "Pilih email " + (email.subject || "tanpa subjek"));
    statusCell.append(checkbox, dot, status);

    const emailCell = document.createElement("td");
    const subject = document.createElement("div");
    subject.className = "subject";
    subject.textContent = email.subject || "(tanpa subjek)";
    const sender = document.createElement("div");
    sender.className = "sender";
    const senderHeader = email.sender_header || email.sender || "-";
    const senderMatch = senderHeader.match(/^(.*?)\s*<([^<>]+)>$/);
    const senderName = document.createElement("div");
    senderName.className = "sender-name";
    senderName.textContent = senderMatch ? senderMatch[1].replace(/^"|"$/g, "") : senderHeader;
    sender.appendChild(senderName);
    if (senderMatch) {
      const senderAddress = document.createElement("div");
      senderAddress.className = "sender-address";
      senderAddress.textContent = senderMatch[2];
      sender.appendChild(senderAddress);
    }
    const recipientLine = document.createElement("div");
    recipientLine.className = "recipient-line";
    recipientLine.textContent = email.recipient;
    sender.appendChild(recipientLine);
    const preview = document.createElement("div");
    preview.className = "preview";
    preview.textContent = email.preview || "";
    emailCell.append(subject, sender, preview);

    const recipientCell = document.createElement("td");
    recipientCell.className = "recipient recipient-col";
    recipientCell.textContent = email.recipient;

    const codeCell = document.createElement("td");
    if (email.otp) {
      const code = document.createElement("span");
      code.className = "code-pill";
      code.textContent = email.otp;
      codeCell.appendChild(code);
    } else {
      codeCell.textContent = "-";
      codeCell.className = "muted";
    }

    const timeCell = document.createElement("td");
    timeCell.className = "time";
    timeCell.textContent = formatTableDate(email.received_at);
    timeCell.title = formatDate(email.received_at);

    row.append(statusCell, emailCell, recipientCell, codeCell, timeCell);
    let previewRow;
    const selectCurrentEmail = () => {
      for (const item of tbody.querySelectorAll(".selected")) item.classList.remove("selected");
      row.classList.add("selected");
      if (previewRow) previewRow.classList.add("selected");
    };
    const toggleBulkSelection = () => {
      if (selectedEmailIds.has(email.id)) selectedEmailIds.delete(email.id);
      else selectedEmailIds.add(email.id);
      checkbox.checked = selectedEmailIds.has(email.id);
      row.classList.toggle("bulk-selected", checkbox.checked);
      if (previewRow) previewRow.classList.toggle("bulk-selected", checkbox.checked);
      selectAll.checked = currentEmails.length > 0 && currentEmails.every((item) => selectedEmailIds.has(item.id));
      updateSelectBar();
    };
    checkbox.addEventListener("click", (event) => {
      event.stopPropagation();
      toggleBulkSelection();
    });
    const openCurrentEmail = () => {
      if (selectMode) {
        toggleBulkSelection();
        return;
      }
      selectCurrentEmail();
      openEmail(email.id).catch((e) => { $("listMessage").textContent = e.message; });
    };
    row.addEventListener("focus", selectCurrentEmail);
    row.addEventListener("click", openCurrentEmail);
    row.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") return;
      event.preventDefault();
      openCurrentEmail();
    });
    tbody.appendChild(row);

    previewRow = document.createElement("tr");
    previewRow.className = "email-preview-row" + (email.is_read ? "" : " unread") + (selectedEmailIds.has(email.id) ? " bulk-selected" : "");
    const previewCell = document.createElement("td");
    previewCell.colSpan = 5;
    const mobilePreview = document.createElement("div");
    mobilePreview.className = "mobile-preview";
    mobilePreview.textContent = email.preview || "Tidak ada cuplikan isi pesan.";
    previewCell.appendChild(mobilePreview);
    previewRow.appendChild(previewCell);
    previewRow.addEventListener("click", openCurrentEmail);
    tbody.appendChild(previewRow);
  }

  if (!currentEmails.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 5;
    cell.className = "empty-cell";
    cell.textContent = "Belum ada email yang cocok.";
    row.appendChild(cell);
    tbody.appendChild(row);
  }

  table.append(thead, tbody);
  wrap.appendChild(table);
  list.appendChild(wrap);
  renderPagination($("emailPagination"), emailPage, emailTotalPages, total, "Email", async (page) => {
    emailPage = page;
    showEmailList();
    await loadEmails();
  });
  $("listMessage").textContent = currentEmails.length ? "" : "Belum ada email yang cocok.";
  updateSelectBar();
}

async function startApp() {
  session = await api("/api/session");
  csrf = session.csrf;
  $("setupCard").classList.add("hidden");
  $("loginCard").classList.add("hidden");
  $("app").classList.remove("hidden");
  $("logout").classList.remove("hidden");
  $("domainLabel").textContent = "@" + session.mailDomain;
  if (session.routingMode === "subdomain_literal") {
    $("modeInfo").textContent = "Mode subdomain: ambil alamat dari pool yang sudah dibuatkan aturan literal di Cloudflare. Alamat bebas tidak bisa dibuat dari sini, dan alamat pensiun tidak dipakai lagi.";
    $("prefixInput").readOnly = true;
    $("prefixInput").placeholder = "alamat aktif yang dipilih";
    $("saveAlias").classList.add("hidden");
    $("randomAlias").classList.add("hidden");
    $("claimRow").classList.remove("hidden");
  } else if (session.acceptMode === "allowlist") {
    $("modeInfo").textContent = "Mode daftar izin: hanya alamat utama dan alamat yang kamu simpan yang diterima. Alamat aktif tetap hidup sampai kamu pensiunkan.";
    $("claimRow").classList.remove("hidden");
    $("claimAlias").classList.add("hidden");
  } else {
    $("modeInfo").textContent = "Mode catch all terbuka: email ke nama depan apa pun bisa masuk, termasuk spam. Buat dan simpan alamat sebelum dipakai. Alamat aktif tetap hidup sampai kamu pensiunkan. Alamat pensiun ditolak dan tidak dipakai lagi.";
    $("claimRow").classList.remove("hidden");
    $("claimAlias").classList.add("hidden");
  }
  emailPage = 1;
  aliasPage = 1;
  currentEmail = null;
  showEmailList();
  await loadAliases();
  await loadAddresses();
  await loadEmails();
}

$("setupForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("setupError").textContent = "";
  try {
    await api("/api/setup", {
      method: "POST",
      body: JSON.stringify({
        setupCode: $("setupCode").value,
        password: $("setupPassword").value,
        passwordConfirmation: $("setupPasswordConfirmation").value,
      }),
    });
    $("setupCode").value = "";
    $("setupPassword").value = "";
    $("setupPasswordConfirmation").value = "";
    showLogin("Password berhasil dibuat. Masuk memakai password baru kamu.");
  } catch (error) {
    showSetup(error.message);
  }
});

$("loginForm").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("loginError").textContent = "";
  try {
    await api("/api/login", { method: "POST", body: JSON.stringify({ password: $("password").value }) });
    $("password").value = "";
    await startApp();
  } catch (error) {
    showLogin(error.message);
  }
});

$("logout").addEventListener("click", async () => {
  await api("/api/logout", { method: "POST", body: "{}" }).catch(() => {});
  csrf = "";
  session = null;
  currentEmail = null;
  currentEmails = [];
  emailPage = 1;
  aliasPage = 1;
  showEmailList();
  showLogin();
});

async function claimFreePrefix(prefix) {
  const data = await api("/api/aliases", {
    method: "POST",
    body: JSON.stringify({ prefix, label: $("aliasLabel").value.trim() }),
  });
  $("prefixInput").value = data.prefix;
  $("aliasLabel").value = "";
  await loadAliases(data.prefix);
  return data;
}

$("randomAlias").addEventListener("click", async () => {
  try {
    const data = await claimFreePrefix(randomPrefix());
    await copyText(data.address, $("aliasMessage"), "Alamat aktif dibuat dan disalin: " + data.address);
  } catch (error) { $("aliasMessage").textContent = error.message; }
});

$("claimAlias").addEventListener("click", async () => {
  try {
    const data = await api("/api/aliases/claim", { method: "POST", body: JSON.stringify({ label: $("aliasLabel").value.trim() }) });
    $("prefixInput").value = data.prefix;
    $("aliasLabel").value = "";
    $("aliasMessage").textContent = "Alamat aktif baru: " + data.address;
    await loadAliases(data.prefix);
  } catch (error) { $("aliasMessage").textContent = error.message; }
});

$("copyAlias").addEventListener("click", async () => {
  const prefix = $("prefixInput").value.trim().toLowerCase();
  if (!prefix) { $("aliasMessage").textContent = "Isi atau pilih nama depan dulu."; return; }
  try {
    let address = currentAddress();
    if (session.routingMode !== "subdomain_literal") {
      const data = await claimFreePrefix(prefix);
      address = data.address;
    }
    await copyText(address, $("aliasMessage"), "Alamat aktif disalin: " + address);
  } catch (error) { $("aliasMessage").textContent = error.message; }
});

$("saveAlias").addEventListener("click", async () => {
  try {
    const prefix = $("prefixInput").value.trim().toLowerCase();
    const data = await claimFreePrefix(prefix);
    $("aliasMessage").textContent = "Alamat aktif disimpan: " + data.address;
  } catch (error) { $("aliasMessage").textContent = error.message; }
});

let searchTimer;
$("search").addEventListener("input", () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(async () => {
    emailPage = 1;
    showEmailList();
    await loadEmails();
  }, 300);
});
$("prefixFilter").addEventListener("change", async () => {
  emailPage = 1;
  showEmailList();
  await loadEmails();
});
$("unreadOnly").addEventListener("change", async () => {
  emailPage = 1;
  showEmailList();
  await loadEmails();
});
$("refresh").addEventListener("click", async () => {
  showEmailList();
  await loadAddresses();
  await loadEmails();
});
$("backToList").addEventListener("click", async () => {
  currentEmail = null;
  showEmailList();
  await loadAddresses();
  await loadEmails();
});

$("copyOtp").addEventListener("click", () => {
  if (currentEmail?.otp) copyText(currentEmail.otp, $("detailMessage"), "Kode disalin.");
});

$("toggleSelect").addEventListener("click", () => setSelectMode(!selectMode));

async function runBulkAction(action) {
  const ids = [...selectedEmailIds];
  if (!ids.length) return;
  if (action === "delete" && !confirm("Hapus " + ids.length + " email terpilih permanen?")) return;
  try {
    await api("/api/emails/bulk", {
      method: "POST",
      body: JSON.stringify({ action, ids }),
    });
    selectedEmailIds.clear();
    await loadAddresses();
    await loadEmails();
    $("listMessage").textContent = action === "delete" ? ids.length + " email dihapus." : ids.length + " email ditandai dibaca.";
  } catch (error) {
    $("listMessage").textContent = error.message;
  }
}

$("bulkRead").addEventListener("click", () => runBulkAction("read"));
$("bulkDelete").addEventListener("click", () => runBulkAction("delete"));

$("deleteEmail").addEventListener("click", async () => {
  if (!currentEmail || !confirm("Hapus email ini permanen?")) return;
  await api("/api/emails/" + currentEmail.id, { method: "DELETE", body: "{}" });
  currentEmail = null;
  showEmailList();
  await loadAddresses();
  await loadEmails();
});

async function init() {
  try {
    await startApp();
    return;
  } catch {
    // Belum login atau sesi lama tidak berlaku. Cek apakah password pertama
    // masih harus dibuat sebelum menampilkan form login biasa.
  }
  try {
    const status = await api("/api/setup/status");
    if (status.setupRequired) {
      showSetup();
      return;
    }
  } catch {
    // Status setup tidak boleh menghalangi form login lama.
  }
  showLogin();
}

init();
</script>
</body>
</html>`;
}

async function readRawBounded(message, maxBytes) {
  const reader = message.raw.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    if (total + value.length > maxBytes) {
      const keep = maxBytes - total;
      if (keep > 0) chunks.push(value.subarray(0, keep));
      total = maxBytes;
      truncated = true;
      try { await reader.cancel(); } catch { /* stream already closed */ }
      break;
    }
    chunks.push(value);
    total += value.length;
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  return { bytes, truncated };
}

async function handleEmail(message, env) {
  const cfg = config(env);
  const recipient = parseAddress(message.to || "");
  if (!cfg.mailDomain || !recipient || recipient.domain !== cfg.mailDomain) {
    message.setReject("Recipient domain is not configured for this inbox");
    return;
  }

  const aliasRow = await env.DB.prepare(
    "SELECT status FROM aliases WHERE prefix = ?",
  ).bind(recipient.prefix).first();
  const retiredPrefixes = aliasRow?.status === "retired" ? [recipient.prefix] : [];

  const registeredPrefixes = aliasRow?.status === "claimed" ? [recipient.prefix] : [];

  const allowed = isAllowedRecipient({
    recipient: recipient.address,
    mailDomain: cfg.mailDomain,
    acceptMode: cfg.acceptMode,
    routingMode: cfg.routingMode,
    mainAddress: cfg.mainAddress,
    configAllowlist: cfg.configAllowlist,
    registeredPrefixes,
    retiredPrefixes,
  });
  if (!allowed) {
    message.setReject("Recipient address is not registered for this inbox");
    return;
  }

  if (Number(message.rawSize || 0) > cfg.maxRawBytes) {
    message.setReject("Message is too large for this inbox");
    return;
  }

  const now = Math.floor(Date.now() / 1000);
  const envelopeSender = parseAddress(message.from || "")?.address || sanitizeDisplayText(message.from || "", 500).toLowerCase();
  const quota = await env.DB.prepare(
    `SELECT COUNT(*) AS total,
            SUM(CASE WHEN received_at >= ? THEN 1 ELSE 0 END) AS last_hour,
            SUM(CASE WHEN recipient_prefix = ? AND received_at >= ? THEN 1 ELSE 0 END) AS recipient_hour,
            SUM(CASE WHEN sender = ? AND received_at >= ? THEN 1 ELSE 0 END) AS sender_hour
     FROM emails`,
  ).bind(now - 3600, recipient.prefix, now - 3600, envelopeSender, now - 3600).first();
  if (
    (quota?.total || 0) >= MAX_STORED_EMAILS ||
    (quota?.last_hour || 0) >= MAX_EMAILS_PER_HOUR ||
    (quota?.recipient_hour || 0) >= MAX_EMAILS_PER_RECIPIENT_HOUR ||
    (quota?.sender_hour || 0) >= MAX_EMAILS_PER_SENDER_HOUR
  ) {
    message.setReject("Inbox rate limit reached");
    return;
  }

  const { bytes, truncated } = await readRawBounded(message, cfg.maxRawBytes);
  const parsed = parseMime(bytes);
  const sender = envelopeSender || parsed.fromHeader;
  const otp = extractOtp(`${parsed.subject}\n${parsed.text}`);

  await env.DB.prepare(
    `INSERT OR IGNORE INTO emails
      (recipient, recipient_prefix, sender, sender_header, subject, body_text, otp, auth_status, attachments_json,
       message_id, raw_size, truncated, is_read, received_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
  ).bind(
    recipient.address,
    recipient.prefix,
    sender,
    parsed.fromHeader,
    parsed.subject,
    parsed.text,
    otp,
    parsed.authStatus || "unknown",
    JSON.stringify(parsed.attachments),
    parsed.messageId,
    Number(message.rawSize || bytes.length),
    truncated || parsed.truncated ? 1 : 0,
    now,
  ).run();
}

async function cleanup(env) {
  const cfg = config(env);
  const now = Math.floor(Date.now() / 1000);
  const cutoff = now - cfg.retentionDays * 24 * 60 * 60;
  await env.DB.prepare("DELETE FROM emails WHERE received_at < ?").bind(cutoff).run();
  await env.DB.prepare("DELETE FROM login_attempts WHERE created_at < ?")
    .bind(now - 7 * 24 * 60 * 60).run();
  await env.DB.prepare("DELETE FROM setup_attempts WHERE created_at < ?")
    .bind(now - 7 * 24 * 60 * 60).run();
  await env.DB.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(now).run();
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.protocol !== "https:") {
      url.protocol = "https:";
      return new Response(null, {
        status: 308,
        headers: {
          Location: url.toString(),
          ...securityHeaders(crypto.randomUUID().replaceAll("-", "")),
        },
      });
    }
    if (url.pathname.startsWith("/api/")) {
      try {
        return await handleApi(request, env, url);
      } catch (error) {
        console.error("api_error");
        return json({ error: "Terjadi kesalahan di server." }, 500);
      }
    }
    if ((url.pathname !== "/" && url.pathname !== "/index.html") || !["GET", "HEAD"].includes(request.method)) {
      return new Response("Tidak ditemukan.", {
        status: 404,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          ...securityHeaders(crypto.randomUUID().replaceAll("-", "")),
        },
      });
    }
    const nonce = crypto.randomUUID().replaceAll("-", "");
    return new Response(pageHtml(nonce), {
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        ...securityHeaders(nonce),
      },
    });
  },

  async email(message, env) {
    await handleEmail(message, env);
  },

  async scheduled(controller, env, ctx) {
    ctx.waitUntil(cleanup(env));
  },
};

export { escapeHtml };
