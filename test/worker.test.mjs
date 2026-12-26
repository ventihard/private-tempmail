import test from "node:test";
import assert from "node:assert/strict";
import worker from "../src/worker.js";
import { createSession, csrfToken, hashPassword, sha256Base64Url } from "../src/lib.js";

const SECRET = "s".repeat(48);

function fakeDb({
  alias = null,
  count = 0,
  loginCounts = null,
  quota = null,
  sessionExists = true,
  settings = {},
  setupCounts = null,
  emailTotal = 0,
  emailRows = [],
} = {}) {
  const calls = [];
  return {
    calls,
    settings,
    prepare(sql) {
      const statement = {
        sql,
        args: [],
        bind(...args) {
          this.args = args;
          return this;
        },
        async first() {
          calls.push({ sql, args: this.args, method: "first" });
          if (sql.includes("setup_ip_failures")) return setupCounts || { setup_ip_failures: 0, setup_global_failures: 0 };
          if (sql.includes("FROM settings WHERE key = ?")) {
            return Object.hasOwn(settings, this.args[0]) ? { value: settings[this.args[0]] } : null;
          }
          if (sql.includes("ip_failures")) return loginCounts || { ip_failures: 0, global_failures: 0 };
          if (sql.includes("recipient_hour")) return quota || { total: 0, last_hour: 0, recipient_hour: 0, sender_hour: 0 };
          if (sql.includes("FROM sessions WHERE token_hash")) return sessionExists ? { token_hash: this.args[0] } : null;
          if (sql.includes("COUNT(*) AS total FROM emails")) return { total: emailTotal };
          if (sql.includes("COUNT(*) AS total FROM aliases")) return { total: count };
          if (sql.includes("FROM aliases WHERE prefix = ?")) return alias;
          return null;
        },
        async all() {
          calls.push({ sql, args: this.args, method: "all" });
          if (sql.includes("FROM emails") && sql.includes("LIMIT ? OFFSET ?")) return { results: emailRows };
          return { results: [] };
        },
        async run() {
          calls.push({ sql, args: this.args, method: "run" });
          if (sql.includes("INSERT OR IGNORE INTO settings")) {
            const [key, value] = this.args;
            if (Object.hasOwn(settings, key)) return { meta: { changes: 0, last_row_id: 0 } };
            settings[key] = value;
            return { meta: { changes: 1, last_row_id: 100 } };
          }
          return { meta: { changes: 1, last_row_id: 99 } };
        },
      };
      return statement;
    },
  };
}

function env(db, overrides = {}) {
  return {
    DB: db,
    SESSION_SECRET: SECRET,
    INBOX_PASSWORD_HASH: "placeholder",
    MAIL_DOMAIN: "example.com",
    MAIN_ADDRESS: "utama@example.com",
    ACCEPT_MODE: "catchall",
    ROUTING_MODE: "root_catchall",
    RETENTION_DAYS: "30",
    ...overrides,
  };
}

async function setupEnv(db, code = "kode-setup-rahasia-untuk-tes") {
  return env(db, {
    INBOX_PASSWORD_HASH: "",
    SETUP_CODE_HASH: await sha256Base64Url(code),
  });
}

function setupRequest(body, origin = "https://inbox.example.com") {
  return new Request("https://inbox.example.com/api/setup", {
    method: "POST",
    headers: { "content-type": "application/json", origin },
    body: JSON.stringify(body),
  });
}

async function authHeaders() {
  const token = await createSession(SECRET, 600);
  return {
    cookie: `__Host-inbox_session=${token}`,
    "x-csrf-token": await csrfToken(SECRET, token),
    "content-type": "application/json",
  };
}

test("orang tanpa login tidak bisa membuat alias", async () => {
  const db = fakeDb();
  const response = await worker.fetch(
    new Request("https://inbox.example.com/api/aliases", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ prefix: "bebas.satu", label: "tes" }),
    }),
    env(db),
  );
  assert.equal(response.status, 401);
  assert.equal(db.calls.length, 0);
});

test("prefix bebas setelah login langsung tercatat claimed dengan label", async () => {
  const db = fakeDb();
  const response = await worker.fetch(
    new Request("https://inbox.example.com/api/aliases", {
      method: "POST",
      headers: await authHeaders(),
      body: JSON.stringify({ prefix: "bebas.satu", label: "toko utama" }),
    }),
    env(db),
  );
  const data = await response.json();
  assert.equal(response.status, 200);
  assert.equal(data.address, "bebas.satu@example.com");
  assert.equal(data.status, "claimed");
  assert.equal(data.label, "toko utama");
  const insert = db.calls.find((call) => call.method === "run" && call.sql.includes("INSERT INTO aliases"));
  assert.ok(insert);
  assert.deepEqual(insert.args.slice(0, 2), ["bebas.satu", "toko utama"]);
  assert.match(insert.sql, /status != 'retired'/);
});

test("alias pensiun tidak bisa dibuat lagi", async () => {
  const db = fakeDb({ alias: { status: "retired", label: "lama" }, count: 1 });
  const response = await worker.fetch(
    new Request("https://inbox.example.com/api/aliases", {
      method: "POST",
      headers: await authHeaders(),
      body: JSON.stringify({ prefix: "lama.satu" }),
    }),
    env(db),
  );
  assert.equal(response.status, 409);
  assert.equal(db.calls.some((call) => call.method === "run"), false);
});

test("label alias claimed bisa diganti", async () => {
  const db = fakeDb();
  const response = await worker.fetch(
    new Request("https://inbox.example.com/api/aliases/bebas.satu/label", {
      method: "POST",
      headers: await authHeaders(),
      body: JSON.stringify({ label: "label baru" }),
    }),
    env(db),
  );
  const data = await response.json();
  assert.equal(response.status, 200);
  assert.equal(data.label, "label baru");
  assert.ok(db.calls.some((call) => call.sql.includes("status = 'claimed'")));
});

test("email ke alias pensiun ditolak di root catch all", async () => {
  const db = fakeDb({ alias: { status: "retired" } });
  let rejected = "";
  const message = {
    to: "lama.satu@example.com",
    from: "pengirim@example.net",
    rawSize: 10,
    raw: new ReadableStream(),
    setReject(reason) { rejected = reason; },
  };
  await worker.email(message, env(db));
  assert.match(rejected, /not registered/i);
  assert.equal(db.calls.some((call) => call.sql.includes("INSERT OR IGNORE INTO emails")), false);
});

test("email catch all ke prefix baru diterima dan disimpan", async () => {
  const db = fakeDb();
  const rawText = [
    "From: Layanan <no-reply@example.net>",
    "To: baru.satu@example.com",
    "Subject: Kode verifikasi",
    "Content-Type: text/plain; charset=UTF-8",
    "",
    "Kode OTP kamu 482913.",
  ].join("\r\n");
  const bytes = new TextEncoder().encode(rawText);
  let rejected = "";
  const message = {
    to: "baru.satu@example.com",
    from: "no-reply@example.net",
    rawSize: bytes.length,
    raw: new ReadableStream({
      start(controller) {
        controller.enqueue(bytes);
        controller.close();
      },
    }),
    setReject(reason) { rejected = reason; },
  };
  await worker.email(message, env(db));
  assert.equal(rejected, "");
  const insert = db.calls.find((call) => call.sql.includes("INSERT OR IGNORE INTO emails"));
  assert.ok(insert);
  assert.equal(insert.args[0], "baru.satu@example.com");
  assert.equal(insert.args[1], "baru.satu");
  assert.equal(insert.args[6], "482913");
  assert.equal(insert.args[7], "unknown");
});


test("halaman dan API membawa header keamanan", async () => {
  const page = await worker.fetch(new Request("https://inbox.example.com/"), env(fakeDb()));
  assert.equal(page.status, 200);
  assert.match(page.headers.get("content-security-policy"), /frame-ancestors 'none'/);
  assert.match(page.headers.get("strict-transport-security"), /max-age=31536000/);
  const api = await worker.fetch(new Request("https://inbox.example.com/api/session"), env(fakeDb()));
  assert.equal(api.status, 401);
  assert.equal(api.headers.get("x-frame-options"), "DENY");
});

test("login lintas origin dan batas global ditolak sebelum hash", async () => {
  const cross = await worker.fetch(new Request("https://inbox.example.com/api/login", {
    method: "POST",
    headers: { "content-type": "application/json", origin: "https://penyerang.example" },
    body: JSON.stringify({ password: "frasa panjang unik untuk inbox" }),
  }), env(fakeDb()));
  assert.equal(cross.status, 403);

  const db = fakeDb({ loginCounts: { ip_failures: 0, global_failures: 60 } });
  const limited = await worker.fetch(new Request("https://inbox.example.com/api/login", {
    method: "POST",
    headers: { "content-type": "application/json", origin: "https://inbox.example.com" },
    body: JSON.stringify({ password: "frasa panjang unik untuk inbox" }),
  }), env(db));
  assert.equal(limited.status, 429);
  assert.equal(db.calls.some((call) => call.sql.includes("INSERT INTO login_attempts")), false);
});

test("logout mencabut sesi di database", async () => {
  const db = fakeDb();
  const response = await worker.fetch(new Request("https://inbox.example.com/api/logout", {
    method: "POST",
    headers: { ...(await authHeaders()), origin: "https://inbox.example.com" },
    body: "{}",
  }), env(db));
  assert.equal(response.status, 200);
  assert.ok(db.calls.some((call) => call.sql.includes("DELETE FROM sessions WHERE token_hash")));
});

test("mode allowlist menolak prefix yang belum dibuat", async () => {
  const db = fakeDb();
  let rejected = "";
  const message = {
    to: "belum.dibuat@example.com",
    from: "pengirim@example.net",
    rawSize: 10,
    raw: new ReadableStream(),
    setReject(reason) { rejected = reason; },
  };
  await worker.email(message, { ...env(db), ACCEPT_MODE: "allowlist" });
  assert.match(rejected, /not registered/i);
});

test("email terlalu besar dan kuota penuh ditolak sebelum disimpan", async () => {
  for (const setup of [
    { db: fakeDb(), rawSize: 2_000_001 },
    { db: fakeDb({ quota: { total: 5000, last_hour: 0, recipient_hour: 0, sender_hour: 0 } }), rawSize: 10 },
  ]) {
    let rejected = "";
    await worker.email({
      to: "utama@example.com",
      from: "pengirim@example.net",
      rawSize: setup.rawSize,
      raw: new ReadableStream(),
      setReject(reason) { rejected = reason; },
    }, env(setup.db));
    assert.ok(rejected);
    assert.equal(setup.db.calls.some((call) => call.sql.includes("INSERT OR IGNORE INTO emails")), false);
  }
});

test("status setup hanya boolean dan hanya wajib sebelum password ada", async () => {
  const codeHash = await sha256Base64Url("kode-setup-rahasia-untuk-tes");
  const cases = [
    { db: fakeDb(), overrides: { INBOX_PASSWORD_HASH: "", SETUP_CODE_HASH: codeHash }, expected: true },
    { db: fakeDb(), overrides: { INBOX_PASSWORD_HASH: "hash-env", SETUP_CODE_HASH: codeHash }, expected: false },
    {
      db: fakeDb({ settings: { inbox_password_hash: "hash-settings" } }),
      overrides: { INBOX_PASSWORD_HASH: "", SETUP_CODE_HASH: codeHash },
      expected: false,
    },
    { db: fakeDb(), overrides: { INBOX_PASSWORD_HASH: "", SETUP_CODE_HASH: "" }, expected: false },
  ];

  for (const item of cases) {
    const response = await worker.fetch(
      new Request("https://inbox.example.com/api/setup/status"),
      env(item.db, item.overrides),
    );
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { setupRequired: item.expected });
  }
});

test("setup pertama sukses menyimpan hash saja lalu login memakai hash settings", async () => {
  const db = fakeDb();
  const code = "kode-setup-rahasia-untuk-tes";
  const password = "frasa unik pemilik untuk membuka kotak surat";
  const response = await worker.fetch(setupRequest({
    setupCode: code,
    password,
    passwordConfirmation: password,
  }), await setupEnv(db, code));
  const text = await response.text();

  assert.equal(response.status, 200);
  assert.deepEqual(JSON.parse(text), { ok: true });
  assert.equal(text.includes(code), false);
  assert.equal(text.includes(password), false);
  assert.match(db.settings.inbox_password_hash, /^pbkdf2-sha256\$600000\$/);
  assert.equal(text.includes(db.settings.inbox_password_hash), false);
  const attemptIndex = db.calls.findIndex((call) => call.sql.includes("INSERT INTO setup_attempts"));
  const settingsIndex = db.calls.findIndex((call) => call.sql.includes("INSERT OR IGNORE INTO settings"));
  assert.ok(attemptIndex >= 0 && attemptIndex < settingsIndex);
  assert.ok(db.calls.some((call) => call.sql.includes("UPDATE setup_attempts") && call.args[0] === 1));

  const login = await worker.fetch(new Request("https://inbox.example.com/api/login", {
    method: "POST",
    headers: { "content-type": "application/json", origin: "https://inbox.example.com" },
    body: JSON.stringify({ password }),
  }), env(db, { INBOX_PASSWORD_HASH: "", SETUP_CODE_HASH: await sha256Base64Url(code) }));
  assert.equal(login.status, 200);
  assert.match(login.headers.get("set-cookie"), /^__Host-inbox_session=/);
});

test("setup menolak kode salah dan password lemah tanpa menyimpan hash", async () => {
  const code = "kode-setup-rahasia-untuk-tes";
  const strongPassword = "frasa unik pemilik untuk membuka kotak surat";

  const wrongDb = fakeDb();
  const wrong = await worker.fetch(setupRequest({
    setupCode: "kode yang salah",
    password: strongPassword,
    passwordConfirmation: strongPassword,
  }), await setupEnv(wrongDb, code));
  assert.equal(wrong.status, 401);
  assert.deepEqual(wrongDb.settings, {});
  assert.ok(wrongDb.calls.some((call) => call.sql.includes("INSERT INTO setup_attempts")));
  assert.ok(wrongDb.calls.some((call) => call.sql.includes("UPDATE setup_attempts") && call.args[0] === 0));

  for (const weakPassword of [
    "pendek123",
    "aaaaaaaaaaaaaaaaaaaa",
    "frasa inbox yang panjang dan unik sekali",
  ]) {
    const weakDb = fakeDb();
    const weak = await worker.fetch(setupRequest({
      setupCode: code,
      password: weakPassword,
      passwordConfirmation: weakPassword,
    }), await setupEnv(weakDb, code));
    assert.equal(weak.status, 400);
    assert.deepEqual(weakDb.settings, {});
  }
});

test("setup kedua ditolak dan hash settings lama tidak diganti", async () => {
  const oldHash = await hashPassword("frasa lama pemilik yang sangat unik", 100_000);
  const db = fakeDb({ settings: { inbox_password_hash: oldHash } });
  const code = "kode-setup-rahasia-untuk-tes";
  const password = "frasa baru pemilik yang sangat unik";
  const response = await worker.fetch(setupRequest({
    setupCode: code,
    password,
    passwordConfirmation: password,
  }), await setupEnv(db, code));

  assert.equal(response.status, 409);
  assert.equal(db.settings.inbox_password_hash, oldHash);
  assert.equal(db.calls.some((call) => call.sql.includes("INSERT OR IGNORE INTO settings")), false);
});

test("setup lintas origin dan rate limit ditolak", async () => {
  const code = "kode-setup-rahasia-untuk-tes";
  const password = "frasa unik pemilik untuk membuka kotak surat";
  const crossDb = fakeDb();
  const cross = await worker.fetch(
    setupRequest({ setupCode: code, password, passwordConfirmation: password }, "https://penyerang.example"),
    await setupEnv(crossDb, code),
  );
  assert.equal(cross.status, 403);
  assert.equal(crossDb.calls.length, 0);

  const limitedDb = fakeDb({ setupCounts: { setup_ip_failures: 5, setup_global_failures: 5 } });
  const limited = await worker.fetch(
    setupRequest({ setupCode: code, password, passwordConfirmation: password }),
    await setupEnv(limitedDb, code),
  );
  assert.equal(limited.status, 429);
  assert.equal(limitedDb.calls.some((call) => call.sql.includes("INSERT INTO setup_attempts")), false);
  assert.deepEqual(limitedDb.settings, {});
});

test("halaman login memuat form setup pertama dan cek status", async () => {
  const page = await worker.fetch(new Request("https://inbox.example.com/"), env(fakeDb()));
  const html = await page.text();
  assert.equal(page.status, 200);
  assert.match(html, /id="setupCard"/);
  assert.match(html, /id="setupCode"/);
  assert.match(html, /id="setupPassword"/);
  assert.match(html, /id="setupPasswordConfirmation"/);
  assert.match(html, /\/api\/setup\/status/);
  assert.match(html, /\/api\/setup/);
});


test("daftar email API membawa total untuk pagination 10 per halaman", async () => {
  const row = {
    id: 11,
    recipient: "contoh.satu@example.com",
    recipient_prefix: "contoh.satu",
    sender: "pengirim@example.net",
    sender_header: "Pengirim <pengirim@example.net>",
    subject: "Email halaman dua",
    otp: "482913",
    auth_status: "unknown",
    is_read: 0,
    received_at: 1766793600,
    preview: "Isi uji",
  };
  const db = fakeDb({ emailTotal: 23, emailRows: [row] });
  const response = await worker.fetch(
    new Request("https://inbox.example.com/api/emails?limit=10&offset=10", {
      headers: await authHeaders(),
    }),
    env(db),
  );
  const data = await response.json();
  assert.equal(response.status, 200);
  assert.equal(data.total, 23);
  assert.equal(data.limit, 10);
  assert.equal(data.offset, 10);
  assert.deepEqual(data.emails, [row]);
  assert.ok(db.calls.some((call) => call.sql.includes("COUNT(*) AS total FROM emails")));
  const listCall = db.calls.find((call) => call.sql.includes("LIMIT ? OFFSET ?"));
  assert.deepEqual(listCall.args.slice(-2), [10, 10]);
});

test("UI inbox memakai tabel compact pagination detail pengganti dan auto read", async () => {
  const page = await worker.fetch(new Request("https://inbox.example.com/"), env(fakeDb()));
  const html = await page.text();
  assert.equal(page.status, 200);
  assert.match(html, /const PAGE_SIZE = 10;/);
  assert.match(html, /id="aliasPagination"/);
  assert.match(html, /id="emailPagination"/);
  assert.match(html, /claimed\.slice\(\(aliasPage - 1\) \* PAGE_SIZE, aliasPage \* PAGE_SIZE\)/);
  assert.match(html, /params\.set\("limit", String\(PAGE_SIZE\)\)/);
  assert.match(html, /params\.set\("offset", String\(\(emailPage - 1\) \* PAGE_SIZE\)\)/);
  assert.match(html, /renderPagination\(\$\("aliasPagination"\)/);
  assert.match(html, /renderPagination\(\$\("emailPagination"\)/);
  assert.match(html, /document\.createElement\("table"\)/);
  assert.match(html, /\["Status", "status-col"\]/);
  assert.match(html, /\["Penerima", "recipient-col"\]/);
  assert.match(html, /row\.tabIndex = 0;/);
  assert.match(html, /event\.key !== "Enter"/);

  const listIndex = html.indexOf('id="emailListView"');
  const detailIndex = html.indexOf('id="detailView"');
  const appEndIndex = html.indexOf("</main>", detailIndex);
  assert.ok(listIndex >= 0 && detailIndex > listIndex && appEndIndex > detailIndex);
  assert.equal(html.includes('id="detailCard"'), false);
  assert.match(html, /function showEmailDetail\(\) \{\s+\$\("emailListView"\)\.classList\.add\("hidden"\);\s+\$\("detailView"\)\.classList\.remove\("hidden"\);/);
  assert.match(html, /id="backToList"[\s\S]*?class="spacer"[\s\S]*?id="deleteEmail"/);
  assert.match(html, /api\("\/api\/emails\/" \+ currentEmail\.id \+ "\/read", \{\s+method: "POST",\s+body: JSON\.stringify\(\{ read: true \}\)/);
  assert.match(html, /currentEmail\.is_read = 1;/);
  assert.equal(html.includes('id="toggleRead"'), false);
  assert.equal(html.includes("Tandai sudah dibaca"), false);
  assert.equal(html.includes("Tandai belum dibaca"), false);
});


test("HTTP selalu dialihkan ke HTTPS sebelum halaman atau API dibuka", async () => {
  const page = await worker.fetch(new Request("http://inbox.example.com/?x=1"), env(fakeDb()));
  assert.equal(page.status, 308);
  assert.equal(page.headers.get("location"), "https://inbox.example.com/?x=1");
  const api = await worker.fetch(new Request("http://inbox.example.com/api/login", { method: "POST" }), env(fakeDb()));
  assert.equal(api.status, 308);
  assert.equal(api.headers.get("location"), "https://inbox.example.com/api/login");
});


test("UI mobile menampilkan preview dua baris full width dengan aksen coder", async () => {
  const page = await worker.fetch(new Request("https://inbox.example.com/"), env(fakeDb()));
  const html = await page.text();
  assert.match(html, /email-preview-row/);
  assert.match(html, /mobile-preview/);
  assert.match(html, /previewCell\.colSpan = 5/);
  assert.match(html, /-webkit-line-clamp:2/);
  assert.match(html, /--code-green/);
  assert.match(html, /--code-blue/);
});


test("UI mobile memisahkan tabel alamat dan email agar teks tidak tumpang tindih", async () => {
  const page = await worker.fetch(new Request("https://inbox.example.com/"), env(fakeDb()));
  const html = await page.text();
  assert.match(html, /table\.className = "alias-table"/);
  assert.match(html, /table\.className = "email-table"/);
  assert.match(html, /\.alias-table th:nth-child\(1\)/);
  assert.match(html, /\.email-table col\.status-col/);
  assert.match(html, /\.alias-actions\{display:grid/);
  assert.match(html, /alias-controls/);
  assert.match(html, /email-controls/);
  assert.match(html, /status-col/);
  assert.match(html, /sender-address/);
});


test("tabel memakai highlight select modern hijau biru", async () => {
  const page = await worker.fetch(new Request("https://inbox.example.com/"), env(fakeDb()));
  const html = await page.text();
  assert.match(html, /\.email-row\.selected/);
  assert.match(html, /email-row:hover \+ \.email-preview-row/);
  assert.match(html, /statusPulse/);
  assert.match(html, /selectCurrentEmail/);
});


test("judul menu title case dan pagination mobile tidak overflow", async () => {
  const page = await worker.fetch(new Request("https://inbox.example.com/"), env(fakeDb()));
  const html = await page.text();
  assert.match(html, /<h2>Alamat Penerima<\/h2>/);
  assert.match(html, /<h2>Email Masuk<\/h2>/);
  assert.match(html, /Alamat Aktif/);
  assert.match(html, /page-nav/);
  assert.match(html, /page-number/);
  assert.match(html, /alias-prefix/);
  assert.doesNotMatch(html, /text-transform:uppercase/);
});


test("tabel email mobile full width sampai kanan", async () => {
  const page = await worker.fetch(new Request("https://inbox.example.com/"), env(fakeDb()));
  const html = await page.text();
  assert.match(html, /col\.email-col\{width:53%\}/);
  assert.match(html, /col\.recipient-col\{width:0;visibility:collapse\}/);
  assert.match(html, /col\.time-col\{width:19%\}/);
  assert.match(html, /createElement\("colgroup"\)/);
});


test("menu select kecil dan aksi bulk read delete tersedia", async () => {
  const page = await worker.fetch(new Request("https://inbox.example.com/"), env(fakeDb()));
  const html = await page.text();
  assert.match(html, /id="toggleSelect"/);
  assert.match(html, /id="bulkRead"/);
  assert.match(html, /id="bulkDelete"/);
  assert.match(html, /email-select-bar/);
  assert.match(html, /row-checkbox/);

  const db = fakeDb();
  const response = await worker.fetch(
    new Request("https://inbox.example.com/api/emails/bulk", {
      method: "POST",
      headers: await authHeaders(),
      body: JSON.stringify({ action: "delete", ids: [3, 3, 7] }),
    }),
    env(db),
  );
  assert.equal(response.status, 200);
  const call = db.calls.find((item) => item.sql.includes("DELETE FROM emails WHERE id IN"));
  assert.deepEqual(call.args, [3, 7]);
});


test("alamat penerima tampil di bawah alamat pengirim pada HP", async () => {
  const page = await worker.fetch(new Request("https://inbox.example.com/"), env(fakeDb()));
  const html = await page.text();
  assert.match(html, /recipient-line/);
  assert.match(html, /recipientLine\.textContent = email\.recipient/);
});
