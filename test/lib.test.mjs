import test from "node:test";
import assert from "node:assert/strict";
import {
  createSession,
  escapeHtml,
  extractOtp,
  hashPassword,
  htmlToText,
  isAllowedRecipient,
  nextAvailableAlias,
  normalizePrefix,
  parseAddress,
  parseAuthenticationResults,
  parseMime,
  verifyPassword,
  verifySession,
} from "../src/lib.js";

test("alamat dan nama depan divalidasi ketat", () => {
  assert.deepEqual(parseAddress("Toko.Satu@Example.COM"), {
    prefix: "toko.satu",
    domain: "example.com",
    address: "toko.satu@example.com",
  });
  assert.equal(parseAddress("bukan alamat"), null);
  assert.equal(parseAddress("a..b@example.com"), null);
  assert.equal(normalizePrefix("-mulai-strip"), "");
  assert.equal(normalizePrefix("bagus_1"), "bagus_1");
});

test("mode catch all menerima banyak nama depan di satu domain", () => {
  const base = { mailDomain: "example.com", acceptMode: "catchall", routingMode: "root_catchall" };
  assert.equal(isAllowedRecipient({ ...base, recipient: "satu@example.com" }), true);
  assert.equal(isAllowedRecipient({ ...base, recipient: "dua@example.com" }), true);
  assert.equal(isAllowedRecipient({ ...base, recipient: "satu@domainlain.com" }), false);
});

test("alias pensiun ditolak juga di root catch all", () => {
  const base = {
    mailDomain: "example.com",
    acceptMode: "catchall",
    routingMode: "root_catchall",
    mainAddress: "utama@example.com",
    configAllowlist: "tetap@example.com",
    retiredPrefixes: ["lama.satu", "utama", "tetap"],
  };
  assert.equal(isAllowedRecipient({ ...base, recipient: "baru@example.com" }), true);
  assert.equal(isAllowedRecipient({ ...base, recipient: "lama.satu@example.com" }), false);
  assert.equal(isAllowedRecipient({ ...base, recipient: "utama@example.com" }), false);
  assert.equal(isAllowedRecipient({ ...base, recipient: "tetap@example.com" }), false);
});

test("mode daftar izin dan subdomain literal hanya menerima alamat terdaftar", () => {
  const base = {
    mailDomain: "tmp.example.com",
    mainAddress: "utama@tmp.example.com",
    configAllowlist: "tetap@tmp.example.com",
    registeredPrefixes: ["pool.satu"],
  };
  assert.equal(isAllowedRecipient({ ...base, acceptMode: "allowlist", routingMode: "root_catchall", recipient: "pool.satu@tmp.example.com" }), true);
  assert.equal(isAllowedRecipient({ ...base, acceptMode: "allowlist", routingMode: "root_catchall", recipient: "bebas@tmp.example.com" }), false);
  // Di subdomain literal, catch all tidak berlaku walaupun ACCEPT_MODE catchall.
  assert.equal(isAllowedRecipient({ ...base, acceptMode: "catchall", routingMode: "subdomain_literal", recipient: "bebas@tmp.example.com" }), false);
  assert.equal(isAllowedRecipient({ ...base, acceptMode: "catchall", routingMode: "subdomain_literal", recipient: "utama@tmp.example.com" }), true);
  assert.equal(isAllowedRecipient({ ...base, acceptMode: "catchall", routingMode: "subdomain_literal", recipient: "tetap@tmp.example.com" }), true);
});

test("alias pensiun tidak pernah diambil lagi", () => {
  const pool = [
    { prefix: "lama.satu", status: "retired" },
    { prefix: "dipakai.dua", status: "claimed" },
    { prefix: "bebas.tiga", status: "available" },
  ];
  assert.equal(nextAvailableAlias(pool).prefix, "bebas.tiga");
  assert.equal(nextAvailableAlias(pool.slice(0, 2)), null);
});

test("escape HTML dan HTML email menjadi teks aman", () => {
  assert.equal(escapeHtml('<img src=x onerror="alert(1)">'), "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;");
  const text = htmlToText("<p>Kode kamu <b>123456</b></p><script>alert(1)</script><p>Baris &amp; berikutnya</p>");
  assert.match(text, /Kode kamu 123456/);
  assert.doesNotMatch(text, /alert/);
  assert.match(text, /Baris & berikutnya/);
});

test("ekstraksi OTP konservatif", () => {
  assert.equal(extractOtp("Kode OTP kamu adalah 482913. Jangan berikan ke siapa pun."), "482913");
  assert.equal(extractOtp("Kode verifikasi: 123 456"), "123456");
  assert.equal(extractOtp("PIN masuk kamu 7319"), "7319");
  assert.equal(extractOtp("Total belanja Rp482913 pada tahun 2026"), "");
  assert.equal(extractOtp("Pesanan nomor 99887766 sudah dikirim"), "");
  assert.equal(extractOtp("Kode keamanan A7K9Q2 berlaku 10 menit"), "A7K9Q2");
});

test("parser MIME multipart, quoted printable, base64, dan lampiran metadata", () => {
  const raw = [
    "From: Layanan <no-reply@example.net>",
    "To: toko.satu@example.com",
    "Subject: =?UTF-8?Q?Kode_verifikasi_kamu?=",
    'Content-Type: multipart/mixed; boundary="BATAS"',
    "",
    "--BATAS",
    'Content-Type: multipart/alternative; boundary="DALAM"',
    "",
    "--DALAM",
    "Content-Type: text/plain; charset=UTF-8",
    "Content-Transfer-Encoding: quoted-printable",
    "",
    "Kode OTP kamu 482913.=0AJangan bagikan.",
    "--DALAM",
    "Content-Type: text/html; charset=UTF-8",
    "Content-Transfer-Encoding: base64",
    "",
    Buffer.from("<p>Kode OTP kamu <b>482913</b></p><script>alert(1)</script>").toString("base64"),
    "--DALAM--",
    "--BATAS",
    'Content-Type: application/pdf; name="bukti.pdf"',
    'Content-Disposition: attachment; filename="bukti.pdf"',
    "Content-Transfer-Encoding: base64",
    "",
    Buffer.from("isi pdf palsu").toString("base64"),
    "--BATAS--",
    "",
  ].join("\r\n");
  const parsed = parseMime(new TextEncoder().encode(raw));
  assert.equal(parsed.subject, "Kode verifikasi kamu");
  assert.match(parsed.text, /Kode OTP kamu 482913/);
  assert.doesNotMatch(parsed.text, /alert/);
  assert.equal(parsed.attachments.length, 1);
  assert.equal(parsed.attachments[0].filename, "bukti.pdf");
  assert.equal(parsed.attachments[0].contentType, "application/pdf");
  assert.ok(parsed.attachments[0].size > 0);
});

test("parser MIME HTML saja dan charset windows", () => {
  const html = "<html><body><p>Kode masuk: 731945</p><p>caf\xe9</p></body></html>";
  const raw = [
    "Subject: Masuk",
    "Content-Type: text/html; charset=windows-1252",
    "Content-Transfer-Encoding: quoted-printable",
    "",
    html.replace("\xe9", "=E9"),
  ].join("\n");
  const parsed = parseMime(raw);
  assert.match(parsed.text, /Kode masuk: 731945/);
  assert.match(parsed.text, /café/);
});

test("password hash diverifikasi dan password salah ditolak", async () => {
  const stored = await hashPassword("frasa panjang yang unik", 100_000);
  assert.match(stored, /^pbkdf2-sha256\$100000\$/);
  assert.equal(await verifyPassword("frasa panjang yang unik", stored), true);
  assert.equal(await verifyPassword("frasa lain", stored), false);
  assert.equal(await verifyPassword("frasa panjang yang unik", "rusak"), false);
});

test("sesi bertanda tangan menolak ubahan dan kedaluwarsa", async () => {
  const secret = "s".repeat(48);
  const token = await createSession(secret, 600, 1_700_000_000);
  const payload = await verifySession(secret, token, 1_700_000_100);
  assert.equal(payload.exp, 1_700_000_600);
  const tampered = token.slice(0, -2) + (token.endsWith("aa") ? "bb" : "aa");
  assert.equal(await verifySession(secret, tampered, 1_700_000_100), null);
  assert.equal(await verifySession("x".repeat(48), token, 1_700_000_100), null);
  assert.equal(await verifySession(secret, token, 1_700_000_601), null);
});


test("nama sistem tidak bisa menjadi alias dan emailnya ditolak", () => {
  const base = { mailDomain: "example.com", acceptMode: "catchall", routingMode: "root_catchall" };
  assert.equal(isAllowedRecipient({ ...base, recipient: "admin@example.com" }), false);
  assert.equal(isAllowedRecipient({ ...base, recipient: "postmaster@example.com" }), false);
  assert.equal(isAllowedRecipient({ ...base, recipient: "utama@example.com" }), true);
});

test("hasil autentikasi hanya dipercaya dari header pertama Cloudflare", () => {
  assert.equal(parseAuthenticationResults("mx.cloudflare.net; spf=pass; dkim=pass; dmarc=pass").status, "verified");
  assert.equal(parseAuthenticationResults("mx.cloudflare.net; spf=fail; dmarc=fail").status, "warning");
  assert.equal(parseAuthenticationResults("penyerang.example; dmarc=pass").status, "unknown");
  const raw = [
    "Authentication-Results: mx.cloudflare.net; spf=fail; dmarc=fail",
    "Authentication-Results: mx.cloudflare.net; dmarc=pass",
    "From: Layanan <no-reply@example.net>",
    "Subject: Kode",
    "Content-Type: text/plain; charset=UTF-8",
    "",
    "Kode OTP 482913",
  ].join("\r\n");
  assert.equal(parseMime(raw).authStatus, "warning");
});

test("boundary pendek dan HTML besar tetap terbatas", () => {
  const raw = [
    "Subject: Tes",
    'Content-Type: multipart/mixed; boundary="a"',
    "",
    "--a".repeat(50_000),
  ].join("\r\n");
  const parsed = parseMime(raw);
  assert.equal(parsed.text, "");
  const html = "<p>" + "x".repeat(500_000) + "</p><script>alert(1)</script>";
  assert.ok(htmlToText(html).length <= 300_000);
});

test("hash bawaan memakai total 600000 iterasi berantai", async () => {
  const stored = await hashPassword("frasa panjang unik untuk inbox pribadi");
  assert.match(stored, /^pbkdf2-sha256\$600000\$/);
  assert.equal(await verifyPassword("frasa panjang unik untuk inbox pribadi", stored), true);
});
