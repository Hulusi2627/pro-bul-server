// ============================================================
//  Pro-Bul Backend — server.js
//  Node.js + Express + sql.js (SQLite) + Nodemailer
// ============================================================

const express    = require('express');
const cors       = require('cors');
const bcrypt     = require('bcryptjs');
const nodemailer = require('nodemailer');
const path       = require('path');
const fs         = require('fs');

// .env dosyasını yükle
try { require('./env-loader'); } catch(_) {}

const PORT      = process.env.PORT      || 3000;
const MAIL_HOST = process.env.MAIL_HOST || 'smtp.gmail.com';
const MAIL_PORT = process.env.MAIL_PORT || 587;
const MAIL_USER = process.env.MAIL_USER || '';
const MAIL_PASS = process.env.MAIL_PASS || '';
const MAIL_FROM = process.env.MAIL_FROM || `"Pro-Bul" <${MAIL_USER}>`;

const DB_PATH = path.join(__dirname, 'probul.db');

// ---- sql.js başlat ----
let db;
const initSql = require('sql.js');

async function initDb() {
  const SQL = await initSql();

  if (fs.existsSync(DB_PATH)) {
    const fileBuffer = fs.readFileSync(DB_PATH);
    db = new SQL.Database(fileBuffer);
  } else {
    db = new SQL.Database();
  }

  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id        INTEGER PRIMARY KEY AUTOINCREMENT,
      fullName  TEXT    NOT NULL,
      email     TEXT    NOT NULL UNIQUE,
      phone     TEXT    NOT NULL,
      password  TEXT    NOT NULL,
      photo     TEXT,
      verified  INTEGER NOT NULL DEFAULT 0,
      createdAt TEXT    NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS otp_codes (
      id        INTEGER PRIMARY KEY AUTOINCREMENT,
      email     TEXT    NOT NULL,
      code      TEXT    NOT NULL,
      type      TEXT    NOT NULL DEFAULT 'register',
      expiresAt INTEGER NOT NULL,
      used      INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS pending_users (
      email     TEXT PRIMARY KEY,
      fullName  TEXT NOT NULL,
      phone     TEXT NOT NULL,
      password  TEXT NOT NULL,
      photo     TEXT,
      createdAt TEXT NOT NULL DEFAULT (datetime('now'))
    );
  `);

  saveDb();
}

function saveDb() {
  const data = db.export();
  fs.writeFileSync(DB_PATH, Buffer.from(data));
}

function dbGet(sql, params = []) {
  const stmt = db.prepare(sql);
  stmt.bind(params);
  if (stmt.step()) {
    const row = stmt.getAsObject();
    stmt.free();
    return row;
  }
  stmt.free();
  return null;
}

function dbRun(sql, params = []) {
  db.run(sql, params);
  saveDb();
}

// ---- Mail ----
const transporter = nodemailer.createTransport({
  host: MAIL_HOST, port: Number(MAIL_PORT), secure: false,
  auth: { user: MAIL_USER, pass: MAIL_PASS }
});

async function sendOtpEmail(to, code, type = 'register') {
  const isReset  = type === 'forgot';
  const subject  = isReset ? '🔑 Pro-Bul Şifre Sıfırlama Kodu' : '✅ Pro-Bul E-posta Doğrulama';
  const title    = isReset ? 'Şifreni Sıfırla' : 'E-posta Adresini Doğrula';
  const bodyText = isReset
    ? 'Şifre sıfırlama talebinde bulundun. Aşağıdaki kodu kullan:'
    : "Pro-Bul'a hoş geldin! Hesabını aktifleştirmek için kodu gir:";

  const html = `<!DOCTYPE html><html lang="tr"><body style="margin:0;padding:0;background:#0F0E0D;font-family:Arial,sans-serif;">
    <table width="100%" cellpadding="0" cellspacing="0" style="background:#0F0E0D;padding:40px 20px;"><tr><td align="center">
    <table width="420" cellpadding="0" cellspacing="0" style="background:#1C1A18;border-radius:20px;overflow:hidden;">
    <tr><td style="background:linear-gradient(135deg,#FF5C1A,#FFD234);padding:32px;text-align:center;">
      <h1 style="margin:0;color:#0F0E0D;font-size:28px;font-weight:800;">Pro-Bul ⚽</h1>
      <p style="margin:6px 0 0;color:rgba(15,14,13,0.7);font-size:14px;">${title}</p>
    </td></tr>
    <tr><td style="padding:36px 32px;">
      <p style="color:#9A9286;font-size:15px;">${bodyText}</p>
      <div style="text-align:center;background:#242220;border-radius:16px;padding:28px;margin:0 0 28px;">
        <span style="font-size:42px;font-weight:800;letter-spacing:12px;color:#FF5C1A;font-family:monospace;">${code}</span>
      </div>
      <p style="color:#9A9286;font-size:13px;text-align:center;">⏰ Bu kod <strong style="color:#F5F0E8;">10 dakika</strong> geçerlidir.</p>
    </td></tr>
    <tr><td style="padding:0 32px 28px;text-align:center;">
      <p style="color:rgba(154,146,134,0.5);font-size:12px;">Pro-Bul · Spor Arkadaşı Bul Uygulaması</p>
    </td></tr>
    </table></td></tr></table></body></html>`;

  await transporter.sendMail({ from: MAIL_FROM, to, subject, html });
}

function generateOtp() { return String(Math.floor(100000 + Math.random() * 900000)); }

function saveOtp(email, code, type = 'register') {
  dbRun(`DELETE FROM otp_codes WHERE email = ? AND type = ?`, [email, type]);
  dbRun(`INSERT INTO otp_codes (email, code, type, expiresAt) VALUES (?, ?, ?, ?)`,
    [email, code, type, Date.now() + 10 * 60 * 1000]);
}

function validateOtp(email, code, type = 'register') {
  const row = dbGet(
    `SELECT * FROM otp_codes WHERE email = ? AND type = ? AND used = 0 ORDER BY id DESC LIMIT 1`,
    [email, type]
  );
  if (!row)                       return { ok: false, error: 'Kod bulunamadı. Yeni kod isteyin.' };
  if (row.code !== code)          return { ok: false, error: 'Kod hatalı. Tekrar deneyin.' };
  if (Date.now() > row.expiresAt) return { ok: false, error: 'Kodun süresi doldu. Yeni kod isteyin.' };
  dbRun(`UPDATE otp_codes SET used = 1 WHERE id = ?`, [row.id]);
  return { ok: true };
}

// ============================================================
async function startServer() {
  await initDb();

  const app = express();
  app.use(cors());
  app.use(express.json({ limit: '10mb' }));
  app.use(express.static(path.join(__dirname, 'public')));

  // 1. Kayıt OTP gönder
  app.post('/api/send-otp', async (req, res) => {
    try {
      const { email, phone, fullName, photo, password } = req.body;
      if (!email || !fullName || !phone || !password)
        return res.json({ ok: false, error: 'Tüm alanlar zorunludur.' });
      const existing = dbGet(`SELECT * FROM users WHERE email = ? AND verified = 1`, [email]);
      if (existing) return res.json({ ok: false, error: 'Bu e-posta adresi zaten kayıtlı.' });
      const hashed = await bcrypt.hash(password, 12);
      dbRun(`INSERT INTO pending_users (email, fullName, phone, password, photo) VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(email) DO UPDATE SET fullName=excluded.fullName, phone=excluded.phone, password=excluded.password, photo=excluded.photo`,
        [email, fullName, phone, hashed, photo || null]);
      const code = generateOtp();
      saveOtp(email, code, 'register');
      await sendOtpEmail(email, code, 'register');
      res.json({ ok: true });
    } catch (err) { console.error('[send-otp]', err); res.json({ ok: false, error: 'Sunucu hatası.' }); }
  });

  // 2. OTP doğrula
  app.post('/api/verify-otp', (req, res) => {
    try {
      const { email, code } = req.body;
      if (!email || !code) return res.json({ ok: false, error: 'E-posta ve kod gerekli.' });
      const result = validateOtp(email, code, 'register');
      if (!result.ok) return res.json(result);
      const pending = dbGet(`SELECT * FROM pending_users WHERE email = ?`, [email]);
      if (!pending) return res.json({ ok: false, error: 'Kayıt bilgileri bulunamadı.' });
      dbRun(`INSERT INTO users (email, fullName, phone, password, photo, verified) VALUES (?, ?, ?, ?, ?, 1)
             ON CONFLICT(email) DO UPDATE SET fullName=excluded.fullName, phone=excluded.phone, password=excluded.password, photo=excluded.photo, verified=1`,
        [pending.email, pending.fullName, pending.phone, pending.password, pending.photo]);
      dbRun(`DELETE FROM pending_users WHERE email = ?`, [email]);
      const user = dbGet(`SELECT id, fullName, email FROM users WHERE email = ?`, [email]);
      res.json({ ok: true, user });
    } catch (err) { console.error('[verify-otp]', err); res.json({ ok: false, error: 'Sunucu hatası.' }); }
  });

  // 3. OTP tekrar gönder
  app.post('/api/resend-otp', async (req, res) => {
    try {
      const { email } = req.body;
      if (!email) return res.json({ ok: false, error: 'E-posta adresi gerekli.' });
      const pending = dbGet(`SELECT * FROM pending_users WHERE email = ?`, [email]);
      if (!pending) return res.json({ ok: false, error: 'Bekleyen kayıt bulunamadı.' });
      const code = generateOtp();
      saveOtp(email, code, 'register');
      await sendOtpEmail(email, code, 'register');
      res.json({ ok: true });
    } catch (err) { console.error('[resend-otp]', err); res.json({ ok: false, error: 'Kod gönderilemedi.' }); }
  });

  // 4. Giriş
  app.post('/api/login', async (req, res) => {
    try {
      const { email, password } = req.body;
      if (!email || !password) return res.json({ ok: false, error: 'E-posta ve şifre gerekli.' });
      const user = dbGet(`SELECT * FROM users WHERE email = ?`, [email]);
      if (!user) return res.json({ ok: false, error: 'Bu e-posta ile kayıtlı hesap bulunamadı.' });
      if (!user.verified) return res.json({ ok: false, error: 'Hesabın henüz doğrulanmamış.' });
      const match = await bcrypt.compare(password, user.password);
      if (!match) return res.json({ ok: false, error: 'Şifre hatalı.' });
      res.json({ ok: true, user: { id: user.id, fullName: user.fullName, email: user.email } });
    } catch (err) { console.error('[login]', err); res.json({ ok: false, error: 'Sunucu hatası.' }); }
  });

  // 5. Şifre sıfırlama OTP
  app.post('/api/forgot-password', async (req, res) => {
    try {
      const { email } = req.body;
      if (!email) return res.json({ ok: false, error: 'E-posta adresi gerekli.' });
      const user = dbGet(`SELECT * FROM users WHERE email = ? AND verified = 1`, [email]);
      if (!user) return res.json({ ok: false, error: 'Bu e-posta ile kayıtlı hesap bulunamadı.' });
      const code = generateOtp();
      saveOtp(email, code, 'forgot');
      await sendOtpEmail(email, code, 'forgot');
      res.json({ ok: true });
    } catch (err) { console.error('[forgot-password]', err); res.json({ ok: false, error: 'Kod gönderilemedi.' }); }
  });

  // 6. Şifre güncelle
  app.post('/api/reset-password', async (req, res) => {
    try {
      const { email, code, newPassword } = req.body;
      if (!email || !code || !newPassword) return res.json({ ok: false, error: 'Tüm alanlar zorunludur.' });
      if (newPassword.length < 6) return res.json({ ok: false, error: 'Şifre en az 6 karakter olmalı.' });
      const result = validateOtp(email, code, 'forgot');
      if (!result.ok) return res.json(result);
      const hashed = await bcrypt.hash(newPassword, 12);
      dbRun(`UPDATE users SET password = ? WHERE email = ?`, [hashed, email]);
      res.json({ ok: true });
    } catch (err) { console.error('[reset-password]', err); res.json({ ok: false, error: 'Sunucu hatası.' }); }
  });


  // 7. Admin: Tüm kullanıcıları listele
  // Kullanım: GET http://localhost:3000/api/admin/users
  // Header:   x-admin-key: probul-admin-2024
  app.get('/api/admin/users', (req, res) => {
    try {
      const adminKey = req.headers['x-admin-key'];
      const expectedKey = process.env.ADMIN_KEY || 'probul-admin-2024';
      if (adminKey !== expectedKey)
        return res.status(401).json({ ok: false, error: 'Yetkisiz erişim.' });

      const stmt = db.prepare(`
        SELECT id, fullName, email, phone, verified, createdAt
        FROM users
        ORDER BY id DESC
      `);
      const users = [];
      while (stmt.step()) users.push(stmt.getAsObject());
      stmt.free();

      res.json({ ok: true, total: users.length, users });
    } catch (err) {
      console.error('[admin/users]', err);
      res.json({ ok: false, error: 'Sunucu hatası.' });
    }
  });

  app.get('*', (req, res) => {
    const indexPath = path.join(__dirname, 'public', 'index.html');
    if (fs.existsSync(indexPath)) res.sendFile(indexPath);
    else res.json({ ok: true, message: 'Pro-Bul API çalışıyor 🚀' });
  });

  app.listen(PORT, () => {
    console.log('');
    console.log('  ⚽  Pro-Bul Sunucu Başladı!');
    console.log(`  🌐  http://localhost:${PORT}`);
    console.log('');
    if (!MAIL_USER || !MAIL_PASS)
      console.warn('  ⚠️  UYARI: .env dosyasında MAIL_USER ve MAIL_PASS boş!\n');
  });
}

startServer().catch(console.error);
