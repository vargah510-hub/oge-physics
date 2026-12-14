require('dotenv').config();
const express = require('express');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cookieParser = require('cookie-parser');
const Database = require('better-sqlite3');
const crypto = require('crypto');
const nodemailer = require('nodemailer');

if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  console.error('❌ JWT_SECRET отсутствует или короче 32 символов. Задайте в .env');
  process.exit(1);
}
const JWT_SECRET = process.env.JWT_SECRET;
const IS_PROD = process.env.NODE_ENV === 'production';
const PORT = process.env.PORT || 3000;

const dbPath = process.env.DB_PATH || 'oge.db';
const db = new Database(dbPath);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL COLLATE NOCASE,
    username TEXT UNIQUE NOT NULL COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    reset_token TEXT,
    reset_expires INTEGER
  );
  CREATE TABLE IF NOT EXISTS progress (
    user_id INTEGER PRIMARY KEY,
    data TEXT NOT NULL DEFAULT '{}',
    xp INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_progress_xp ON progress(xp DESC);
`);

try { db.prepare('ALTER TABLE users ADD COLUMN reset_token TEXT').run(); } catch(e) {}
try { db.prepare('ALTER TABLE users ADD COLUMN reset_expires INTEGER').run(); } catch(e) {}

// Настройка почты (использует переменные из Railway)
const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.EMAIL_USER, // Твоя почта Gmail
    pass: process.env.EMAIL_PASS  // 16-значный пароль приложения
  }
});

const app = express();
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 20, message: { error: 'Слишком много попыток.' } });
const apiLimiter = rateLimit({ windowMs: 60 * 1000, max: 120, message: { error: 'Слишком много запросов.' } });

function isValidEmail(e) { return typeof e === 'string' && e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e); }
function makeToken(user) { return jwt.sign({ userId: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' }); }
function setAuthCookie(res, token) { res.cookie('token', token, { httpOnly: true, secure: IS_PROD, sameSite: 'lax', maxAge: 7*24*60*60*1000, path: '/' }); }
function authRequired(req, res, next) {
  const token = req.cookies.token;
  if (!token) return res.status(401).json({ error: 'Требуется авторизация' });
  try { const payload = jwt.verify(token, JWT_SECRET); req.userId = payload.userId; next(); } 
  catch { res.clearCookie('token'); res.status(401).json({ error: 'Сессия истекла' }); }
}

app.post('/api/auth/register', authLimiter, async (req, res) => {
  try {
    const { email, password, username } = req.body || {};
    if (!isValidEmail(email)) return res.status(400).json({ error: 'Некорректный email' });
    if (typeof password !== 'string' || password.length < 8) return res.status(400).json({ error: 'Пароль от 8 символов' });
    if (!username || username.length < 3) return res.status(400).json({ error: 'Никнейм от 3 символов' });
    
    const normalized = email.trim().toLowerCase();
    const nick = username.trim();
    
    if (db.prepare('SELECT id FROM users WHERE email = ?').get(normalized)) return res.status(409).json({ error: 'Email уже занят' });
    if (db.prepare('SELECT id FROM users WHERE username = ?').get(nick)) return res.status(409).json({ error: 'Никнейм уже занят' });
    
    const hash = await bcrypt.hash(password, 12);
    const now = Date.now();
    const result = db.prepare('INSERT INTO users (email, username, password_hash, created_at) VALUES (?, ?, ?, ?)').run(normalized, nick, hash, now);
    db.prepare('INSERT INTO progress (user_id, data, xp, updated_at) VALUES (?, ?, 0, ?)').run(result.lastInsertRowid, '{}', now);
    
    const user = { id: result.lastInsertRowid, email: normalized, username: nick };
    setAuthCookie(res, makeToken(user));
    res.json({ success: true, user: { email: normalized, username: nick, createdAt: now } });
  } catch (e) { res.status(500).json({ error: 'Ошибка сервера' }); }
});

app.post('/api/auth/login', authLimiter, async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) return res.status(400).json({ error: 'Введите данные' });
    const normalized = email.trim().toLowerCase();
    const user = db.prepare('SELECT id, email, username, password_hash, created_at FROM users WHERE email = ?').get(normalized);
    if (!user) { await bcrypt.hash('dummy', 12); return res.status(401).json({ error: 'Неверный email или пароль' }); }
    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: 'Неверный email или пароль' });
    
    setAuthCookie(res, makeToken(user));
    res.json({ success: true, user: { email: user.email, username: user.username, createdAt: user.created_at } });
  } catch (e) { res.status(500).json({ error: 'Ошибка сервера' }); }
});

app.post('/api/auth/logout', (req, res) => { res.clearCookie('token'); res.json({ success: true }); });

app.get('/api/auth/me', authRequired, (req, res) => {
  const user = db.prepare('SELECT email, username, created_at FROM users WHERE id = ?').get(req.userId);
  if (!user) { res.clearCookie('token'); return res.status(401).json({ error: 'Не найден' }); }
  const prog = db.prepare('SELECT data, xp FROM progress WHERE user_id = ?').get(req.userId);
  res.json({ user: { email: user.email, username: user.username, createdAt: user.created_at }, progress: prog ? JSON.parse(prog.data) : {}, xp: prog ? prog.xp : 0 });
});

app.post('/api/auth/forgot-password', authLimiter, async (req, res) => {
  try {
    const { email } = req.body || {};
    if (!isValidEmail(email)) return res.status(400).json({ error: 'Некорректный email' });
    const normalized = email.trim().toLowerCase();
    const user = db.prepare('SELECT id, username FROM users WHERE email = ?').get(normalized);
    
    if (user) {
      const token = crypto.randomBytes(32).toString('hex');
      const expires = Date.now() + 3600000;
      db.prepare('UPDATE users SET reset_token = ?, reset_expires = ? WHERE id = ?').run(token, expires, user.id);
      
      const resetLink = `https://${req.get('host')}/?reset_token=${token}`;
      
      // Если настройки почты заданы, отправляем письмо
      if (process.env.EMAIL_USER && process.env.EMAIL_PASS) {
        try {
          await transporter.sendMail({
            from: `"Академия Чародеев" <${process.env.EMAIL_USER}>`,
            to: normalized,
            subject: 'Сброс пароля в Академии Чародеев',
            html: `<h3>Привет, ${user.username}!</h3><p>Вы запросили сброс пароля. Перейдите по ссылке ниже, чтобы придумать новый пароль:</p><p><a href="${resetLink}">${resetLink}</a></p><p>Ссылка действительна 1 час.</p>`
          });
        } catch (mailError) {
          console.error('Ошибка отправки почты:', mailError);
        }
      } else {
        console.log(`\n🔑 ССЫЛКА ДЛЯ СБРОСА (настройте EMAIL_USER/EMAIL_PASS для реальной отправки): \n${resetLink}\n`);
      }
    }
    res.json({ success: true, message: 'Если аккаунт существует, письмо отправлено.' });
  } catch (e) { res.status(500).json({ error: 'Ошибка сервера' }); }
});

app.post('/api/auth/reset-password', authLimiter, async (req, res) => {
  try {
    const { token, newPassword } = req.body || {};
    if (!token || !newPassword || newPassword.length < 8) return res.status(400).json({ error: 'Некорректные данные' });
    
    const user = db.prepare('SELECT id FROM users WHERE reset_token = ? AND reset_expires > ?').get(token, Date.now());
    if (!user) return res.status(400).json({ error: 'Ссылка устарела или неверна' });
    
    const hash = await bcrypt.hash(newPassword, 12);
    db.prepare('UPDATE users SET password_hash = ?, reset_token = NULL, reset_expires = NULL WHERE id = ?').run(hash, user.id);
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: 'Ошибка сервера' }); }
});

app.post('/api/progress', authRequired, apiLimiter, (req, res) => {
  try {
    const { progress, xp } = req.body || {};
    if (typeof progress !== 'object' || typeof xp !== 'number') return res.status(400).json({ error: 'Некорректные данные' });
    const dataStr = JSON.stringify(progress);
    if (dataStr.length > 1_000_000) return res.status(400).json({ error: 'Слишком много данных' });
    db.prepare(`INSERT INTO progress (user_id, data, xp, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET data=excluded.data, xp=excluded.xp, updated_at=excluded.updated_at`).run(req.userId, dataStr, Math.floor(xp), Date.now());
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: 'Ошибка сервера' }); }
});

app.get('/api/leaderboard', apiLimiter, (req, res) => {
  try {
    const limit = Math.min(Math.max(parseInt(req.query.limit) || 100, 1), 500);
    let myUserId = null;
    const token = req.cookies.token;
    if (token) { try { myUserId = jwt.verify(token, JWT_SECRET).userId; } catch {} }

    const rows = db.prepare(`SELECT u.id, u.username, p.xp FROM users u LEFT JOIN progress p ON p.user_id = u.id ORDER BY COALESCE(p.xp, 0) DESC, u.created_at ASC LIMIT ?`).all(limit);
    const leaderboard = rows.map((row, idx) => ({ rank: idx + 1, username: row.username, xp: row.xp || 0, isMe: row.id === myUserId }));
    let myRank = null;
    if (myUserId) {
      const mine = db.prepare('SELECT COALESCE(xp, 0) as xp FROM progress WHERE user_id = ?').get(myUserId);
      const above = db.prepare('SELECT COUNT(*) as c FROM progress WHERE xp > ?').get(mine?.xp || 0);
      myRank = (above?.c || 0) + 1;
    }
    res.json({ leaderboard, myRank });
  } catch (e) { res.status(500).json({ error: 'Ошибка сервера' }); }
});

app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.listen(PORT, () => { console.log(`🚀 Сервер запущен: http://localhost:${PORT}`); });
