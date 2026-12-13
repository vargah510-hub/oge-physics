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

// Безопасное добавление колонок (если база старая)
try { db.prepare('ALTER TABLE users ADD COLUMN reset_token TEXT').run(); } catch(e) {}
try { db.prepare('ALTER TABLE users ADD COLUMN reset_expires INTEGER').run(); } catch(e) {}

const app = express();
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, max: 20,
  message: { error: 'Слишком много попыток. Попробуйте через 15 минут.' }
});
const apiLimiter = rateLimit({
  windowMs: 60 * 1000, max: 120,
  message: { error: 'Слишком много запросов.' }
});

function isValidEmail(e) {
  return typeof e === 'string' && e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
}
function makeToken(user) {
  return jwt.sign({ userId: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
}
function setAuthCookie(res, token) {
  res.cookie('token', token, { httpOnly: true, secure: IS_PROD, sameSite: 'lax', maxAge: 7*24*60*60*1000, path: '/' });
}
function authRequired(req, res, next) {
  const token = req.cookies.token;
  if (!token) return res.status(401).json({ error: 'Требуется авторизация' });
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.userId = payload.userId;
    next();
  } catch {
    res.clearCookie('token');
    res.status(401).json({ error: 'Сессия истекла' });
  }
}
function maskEmail(email) {
  const [local, domain] = email.split('@');
  if (!domain) return email;
  const masked = local.length <= 2 ? local[0] + '*' : local[0] + '*'.repeat(Math.min(local.length - 2, 6)) + local[local.length - 1];
  return masked + '@' + domain;
}

app.post('/api/auth/register', authLimiter, async (req, res) => {
  try {
    const { email, password, username } = req.body || {};
    if (!isValidEmail(email)) return res.status(400).json({ error: 'Некорректный email' });
    if (typeof password !== 'string' || password.length < 8) return res.status(400).json({ error: 'Пароль должен быть от 8 символов' });
    if (!username || username.length < 3 || username.length > 20) return res.status(400).json({ error: 'Никнейм должен быть от 3 до 20 символов' });
    
    const normalized = email.trim().toLowerCase();
    const nick = username.trim();
    
    if (db.prepare('SELECT id FROM users WHERE email = ?').get(normalized)) return res.status(409).json({ error: 'Этот email уже занят' });
    if (db.prepare('SELECT id FROM users WHERE username = ?').get(nick)) return res.status(409).json({ error: 'Этот никнейм уже занят' });
    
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
    if (!email || !password) return res.status(400).json({ error: 'Введите email и пароль' });
    const normalized = email.trim().toLowerCase();
    const user = db.prepare('SELECT id, email, username, password_hash, created_at FROM users WHERE email = ?').get(normalized);
    if (!user) { await bcrypt.hash('dummy', 12); return res.status(401).json({ error: 'Неверный email или пароль' }); }
    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: 'Неверный email или пароль' });
    
    const userPayload = { id: user.id, email: user.email, username: user.username };
    setAuthCookie(res, makeToken(userPayload));
    res.json({ success: true, user: { email: user.email, username: user.username, createdAt: user.created_at } });
  } catch (e) { res.status(500).json({ error: 'Ошибка сервера' }); }
});

app.post('/api/auth/logout', (req, res) => { res.clearCookie('token'); res.json({ success: true }); });

app.get('/api/auth/me', authRequired, (req, res) => {
  const user = db.prepare('SELECT email, username, created_at FROM users WHERE id = ?').get(req.userId);
  if (!user) { res.clearCookie('token'); return res.status(401).json({ error: 'Пользователь не найден' }); }
  const prog = db.prepare('SELECT data, xp FROM progress WHERE user_id = ?').get(req.userId);
  res.json({ 
    user: { email: user.email, username: user.username, createdAt: user.created_at }, 
    progress: prog ? JSON.parse(prog.data) : {}, 
    xp: prog ? prog.xp : 0 
  });
});

// ВОССТАНОВЛЕНИЕ ПАРОЛЯ
app.post('/api/auth/forgot-password', authLimiter, async (req, res) => {
  try {
    const { email } = req.body || {};
    if (!isValidEmail(email)) return res.status(400).json({ error: 'Некорректный email' });
    const normalized = email.trim().toLowerCase();
    const user = db.prepare('SELECT id, username FROM users WHERE email = ?').get(normalized);
    
    // Из соображений безопасности всегда говорим "Письмо отправлено", даже если email нет
    if (user) {
      const token = crypto.randomBytes(32).toString('hex');
      const expires = Date.now() + 3600000; // 1 час
      db.prepare('UPDATE users SET reset_token = ?, reset_expires = ? WHERE id = ?').run(token, expires, user.id);
      
      const resetLink = `${req.protocol}://${req.get('host')}/?reset_token=${token}`;
      
      // ЗДЕСЬ ДОЛЖЕН БЫТЬ КОД ОТПРАВКИ ПИСЬМА (Nodemailer, SendGrid, Resend и т.д.)
      // Пока выводим в логи сервера (смотрите Railway -> Deploy Logs)
      console.log(`\n========================================`);
      console.log(`🔑 ССЫЛКА ДЛЯ СБРОСА ПАРОЛЯ ДЛЯ ${normalized}:`);
      console.log(`${resetLink}`);
      console.log(`========================================\n`);
    }
    res.json({ success: true, message: 'Если аккаунт существует, ссылка отправлена.' });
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
    if (typeof progress !== 'object' || progress === null || typeof xp !== 'number' || xp < 0 || xp > 50000) return res.status(400).json({ error: 'Некорректные данные' });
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
    const leaderboard = rows.map((row, idx) => ({ rank: idx + 1, username: row.username || 'Скрытый', xp: row.xp || 0, isMe: row.id === myUserId }));
    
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
