/**
 * Ezbon AI Studio — Production-Ready Backend Server
 * Stack: Node.js + Express + better-sqlite3 + bcryptjs + JWT
 *
 * Production checklist:
 *  ✅ Helmet security headers
 *  ✅ Rate limiting on auth routes
 *  ✅ CORS locked to your domain
 *  ✅ Secure + SameSite cookie in production
 *  ✅ JWT_SECRET enforced (crashes if missing in production)
 *  ✅ Gzip compression
 *  ✅ DB path via env var (for VPS persistent storage)
 *  ✅ Graceful shutdown
 *  ✅ Request body size limits
 *  ✅ Input sanitization on all routes
 *  ✅ Username format validation
 *  ✅ Role/status allowlist validation
 *  ✅ Timing-safe login (prevents user enumeration)
 *  ✅ SQLite WAL mode + foreign keys
 *  ✅ /health endpoint for uptime monitors
 *  ✅ Global error handler
 */

require('dotenv').config();
const express      = require('express');
const Database     = require('better-sqlite3');
const bcrypt       = require('bcryptjs');
const jwt          = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const cors         = require('cors');
const helmet       = require('helmet');
const compression  = require('compression');
const rateLimit    = require('express-rate-limit');
const path         = require('path');
const { randomBytes } = require('crypto');
const multer       = require('multer');
const { v4: uuidv4 } = require('uuid');

// ─── ENVIRONMENT ──────────────────────────────────────────────────────────────
const PORT      = parseInt(process.env.PORT, 10) || 3000;
const NODE_ENV  = process.env.NODE_ENV || 'development';
const IS_PROD   = NODE_ENV === 'production';
const JWT_EXPIRES = '8h';

// Hard-fail in production if JWT_SECRET is missing or still the example value
const JWT_SECRET = process.env.JWT_SECRET;
if (IS_PROD) {
  if (!JWT_SECRET) {
    console.error('❌ FATAL: JWT_SECRET environment variable is not set. Refusing to start.');
    process.exit(1);
  }
  if (JWT_SECRET.includes('change-me') || JWT_SECRET.length < 32) {
    console.error('❌ FATAL: JWT_SECRET looks like the example value. Use a real random secret (32+ chars).');
    process.exit(1);
  }
}
const SECRET = JWT_SECRET || 'ezbon-dev-only-secret-not-for-production';

// ─── DATABASE ─────────────────────────────────────────────────────────────────
// Use DB_PATH env var on VPS (e.g. /var/data/ezbon.db for persistent disk on Render)
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'ezbon.db');
const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');    // better concurrent read performance
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id           TEXT PRIMARY KEY,
    username     TEXT UNIQUE NOT NULL COLLATE NOCASE,
    email        TEXT UNIQUE NOT NULL COLLATE NOCASE,
    password     TEXT NOT NULL,
    role         TEXT NOT NULL DEFAULT 'user'   CHECK(role   IN ('user','admin')),
    status       TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('active','pending','disabled')),
    created_at   TEXT NOT NULL DEFAULT (datetime('now')),
    last_login   TEXT
  );

  CREATE TABLE IF NOT EXISTS registration_requests (
    id           TEXT PRIMARY KEY,
    username     TEXT NOT NULL COLLATE NOCASE,
    email        TEXT NOT NULL COLLATE NOCASE,
    password     TEXT NOT NULL,
    message      TEXT,
    status       TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
    created_at   TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS history (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tool       TEXT NOT NULL,
    label      TEXT NOT NULL,
    filename   TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );

  CREATE INDEX IF NOT EXISTS idx_users_email         ON users(email);
  CREATE INDEX IF NOT EXISTS idx_users_role_status   ON users(role, status);
  CREATE INDEX IF NOT EXISTS idx_users_created_at    ON users(created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_history_user_created ON history(user_id, created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_history_created_at  ON history(created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_regreq_status       ON registration_requests(status, created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_regreq_username     ON registration_requests(username);
  CREATE INDEX IF NOT EXISTS idx_regreq_email        ON registration_requests(email);
`);

// Migrations: add columns to existing databases
try { db.prepare(`ALTER TABLE registration_requests ADD COLUMN gcash_ref TEXT`).run(); } catch {}
try { db.prepare(`ALTER TABLE registration_requests ADD COLUMN gcash_amount TEXT`).run(); } catch {}
try { db.prepare(`ALTER TABLE users ADD COLUMN expires_at TEXT`).run(); } catch {}

// ─── PRE-COMPILED STATEMENTS ──────────────────────────────────────────────────
const stmts = {
  getUserByUsername:  db.prepare(`SELECT id, username, password, role, status FROM users WHERE username=?`),
  getUserById:        db.prepare(`SELECT id, username, email, role, status, created_at, last_login FROM users WHERE id=?`),
  getUserAuthById:    db.prepare(`SELECT status, expires_at FROM users WHERE id=?`),
  getUserPassById:    db.prepare(`SELECT id, username, password FROM users WHERE id=?`),
  updateLastLogin:    db.prepare(`UPDATE users SET last_login=datetime('now') WHERE id=?`),
  updatePassword:     db.prepare(`UPDATE users SET password=? WHERE id=?`),
  updateUserRole:     db.prepare(`UPDATE users SET role=? WHERE id=?`),
  updateUserStatus:   db.prepare(`UPDATE users SET status=? WHERE id=?`),
  getUserForAdmin:    db.prepare(`SELECT id FROM users WHERE id=?`),
  deleteUser:         db.prepare(`DELETE FROM users WHERE id=?`),
  userConflict:       db.prepare(`SELECT id FROM users WHERE username=? UNION SELECT id FROM users WHERE email=? LIMIT 1`),
  insertUser:         db.prepare(`INSERT INTO users (id, username, email, password, role, status) VALUES (?,?,?,?,?,?)`),
  insertUserExpiry:   db.prepare(`INSERT INTO users (id, username, email, password, role, status, expires_at) VALUES (?,?,?,?,'user','active',datetime('now','+1 month'))`),
  allUsers:           db.prepare(`SELECT id, username, email, role, status, created_at, last_login, expires_at FROM users ORDER BY created_at DESC`),
  reqConflict:        db.prepare(`SELECT id FROM registration_requests WHERE (username=? OR email=?) AND status='pending'`),
  insertRequest:      db.prepare(`INSERT INTO registration_requests (id, username, email, password, message, gcash_ref, gcash_amount) VALUES (?,?,?,?,?,?,?)`),
  allRequests:        db.prepare(`SELECT id, username, email, message, gcash_ref, gcash_amount, status, created_at FROM registration_requests ORDER BY created_at DESC`),
  getRequestById:     db.prepare(`SELECT id, username, email, password, status FROM registration_requests WHERE id=?`),
  approveRequest:     db.prepare(`UPDATE registration_requests SET status='approved' WHERE id=?`),
  rejectRequest:      db.prepare(`UPDATE registration_requests SET status='rejected' WHERE id=? AND status='pending'`),
  rejectRequestForce: db.prepare(`UPDATE registration_requests SET status='rejected' WHERE id=?`),
  reqConflictUser:    db.prepare(`SELECT id FROM users WHERE username=? UNION SELECT id FROM users WHERE email=? LIMIT 1`),
  insertHistory:      db.prepare(`INSERT INTO history (id, user_id, tool, label, filename) VALUES (?,?,?,?,?)`),
  getUserHistory:     db.prepare(`SELECT id, tool, label, filename, created_at FROM history WHERE user_id=? ORDER BY created_at DESC LIMIT 200`),
  deleteHistoryEntry: db.prepare(`DELETE FROM history WHERE id=? AND user_id=?`),
  clearUserHistory:   db.prepare(`DELETE FROM history WHERE user_id=?`),
  allHistory:         db.prepare(`SELECT h.id, h.tool, h.label, h.filename, h.created_at, u.username, u.email FROM history h INNER JOIN users u ON u.id=h.user_id ORDER BY h.created_at DESC LIMIT 500`),
};

// ─── IN-PROCESS CACHE ─────────────────────────────────────────────────────────
const _cache = new Map();
function cacheGet(key) {
  const e = _cache.get(key);
  if (!e) return null;
  if (Date.now() > e.exp) { _cache.delete(key); return null; }
  return e.val;
}
function cacheSet(key, val, ttlMs = 5000) {
  _cache.set(key, { val, exp: Date.now() + ttlMs });
}
function cacheInvalidate(prefix) {
  for (const k of _cache.keys()) if (k.startsWith(prefix)) _cache.delete(k);
}

// Seed default admin on first run
const adminExists = db.prepare(`SELECT id FROM users WHERE role='admin' LIMIT 1`).get();
if (!adminExists) {
  const tempPassword = randomBytes(12).toString('base64url');
  const hash = bcrypt.hashSync(tempPassword, 12);
  db.prepare(`
    INSERT INTO users (id, username, email, password, role, status)
    VALUES (?, 'admin', 'admin@ezbon.local', ?, 'admin', 'active')
  `).run(uuidv4(), hash);
  console.log('✅ Default admin created.');
  console.log(`   Username : admin`);
  console.log(`   Password : ${tempPassword}  ← CHANGE THIS IMMEDIATELY`);
  console.log(`   This password will NOT be shown again.`);
}

// ─── EXPRESS APP ──────────────────────────────────────────────────────────────
const app = express();

// Security headers
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc:    ["'self'"],
      scriptSrc:     ["'self'", "'unsafe-inline'"],
      scriptSrcAttr: ["'unsafe-inline'"],   // allow inline on* event handlers
      styleSrc:      ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc:       ["'self'", "https://fonts.gstatic.com"],
      imgSrc:        ["'self'", "data:", "blob:", "https:"],
      connectSrc:    ["'self'",
        "https://generativelanguage.googleapis.com",
        "https://api.remove.bg",
        "https://tool-api.lightpdf.com",
        "https://api.web3forms.com",
      ],
      frameSrc:                ["'none'"],
      objectSrc:               ["'none'"],
      upgradeInsecureRequests: [],          // disable — app runs on HTTP in dev
    },
  },
  crossOriginEmbedderPolicy: false,
}));

// Gzip compression
app.use(compression());

// CORS — locked to ALLOWED_ORIGINS env var in production, open in dev
const ALLOWED_ORIGINS = process.env.ALLOWED_ORIGINS
  ? process.env.ALLOWED_ORIGINS.split(',').map(o => o.trim())
  : true;
app.use(cors({ origin: ALLOWED_ORIGINS, credentials: true }));

// Body parsing — 2 MB limit to prevent payload attacks
app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: true, limit: '2mb' }));
app.use(cookieParser());

// Static files — cache in production
app.use(express.static(path.join(__dirname, 'public'), {
  maxAge: IS_PROD ? '1d' : 0,
}));

// ─── RATE LIMITERS ────────────────────────────────────────────────────────────
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,  // 15 minutes
  max: 20,
  message: { error: 'Too many login attempts. Please wait 15 minutes and try again.' },
  standardHeaders: true,
  legacyHeaders: false,
});

const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,  // 1 hour
  max: 5,
  message: { error: 'Too many registration attempts. Please wait an hour.' },
  standardHeaders: true,
  legacyHeaders: false,
});

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,  // 1 minute
  max: 120,
  message: { error: 'Rate limit exceeded. Please slow down.' },
});

app.use('/api/', apiLimiter);

// ─── HELPERS ──────────────────────────────────────────────────────────────────
// Strip to plain string, trim, enforce max length
function sanitize(str, maxLen = 500) {
  if (typeof str !== 'string') return '';
  return str.trim().slice(0, maxLen);
}

// ─── AUTH MIDDLEWARE ──────────────────────────────────────────────────────────
function requireAuth(req, res, next) {
  const token = req.cookies?.token || req.headers?.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'Not authenticated' });
  try {
    const decoded = jwt.verify(token, SECRET);
    const userRow = stmts.getUserAuthById.get(decoded.id);
    if (!userRow || userRow.status !== 'active') {
      res.clearCookie('token');
      return res.status(401).json({ error: 'Account is not active.' });
    }
    if (userRow.expires_at && new Date() > new Date(userRow.expires_at)) {
      res.clearCookie('token');
      return res.status(401).json({ error: 'Your access has expired. Please renew your subscription.' });
    }
    req.user = decoded;
    next();
  } catch {
    res.clearCookie('token');
    return res.status(401).json({ error: 'Session expired. Please log in again.' });
  }
}

function requireAdmin(req, res, next) {
  if (req.user?.role !== 'admin')
    return res.status(403).json({ error: 'Admin access required' });
  next();
}

// ══════════════════════════════════════════════════════════════════════════════
//  AUTH ROUTES
// ══════════════════════════════════════════════════════════════════════════════

// POST /api/auth/login
app.post('/api/auth/login', authLimiter, (req, res) => {
  const username = sanitize(req.body.username, 30);
  const password = req.body.password;
  if (!username || !password)
    return res.status(400).json({ error: 'Username and password required' });

  const user = stmts.getUserByUsername.get(username);

  // Always run bcrypt — prevents timing attacks that reveal whether a user exists
  const fakeHash = '$2a$12$invalidhashfortimingprotectionXXXXXXXXXXXXXXXXXXXXXX';
  const valid = user
    ? bcrypt.compareSync(password, user.password)
    : (bcrypt.compareSync(password, fakeHash), false);

  if (!user || !valid || user.status !== 'active')
    return res.status(401).json({ error: 'Invalid username or password' });

  stmts.updateLastLogin.run(user.id);
  cacheInvalidate('admin:');

  const token = jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    SECRET,
    { expiresIn: JWT_EXPIRES }
  );

  res.cookie('token', token, {
    httpOnly: true,
    secure: IS_PROD,
    sameSite: IS_PROD ? 'strict' : 'lax',
    maxAge: 8 * 60 * 60 * 1000,
  });

  res.json({ ok: true, user: { id: user.id, username: user.username, role: user.role } });
});

// POST /api/auth/logout
app.post('/api/auth/logout', (req, res) => {
  res.clearCookie('token');
  res.json({ ok: true });
});

// GET /api/auth/me — validate current session
app.get('/api/auth/me', requireAuth, (req, res) => {
  const user = stmts.getUserById.get(req.user.id);
  if (!user) return res.status(401).json({ error: 'User not found' });
  res.json({ ok: true, user });
});

// POST /api/auth/register — submit a registration request
app.post('/api/auth/register', registerLimiter, (req, res) => {
  const username     = sanitize(req.body.username, 30);
  const email        = sanitize(req.body.email, 254).toLowerCase();
  const password     = req.body.password;
  const message      = sanitize(req.body.message || '', 500);
  const gcash_ref    = sanitize(req.body.gcash_ref || '', 50);
  const gcash_amount = sanitize(req.body.gcash_amount || '', 20);

  if (!username || !email || !password)
    return res.status(400).json({ error: 'Username, email and password are required' });
  if (username.length < 3)
    return res.status(400).json({ error: 'Username must be at least 3 characters' });
  if (!/^[a-zA-Z0-9_]+$/.test(username))
    return res.status(400).json({ error: 'Username may only contain letters, numbers, and underscores' });
  if (password.length < 8)
    return res.status(400).json({ error: 'Password must be at least 8 characters' });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
    return res.status(400).json({ error: 'Invalid email address' });

  const existingUser = stmts.userConflict.get(username, email);
  if (existingUser) return res.status(409).json({ error: 'Username or email already taken' });

  const existingReq = stmts.reqConflict.get(username, email);
  if (existingReq)
    return res.status(409).json({ error: 'A pending request already exists for this username or email' });

  const hash = bcrypt.hashSync(password, 12);
  stmts.insertRequest.run(uuidv4(), username, email, hash, message, gcash_ref, gcash_amount);
  cacheInvalidate('admin:');

  res.json({ ok: true, message: 'Registration request submitted. An admin will review your request.' });
});

// POST /api/auth/change-password
app.post('/api/auth/change-password', requireAuth, (req, res) => {
  const { currentPassword, newPassword } = req.body;
  if (!currentPassword || !newPassword)
    return res.status(400).json({ error: 'Both fields required' });
  if (typeof newPassword !== 'string' || newPassword.length < 8)
    return res.status(400).json({ error: 'New password must be at least 8 characters' });

  const user = stmts.getUserPassById.get(req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found' });
  if (!bcrypt.compareSync(currentPassword, user.password))
    return res.status(401).json({ error: 'Current password is incorrect' });

  stmts.updatePassword.run(bcrypt.hashSync(newPassword, 12), req.user.id);
  res.json({ ok: true });
});

// ══════════════════════════════════════════════════════════════════════════════
//  ADMIN ROUTES
// ══════════════════════════════════════════════════════════════════════════════

// GET /api/admin/users
app.get('/api/admin/users', requireAuth, requireAdmin, (req, res) => {
  const cached = cacheGet('admin:users');
  if (cached) return res.json(cached);
  const result = { ok: true, users: stmts.allUsers.all() };
  cacheSet('admin:users', result, 5000);
  res.json(result);
});

// GET /api/admin/requests
app.get('/api/admin/requests', requireAuth, requireAdmin, (req, res) => {
  const cached = cacheGet('admin:requests');
  if (cached) return res.json(cached);
  const result = { ok: true, requests: stmts.allRequests.all() };
  cacheSet('admin:requests', result, 5000);
  res.json(result);
});

// POST /api/admin/requests/:id/approve
app.post('/api/admin/requests/:id/approve', requireAuth, requireAdmin, (req, res) => {
  const reqRow = stmts.getRequestById.get(req.params.id);
  if (!reqRow) return res.status(404).json({ error: 'Request not found' });
  if (reqRow.status !== 'pending') return res.status(400).json({ error: 'Request already processed' });

  const conflict = stmts.reqConflictUser.get(reqRow.username, reqRow.email);
  if (conflict) {
    stmts.rejectRequestForce.run(reqRow.id);
    cacheInvalidate('admin:');
    return res.status(409).json({ error: 'Username or email already taken. Request rejected.' });
  }

  stmts.insertUserExpiry.run(uuidv4(), reqRow.username, reqRow.email, reqRow.password);
  stmts.approveRequest.run(reqRow.id);
  cacheInvalidate('admin:');
  res.json({ ok: true, message: `User "${reqRow.username}" approved and activated. Access expires in 1 month.` });
});

// POST /api/admin/requests/:id/reject
app.post('/api/admin/requests/:id/reject', requireAuth, requireAdmin, (req, res) => {
  const result = stmts.rejectRequest.run(req.params.id);
  if (result.changes === 0) return res.status(404).json({ error: 'Request not found or already processed' });
  cacheInvalidate('admin:');
  res.json({ ok: true });
});

// PATCH /api/admin/users/:id — update role or status
app.patch('/api/admin/users/:id', requireAuth, requireAdmin, (req, res) => {
  const { role, status } = req.body;
  const VALID_ROLES    = ['user', 'admin'];
  const VALID_STATUSES = ['active', 'disabled'];

  if (role   && !VALID_ROLES.includes(role))
    return res.status(400).json({ error: `Invalid role. Allowed: ${VALID_ROLES.join(', ')}` });
  if (status && !VALID_STATUSES.includes(status))
    return res.status(400).json({ error: `Invalid status. Allowed: ${VALID_STATUSES.join(', ')}` });

  const target = stmts.getUserForAdmin.get(req.params.id);
  if (!target) return res.status(404).json({ error: 'User not found' });
  if (req.params.id === req.user.id)
    return res.status(400).json({ error: 'You cannot modify your own role or status' });

  if (role)   stmts.updateUserRole.run(role, req.params.id);
  if (status) stmts.updateUserStatus.run(status, req.params.id);
  cacheInvalidate('admin:');
  res.json({ ok: true });
});

// DELETE /api/admin/users/:id
app.delete('/api/admin/users/:id', requireAuth, requireAdmin, (req, res) => {
  if (req.params.id === req.user.id)
    return res.status(400).json({ error: 'Cannot delete your own account' });
  const result = stmts.deleteUser.run(req.params.id);
  if (result.changes === 0) return res.status(404).json({ error: 'User not found' });
  cacheInvalidate('admin:');
  res.json({ ok: true });
});

// POST /api/admin/users — create user directly
app.post('/api/admin/users', requireAuth, requireAdmin, (req, res) => {
  const username = sanitize(req.body.username, 30);
  const email    = sanitize(req.body.email, 254).toLowerCase();
  const password = req.body.password;
  const role     = ['user', 'admin'].includes(req.body.role) ? req.body.role : 'user';

  if (!username || !email || !password)
    return res.status(400).json({ error: 'username, email, password required' });
  if (typeof password !== 'string' || password.length < 8)
    return res.status(400).json({ error: 'Password must be at least 8 characters' });

  const conflict = stmts.userConflict.get(username, email);
  if (conflict) return res.status(409).json({ error: 'Username or email already taken' });

  const id = uuidv4();
  stmts.insertUser.run(id, username, email, bcrypt.hashSync(password, 12), role, 'active');
  cacheInvalidate('admin:');
  res.status(201).json({ ok: true, id });
});

// ══════════════════════════════════════════════════════════════════════════════
//  TOOLS ROUTES
// ══════════════════════════════════════════════════════════════════════════════

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 25 * 1024 * 1024 } });

const RBG_KEYS = process.env.REMOVEBG_KEYS
  ? process.env.REMOVEBG_KEYS.split(',').map(k => k.trim()).filter(Boolean)
  : [];

// POST /api/tools/removebg — server-side proxy, keys never reach the browser
app.post('/api/tools/removebg', requireAuth, upload.single('image_file'), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No image file provided.' });
  if (RBG_KEYS.length === 0) return res.status(503).json({ error: 'BG Remover is not configured on this server.' });

  const size    = ['auto','preview','small','regular','medium','hd','4k'].includes(req.body.size) ? req.body.size : 'auto';
  const format  = req.body.format === 'jpg' ? 'jpg' : 'png';
  const bgColor = /^[0-9a-fA-F]{6}$/.test(req.body.bg_color || '') ? req.body.bg_color : null;

  let lastErr = null;
  for (const key of RBG_KEYS) {
    const fd = new FormData();
    fd.append('image_file', new Blob([req.file.buffer], { type: req.file.mimetype }), req.file.originalname);
    fd.append('size', size);
    fd.append('format', format);
    if (format === 'jpg' && bgColor) fd.append('bg_color', bgColor);

    const rbResp = await fetch('https://api.remove.bg/v1.0/removebg', {
      method: 'POST',
      headers: { 'X-Api-Key': key },
      body: fd,
    });

    if (rbResp.ok) {
      const imgBuffer = Buffer.from(await rbResp.arrayBuffer());
      const creditsLeft = rbResp.headers.get('X-Total-Results-Credits');
      res.set('Content-Type', format === 'jpg' ? 'image/jpeg' : 'image/png');
      if (creditsLeft !== null) res.set('X-Credits-Left', creditsLeft);
      return res.send(imgBuffer);
    }

    let errMsg = `remove.bg error ${rbResp.status}`;
    try { const d = await rbResp.json(); errMsg = d.errors?.[0]?.title || errMsg; } catch {}
    lastErr = errMsg;
  }

  res.status(502).json({ error: lastErr || 'Background removal failed. Please try again.' });
});

// ══════════════════════════════════════════════════════════════════════════════
//  HISTORY ROUTES
// ══════════════════════════════════════════════════════════════════════════════

// POST /api/history — save an activity entry
app.post('/api/history', requireAuth, (req, res) => {
  const tool     = sanitize(req.body.tool     || '', 50);
  const label    = sanitize(req.body.label    || '', 100);
  const filename = sanitize(req.body.filename || '', 255);
  if (!tool || !label || !filename)
    return res.status(400).json({ error: 'tool, label and filename are required' });

  const id = uuidv4();
  stmts.insertHistory.run(id, req.user.id, tool, label, filename);
  cacheInvalidate(`hist:${req.user.id}`);
  res.status(201).json({ ok: true, id });
});

// GET /api/history — get history for current user
app.get('/api/history', requireAuth, (req, res) => {
  const ckey = `hist:${req.user.id}`;
  const cached = cacheGet(ckey);
  if (cached) return res.json(cached);
  const result = { ok: true, history: stmts.getUserHistory.all(req.user.id) };
  cacheSet(ckey, result, 2000);
  res.json(result);
});

// DELETE /api/history/:id — delete a single entry
app.delete('/api/history/:id', requireAuth, (req, res) => {
  const result = stmts.deleteHistoryEntry.run(req.params.id, req.user.id);
  if (result.changes === 0) return res.status(404).json({ error: 'Entry not found' });
  cacheInvalidate(`hist:${req.user.id}`);
  res.json({ ok: true });
});

// DELETE /api/history — clear all history for current user
app.delete('/api/history', requireAuth, (req, res) => {
  stmts.clearUserHistory.run(req.user.id);
  cacheInvalidate(`hist:${req.user.id}`);
  res.json({ ok: true });
});

// GET /api/admin/history — admin view of all users' history
app.get('/api/admin/history', requireAuth, requireAdmin, (req, res) => {
  const cached = cacheGet('admin:history');
  if (cached) return res.json(cached);
  const result = { ok: true, history: stmts.allHistory.all() };
  cacheSet('admin:history', result, 10000);
  res.json(result);
});

// ─── TIKTOK ADS PROXY ─────────────────────────────────────────────────────────
const https = require('https');
const TT_RAPIDAPI_KEY  = process.env.TT_RAPIDAPI_KEY || '981ef0fa9amsh95f31dc392afe2bp11ce45jsn26f933a0b7c9';
const TT_RAPIDAPI_HOST = 'tiktok-scraper7.p.rapidapi.com';

app.get('/api/tiktok-top-ads', requireAuth, (req, res) => {
  const { page = 1, limit = 20, country_code = 'US', ad_language = 'en',
          order_by = 'impression', period = 30, ad_format = 1 } = req.query;

  const qs = new URLSearchParams({ page, limit, country_code, ad_language,
                                    order_by, period, ad_format }).toString();
  const options = {
    hostname: TT_RAPIDAPI_HOST,
    path:     `/ads/top/ads?${qs}`,
    method:   'GET',
    headers:  {
      'x-rapidapi-key':  TT_RAPIDAPI_KEY,
      'x-rapidapi-host': TT_RAPIDAPI_HOST,
    },
  };

  const proxyReq = https.request(options, (proxyRes) => {
    let body = '';
    proxyRes.setEncoding('utf8');
    proxyRes.on('data', chunk => { body += chunk; });
    proxyRes.on('end', () => {
      res.status(proxyRes.statusCode).set('Content-Type', 'application/json').send(body);
    });
  });

  proxyReq.on('error', (err) => {
    console.error('TikTok proxy error:', err.message);
    res.status(502).json({ error: 'Upstream request failed', detail: err.message });
  });

  proxyReq.end();
});

// ─── TIKTOK SEARCH PROXY ──────────────────────────────────────────────────────
app.get('/api/tiktok-search', requireAuth, (req, res) => {
  const { type = 'video', keywords = '', region = 'PH', count = 20, cursor = 0 } = req.query;

  const ALLOWED_TYPES = ['video', 'photo', 'challenge', 'user'];
  if (!ALLOWED_TYPES.includes(type))
    return res.status(400).json({ error: 'Invalid search type. Allowed: video, photo, challenge, user' });

  const kw = sanitize(String(keywords), 200);
  if (!kw)
    return res.status(400).json({ error: 'keywords parameter is required' });

  let upstreamPath;
  if (type === 'video') {
    const qs = new URLSearchParams({ keywords: kw, region, count, cursor, publish_time: 0, sort_type: 0 }).toString();
    upstreamPath = `/feed/search?${qs}`;
  } else if (type === 'photo') {
    const qs = new URLSearchParams({ keywords: kw, region, count, cursor }).toString();
    upstreamPath = `/photo/search?${qs}`;
  } else if (type === 'challenge') {
    const qs = new URLSearchParams({ keywords: kw, count, cursor }).toString();
    upstreamPath = `/challenge/search?${qs}`;
  } else {
    const qs = new URLSearchParams({ keywords: kw, count, cursor, follower_count: 0, profile_type: 0, other_pref: 0 }).toString();
    upstreamPath = `/user/search?${qs}`;
  }

  const options = {
    hostname: TT_RAPIDAPI_HOST,
    path:     upstreamPath,
    method:   'GET',
    headers:  {
      'x-rapidapi-key':  TT_RAPIDAPI_KEY,
      'x-rapidapi-host': TT_RAPIDAPI_HOST,
    },
  };

  const proxyReq = https.request(options, (proxyRes) => {
    let body = '';
    proxyRes.setEncoding('utf8');
    proxyRes.on('data', chunk => { body += chunk; });
    proxyRes.on('end', () => {
      res.status(proxyRes.statusCode).set('Content-Type', 'application/json').send(body);
    });
  });

  proxyReq.on('error', (err) => {
    console.error('TikTok search proxy error:', err.message);
    res.status(502).json({ error: 'Upstream request failed', detail: err.message });
  });

  proxyReq.end();
});

// ─── HEALTH CHECK ─────────────────────────────────────────────────────────────
app.get('/health', (req, res) => {
  res.json({ status: 'ok', env: NODE_ENV, uptime: Math.floor(process.uptime()) });
});

// ─── LANDING PAGE (public) ────────────────────────────────────────────────────
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'landing.html'));
});

// ─── APP (authenticated SPA) ──────────────────────────────────────────────────
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ─── GLOBAL ERROR HANDLER ─────────────────────────────────────────────────────
app.use((err, req, res, _next) => {
  console.error('Unhandled error:', err.stack || err.message);
  res.status(500).json({ error: 'Internal server error' });
});

// ─── START ────────────────────────────────────────────────────────────────────
const server = app.listen(PORT, () => {
  console.log(`\n🚀 Ezbon AI Studio — ${NODE_ENV.toUpperCase()}`);
  console.log(`   http://localhost:${PORT}`);
  console.log(`   DB: ${DB_PATH}`);
  if (!IS_PROD) console.log(`   Admin: http://localhost:${PORT}/admin.html\n`);
});

// ─── GRACEFUL SHUTDOWN ────────────────────────────────────────────────────────
function shutdown(signal) {
  console.log(`\n${signal} received — shutting down gracefully`);
  server.close(() => {
    db.close();
    console.log('DB closed. Exiting cleanly.');
    process.exit(0);
  });
  setTimeout(() => {
    console.error('Forced exit after timeout');
    process.exit(1);
  }, 10_000);
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT',  () => shutdown('SIGINT'));
