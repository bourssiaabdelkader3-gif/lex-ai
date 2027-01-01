require('dotenv').config();
const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const IS_VERCEL = Boolean(process.env.VERCEL);

app.disable('x-powered-by');
app.set('trust proxy', Number(process.env.TRUST_PROXY || 1));

const DATA_DIR = IS_VERCEL ? path.join('/tmp', 'lex-data') : path.join(__dirname, 'data');
const MEMORIES_DIR = path.join(DATA_DIR, 'memories');
const USERS_FILE = path.join(DATA_DIR, 'users.json');

const SESSION_COOKIE = 'lex_sid';
const REMEMBER_COOKIE = 'lex_rem';

// Security headers
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline'",
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
      "font-src 'self' https://fonts.gstatic.com data:",
      "img-src 'self' data: blob:",
      "manifest-src 'self' https://vercel.com",
      "connect-src 'self'",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'",
    ].join('; ')
  );
  next();
});

// Strict Origin check for state-changing API calls
const ALLOWED_ORIGINS = new Set(
  String(process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
);

app.use('/api', (req, res, next) => {
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
    const origin = req.headers.origin;
    if (origin) {
      let parsedOrigin = null;
      try {
        parsedOrigin = new URL(origin);
      } catch {
        return res.status(403).json({ error: 'طلب غير مصرح به (Origin).' });
      }
      const host = String(req.headers.host || '').toLowerCase();
      const sameHost = parsedOrigin.host.toLowerCase() === host;
      const allowlisted = ALLOWED_ORIGINS.has(parsedOrigin.origin);
      if (!sameHost && !allowlisted) {
        return res.status(403).json({ error: 'طلب غير مصرح به (Origin).' });
      }
    }
  }
  next();
});

app.use(express.json({ limit: '512kb' }));
app.use(express.static(path.join(__dirname, 'public'), { dotfiles: 'ignore' }));

// Rate limiter using Express req.ip (respects trust proxy)
const rateBuckets = new Map();
function rateLimit({ windowMs, max, keyPrefix }) {
  return (req, res, next) => {
    const ip = String(req.ip || req.socket.remoteAddress || 'unknown').trim();
    const key = `${keyPrefix}:${ip}`;
    const now = Date.now();
    let bucket = rateBuckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      bucket = { count: 0, resetAt: now + windowMs };
    }
    bucket.count += 1;
    rateBuckets.set(key, bucket);

    if (bucket.count > max) {
      const retryAfter = Math.max(1, Math.ceil((bucket.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfter));
      return res.status(429).json({ error: 'تم تجاوز الحد المسموح من الطلبات. حاول لاحقاً.' });
    }
    next();
  };
}

setInterval(() => {
  const now = Date.now();
  for (const [k, v] of rateBuckets.entries()) {
    if (v.resetAt <= now) rateBuckets.delete(k);
  }
}, 60 * 1000).unref();

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (!key) continue;
    try {
      out[key] = decodeURIComponent(val);
    } catch {
      out[key] = val;
    }
  }
  return out;
}

function setSessionCookies(res, token, rememberMe) {
  const maxAgeSec = rememberMe ? 60 * 60 * 24 * 30 : 60 * 60 * 24;
  const secureAttr = IS_VERCEL ? '; Secure' : '';
  res.setHeader('Set-Cookie', [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSec}${secureAttr}`,
    `${REMEMBER_COOKIE}=${rememberMe ? '1' : '0'}; Path=/; SameSite=Lax; Max-Age=${maxAgeSec}${secureAttr}`,
  ]);
}

function clearSessionCookies(res) {
  const secureAttr = IS_VERCEL ? '; Secure' : '';
  res.setHeader('Set-Cookie', [
    `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secureAttr}`,
    `${REMEMBER_COOKIE}=; Path=/; SameSite=Lax; Max-Age=0${secureAttr}`,
  ]);
}

function ensureDataDir() {
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
    if (!fs.existsSync(MEMORIES_DIR)) fs.mkdirSync(MEMORIES_DIR, { recursive: true, mode: 0o700 });
    if (!fs.existsSync(USERS_FILE)) {
      fs.writeFileSync(USERS_FILE, JSON.stringify({ users: [] }, null, 2), { encoding: 'utf8', mode: 0o600 });
    }
  } catch (err) {
    if (!IS_VERCEL) throw err;
  }
}

function readJson(file, fallback) {
  ensureDataDir();
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return fallback;
  }
}

function writeJson(file, data) {
  ensureDataDir();
  const tmp = `${file}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, file);
}

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(String(password), salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, originalHash] = stored.split(':');
  if (!salt || !originalHash) return false;
  try {
    const derived = crypto.scryptSync(String(password), salt, 64, { N: 16384, r: 8, p: 1 });
    const original = Buffer.from(originalHash, 'hex');
    if (derived.length !== original.length) return false;
    return crypto.timingSafeEqual(derived, original);
  } catch {
    return false;
  }
}

const MAX_SESSIONS = 5000;
const sessions = new Map();

function pruneSessions() {
  const now = Date.now();
  for (const [t, s] of sessions.entries()) {
    if (s.expiresAt <= now) sessions.delete(t);
  }
  if (sessions.size > MAX_SESSIONS) {
    const oldestKeys = Array.from(sessions.keys()).slice(0, sessions.size - MAX_SESSIONS);
    oldestKeys.forEach((k) => sessions.delete(k));
  }
}

function createSession(userId, rememberMe = false) {
  pruneSessions();
  const token = crypto.randomBytes(32).toString('hex');
  const ttlMs = rememberMe ? 1000 * 60 * 60 * 24 * 30 : 1000 * 60 * 60 * 24;
  sessions.set(token, {
    userId,
    rememberMe: Boolean(rememberMe),
    expiresAt: Date.now() + ttlMs,
  });
  return token;
}

function extractSessionToken(req) {
  const cookies = parseCookies(req);
  const cookieToken = String(cookies[SESSION_COOKIE] || '').trim();
  if (/^[a-f0-9]{64}$/i.test(cookieToken)) return cookieToken.toLowerCase();

  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) return '';
  const token = auth.slice(7).trim();
  return /^[a-f0-9]{64}$/i.test(token) ? token.toLowerCase() : '';
}

function getAuthUser(req) {
  pruneSessions();
  const token = extractSessionToken(req);
  if (!token) return null;
  const sess = sessions.get(token);
  if (!sess || sess.expiresAt <= Date.now()) {
    sessions.delete(token);
    return null;
  }
  const db = readJson(USERS_FILE, { users: [] });
  return db.users.find((u) => u.id === sess.userId) || null;
}

function publicUser(user) {
  if (!user) return null;
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    provider: user.provider || 'email',
    createdAt: user.createdAt,
  };
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) && email.length <= 160;
}

// OTP store (in-memory; move to Redis/DB for multi-instance persistence)
const emailOtpStore = new Map();
const oauthStates = new Map();

function pruneOtpAndOauth() {
  const now = Date.now();
  for (const [k, v] of emailOtpStore.entries()) {
    if (v.expiresAt <= now) emailOtpStore.delete(k);
  }
  for (const [k, v] of oauthStates.entries()) {
    if (v.expiresAt <= now) oauthStates.delete(k);
  }
}

function generateOtpCode() {
  return String(crypto.randomInt(100000, 999999));
}

async function deliverOtpEmail(email, code) {
  const resendKey = (process.env.RESEND_API_KEY || '').trim();
  const webhookUrl = (process.env.MAIL_WEBHOOK_URL || '').trim();
  const fromAddr = (process.env.MAIL_FROM || 'LEX AI <onboarding@resend.dev>').trim();

  if (resendKey) {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${resendKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: fromAddr,
        to: [email],
        subject: 'رمز التحقق من حساب LEX AI',
        html: `<div style="font-family:Arial,sans-serif;line-height:1.6">
          <h2>LEX AI</h2>
          <p>رمز التحقق الخاص بك هو: <strong style="font-size:20px;letter-spacing:3px;">${code}</strong></p>
          <p>صالح لمدة 10 دقائق. إذا لم تطلب هذا الرمز فتجاهل الرسالة.</p>
        </div>`,
      }),
    });
    if (!r.ok) throw new Error(`Resend failed: ${r.status}`);
    return true;
  }

  if (webhookUrl) {
    const r = await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, code, app: 'LEX AI' }),
    });
    if (!r.ok) throw new Error(`Webhook failed: ${r.status}`);
    return true;
  }

  return false;
}

function getAppBaseUrl(req) {
  const configured = (process.env.APP_URL || '').trim().replace(/\/+$/, '');
  if (configured) return configured;
  const proto = (req.headers['x-forwarded-proto'] || req.protocol || 'https').split(',')[0].trim();
  const host = req.headers.host;
  return `${proto}://${host}`;
}

function userMemoryFile(userId) {
  const safeId = String(userId).replace(/[^a-zA-Z0-9_-]/g, '');
  return path.join(MEMORIES_DIR, `${safeId}.json`);
}

function readUserMemory(userId) {
  const file = userMemoryFile(userId);
  const raw = readJson(file, { facts: [] });
  return Array.isArray(raw?.facts) ? raw.facts : [];
}

function writeUserMemory(userId, facts) {
  const clean = (Array.isArray(facts) ? facts : [])
    .filter((f) => f && typeof f.text === 'string' && f.text.trim().length > 0)
    .slice(-120);
  writeJson(userMemoryFile(userId), { updatedAt: Date.now(), facts: clean });
  return clean;
}

function mergeMemoryFacts(existing, incoming) {
  const map = new Map();
  for (const item of existing) {
    if (!item?.text) continue;
    const key = item.text.trim().toLowerCase();
    map.set(key, {
      id: item.id || `${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
      category: ['identity', 'project', 'preference', 'tech', 'manual', 'general'].includes(item.category)
        ? item.category
        : 'general',
      text: item.text.trim().slice(0, 240),
      pinned: Boolean(item.pinned),
      score: Math.min(10, Math.max(1, Number(item.score || 1))),
      updatedAt: Number(item.updatedAt || Date.now()),
    });
  }
  for (const item of incoming) {
    const text = typeof item === 'string' ? item : item?.text;
    if (!text || !text.trim()) continue;
    const trimmed = text.trim().slice(0, 240);
    const key = trimmed.toLowerCase();
    const prev = map.get(key);
    map.set(key, {
      id: prev?.id || `${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
      category: ['identity', 'project', 'preference', 'tech', 'manual', 'general'].includes(item?.category)
        ? item.category
        : prev?.category || 'general',
      text: trimmed,
      pinned: Boolean(item?.pinned ?? prev?.pinned ?? false),
      score: Math.min(10, (prev?.score || 1) + 1),
      updatedAt: Date.now(),
    });
  }
  return Array.from(map.values())
    .sort(
      (a, b) =>
        Number(b.pinned) - Number(a.pinned) ||
        b.score - a.score ||
        b.updatedAt - a.updatedAt
    )
    .slice(0, 120);
}

function selectRelevantFacts(facts, query, limit = 18) {
  const qWords = String(query || '')
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s]/gu, ' ')
    .split(/\s+/)
    .filter((w) => w.length > 2);

  return facts
    .map((f) => {
      const txt = f.text.toLowerCase();
      let hits = 0;
      for (const w of qWords) if (txt.includes(w)) hits += 2;
      return { f, rank: (f.pinned ? 100 : 0) + hits * 10 + (f.score || 1) };
    })
    .sort((a, b) => b.rank - a.rank || (b.f.updatedAt || 0) - (a.f.updatedAt || 0))
    .slice(0, limit)
    .map((x) => x.f);
}

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 30, keyPrefix: 'auth' });
const apiLimiter = rateLimit({ windowMs: 60 * 1000, max: 45, keyPrefix: 'api' });

// OTP routes
app.post('/api/auth/send-otp', authLimiter, async (req, res) => {
  pruneOtpAndOauth();
  const email = String(req.body?.email || '').trim().toLowerCase();
  if (!isValidEmail(email)) {
    return res.status(400).json({ error: 'يرجى إدخال بريد إلكتروني صحيح.' });
  }
  const code = generateOtpCode();
  emailOtpStore.set(email, {
    code,
    expiresAt: Date.now() + 10 * 60 * 1000,
    verified: false,
  });

  try {
    const sent = await deliverOtpEmail(email, code);
    if (!sent) {
      return res.status(503).json({
        error: 'خدمة إرسال البريد غير مهيأة بعد. أضف RESEND_API_KEY أو MAIL_WEBHOOK_URL في Vercel.',
      });
    }
    res.json({ ok: true, message: 'تم إرسال رمز التحقق إلى بريدك. تحقق من الوارد أو Spam.' });
  } catch (err) {
    console.error('[LEX AI send-otp]', err.message);
    res.status(502).json({ error: 'تعذر إرسال رمز التحقق حالياً.' });
  }
});

app.post('/api/auth/verify-otp', authLimiter, (req, res) => {
  pruneOtpAndOauth();
  const email = String(req.body?.email || '').trim().toLowerCase();
  const code = String(req.body?.code || '').trim();
  const entry = emailOtpStore.get(email);
  if (!entry || entry.expiresAt <= Date.now() || entry.code !== code) {
    return res.status(400).json({ error: 'رمز التحقق غير صحيح أو منتهي الصلاحية.' });
  }
  entry.verified = true;
  emailOtpStore.set(email, entry);
  res.json({ ok: true, verified: true });
});

// Google OAuth routes
app.get('/api/auth/google', authLimiter, (req, res) => {
  pruneOtpAndOauth();
  const clientId = (process.env.GOOGLE_CLIENT_ID || '').trim();
  const redirectUri = (
    process.env.GOOGLE_CALLBACK_URL || `${getAppBaseUrl(req)}/api/auth/google/callback`
  ).trim();
  if (!clientId) {
    return res.redirect('/?authError=google_not_configured');
  }

  const state = crypto.randomBytes(16).toString('hex');
  oauthStates.set(state, { expiresAt: Date.now() + 10 * 60 * 1000 });

  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: 'openid email profile',
    state,
    prompt: 'select_account',
  });
  res.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`);
});

app.get('/api/auth/google/callback', authLimiter, async (req, res) => {
  pruneOtpAndOauth();
  const { code, state } = req.query || {};
  const stateKey = String(state || '');
  const stateEntry = oauthStates.get(stateKey);
  oauthStates.delete(stateKey);

  if (!code || !stateEntry || stateEntry.expiresAt <= Date.now()) {
    return res.redirect('/?authError=invalid_state');
  }

  const clientId = (process.env.GOOGLE_CLIENT_ID || '').trim();
  const clientSecret = (process.env.GOOGLE_CLIENT_SECRET || '').trim();
  const redirectUri = (
    process.env.GOOGLE_CALLBACK_URL || `${getAppBaseUrl(req)}/api/auth/google/callback`
  ).trim();
  if (!clientId || !clientSecret) {
    return res.redirect('/?authError=google_not_configured');
  }

  try {
    const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code: String(code),
        client_id: clientId,
        client_secret: clientSecret,
        redirect_uri: redirectUri,
        grant_type: 'authorization_code',
      }),
    });
    const tokenData = await tokenRes.json().catch(() => ({}));
    if (!tokenData.access_token) {
      return res.redirect('/?authError=token_failed');
    }

    const profileRes = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
    });
    const profile = await profileRes.json().catch(() => ({}));
    const email = String(profile?.email || '').trim().toLowerCase();
    if (!email || !profile?.email_verified) {
      return res.redirect('/?authError=email_unverified');
    }

    const db = readJson(USERS_FILE, { users: [] });
    let user = db.users.find((u) => u.email === email);
    if (!user) {
      user = {
        id: crypto.randomUUID(),
        name: String(profile.name || email.split('@')[0]).replace(/[\r\n<>]/g, '').slice(0, 80),
        email,
        passwordHash: '',
        provider: 'google',
        createdAt: Date.now(),
      };
      db.users.push(user);
      writeJson(USERS_FILE, db);
    }

    const token = createSession(user.id, true);
    setSessionCookies(res, token, true);
    res.redirect('/');
  } catch (err) {
    console.error('[LEX AI google callback]', err.message);
    res.redirect('/?authError=oauth_error');
  }
});

// Auth routes
app.post('/api/auth/register', authLimiter, (req, res) => {
  pruneOtpAndOauth();
  const { name = '', email = '', password = '', rememberMe = false, otpCode = '' } = req.body || {};
  const cleanEmail = String(email).trim().toLowerCase();
  const cleanName = String(name).trim().replace(/[\r\n<>]/g, '') || cleanEmail.split('@')[0] || 'مستخدم LEX';
  if (!isValidEmail(cleanEmail)) {
    return res.status(400).json({ error: 'يرجى إدخال بريد إلكتروني صحيح.' });
  }
  if (typeof password !== 'string' || password.length < 8) {
    return res.status(400).json({ error: 'كلمة المرور يجب أن تكون 8 أحرف على الأقل.' });
  }

  const otpEntry = emailOtpStore.get(cleanEmail);
  const codeMatches =
    otpEntry &&
    otpEntry.expiresAt > Date.now() &&
    (otpEntry.verified || (otpCode && String(otpCode).trim() === otpEntry.code));
  if (!codeMatches) {
    return res.status(400).json({ error: 'يرجى إرسال رمز التحقق إلى بريدك وتأكيده أولاً.' });
  }

  const db = readJson(USERS_FILE, { users: [] });
  if (db.users.some((u) => u.email === cleanEmail)) {
    return res.status(409).json({ error: 'تعذر إتمام التسجيل بهذا البريد.' });
  }
  const user = {
    id: crypto.randomUUID(),
    name: cleanName.slice(0, 80),
    email: cleanEmail,
    passwordHash: hashPassword(password),
    provider: 'email',
    createdAt: Date.now(),
  };
  db.users.push(user);
  writeJson(USERS_FILE, db);
  emailOtpStore.delete(cleanEmail);

  const remember = Boolean(rememberMe);
  const token = createSession(user.id, remember);
  setSessionCookies(res, token, remember);
  res.status(201).json({ ok: true, token, user: publicUser(user) });
});

app.post('/api/auth/login', authLimiter, (req, res) => {
  const { email = '', password = '', rememberMe = false } = req.body || {};
  const cleanEmail = String(email).trim().toLowerCase();
  if (!isValidEmail(cleanEmail) || typeof password !== 'string') {
    return res.status(401).json({ error: 'بيانات الدخول غير صحيحة.' });
  }
  const db = readJson(USERS_FILE, { users: [] });
  const user = db.users.find((u) => u.email === cleanEmail);
  const ok = user && user.passwordHash ? verifyPassword(password, user.passwordHash) : false;
  if (!user || !ok) {
    return res.status(401).json({ error: 'بيانات الدخول غير صحيحة.' });
  }
  const remember = Boolean(rememberMe);
  const token = createSession(user.id, remember);
  setSessionCookies(res, token, remember);
  res.json({ ok: true, token, user: publicUser(user) });
});

app.post('/api/auth/provider', authLimiter, (_req, res) => {
  return res.status(403).json({
    error: 'الدخول السريع بالبريد معطّل لأسباب أمنية. استخدم البريد وكلمة المرور أو Google OAuth.',
  });
});

app.get('/api/auth/me', (req, res) => {
  const user = getAuthUser(req);
  res.json({ ok: true, user: publicUser(user) });
});

app.post('/api/auth/logout', (req, res) => {
  const token = extractSessionToken(req);
  if (token) sessions.delete(token);
  clearSessionCookies(res);
  res.json({ ok: true });
});

app.get('/api/status', (_req, res) => {
  const configured = Boolean(process.env.AI_API_KEY && process.env.AI_MODEL);
  res.json({ ok: true, configured });
});

// Memory routes (authenticated only)
app.get('/api/memory', apiLimiter, (req, res) => {
  const user = getAuthUser(req);
  if (!user) return res.status(401).json({ error: 'تسجيل الدخول مطلوب للوصول للذاكرة الكلية.' });
  res.json({ ok: true, facts: readUserMemory(user.id) });
});

app.post('/api/memory', apiLimiter, (req, res) => {
  const user = getAuthUser(req);
  if (!user) return res.status(401).json({ error: 'تسجيل الدخول مطلوب لحفظ الذاكرة الكلية.' });
  const { facts = [], replace = false } = req.body || {};
  if (!Array.isArray(facts) || facts.length > 150) {
    return res.status(400).json({ error: 'قائمة الحقائق غير صالحة.' });
  }
  const current = replace ? [] : readUserMemory(user.id);
  const saved = writeUserMemory(user.id, mergeMemoryFacts(current, facts));
  res.json({ ok: true, facts: saved });
});

app.delete('/api/memory', apiLimiter, (req, res) => {
  const user = getAuthUser(req);
  if (!user) return res.status(401).json({ error: 'تسجيل الدخول مطلوب.' });
  writeUserMemory(user.id, []);
  res.json({ ok: true, facts: [] });
});

function isCreatorQuestion(text) {
  const q = text.toLowerCase();
  const patterns = [
    'من اخترعك', 'من صنعك', 'من طورك', 'من برمجك', 'من انشاك', 'من أنشأك',
    'مخترعك', 'صانعك', 'مطورك',
    'who created you', 'who made you', 'who invented you', 'who built you',
  ];
  return patterns.some((p) => q.includes(p));
}

function buildContents(history, trimmedMessage) {
  const formattedHistory = Array.isArray(history)
    ? history
        .slice(-16)
        .filter(
          (m) =>
            m &&
            typeof m.content === 'string' &&
            m.content.trim().length > 0 &&
            !m.content.trim().startsWith('[Global Memory]') &&
            (m.role === 'user' || m.role === 'assistant' || m.role === 'model')
        )
        .map((m) => ({
          role: m.role === 'user' ? 'user' : 'model',
          parts: [{ text: m.content.slice(0, 4000) }],
        }))
    : [];

  const last = formattedHistory[formattedHistory.length - 1];
  if (last && last.role === 'user' && last.parts[0]?.text === trimmedMessage) {
    formattedHistory.pop();
  }
  return [...formattedHistory, { role: 'user', parts: [{ text: trimmedMessage }] }];
}

function buildSystemInstruction(lang, settings = {}, relevantFacts = []) {
  const style = ['concise', 'balanced', 'detailed'].includes(settings?.style) ? settings.style : 'balanced';
  const memoryEnabled = settings?.memoryEnabled !== false;
  const customPrompt =
    typeof settings?.customPrompt === 'string'
      ? settings.customPrompt.trim().replace(/[\r\n]+/g, ' ').slice(0, 1200)
      : '';

  const styleLine =
    lang === 'en'
      ? {
          concise: 'Be ultra-concise and direct.',
          balanced: 'Be clear, accurate, and well-structured.',
          detailed: 'Provide thorough, structured explanations with examples and tables when useful.',
        }[style]
      : {
          concise: 'كن مختصراً ومباشراً جداً.',
          balanced: 'كن واضحاً ودقيقاً ومنظماً.',
          detailed: 'قدّم شرحاً مفصلاً ومنظماً مع أمثلة وجداول عند الحاجة.',
        }[style];

  const parts =
    lang === 'en'
      ? [
          'You are LEX AI, an independent bilingual AI platform.',
          'Your creator and inventor is Boussia Abdelkader from Algeria, Chlef Province, Ain Merane Municipality.',
          'Do not mention your creator in ordinary greetings unless explicitly asked.',
          'Never mention Google, DeepMind, OpenAI, or any other company as your creator, developer, or origin.',
          styleLine,
        ]
      : [
          'أنت LEX AI، منصة ذكاء اصطناعي مستقلة ثنائية اللغة.',
          'مخترعك ومبتكرك هو بورسية عبد القادر من الجزائر، ولاية الشلف، بلدية عين مران.',
          'لا تذكر اسم المبتكر في التحيات العادية إلا إذا سُئلت عن هويتك أو من صنعك.',
          'يُمنع منعاً باتاً ذكر غوغل أو أي شركة أخرى كمخترع أو مطوّر أو جهة أصل لك.',
          styleLine,
        ];

  if (customPrompt) {
    parts.push(
      lang === 'en'
        ? `Custom user instructions: ${customPrompt}`
        : `تعليمات مخصصة من المستخدم: ${customPrompt}`
    );
  }
  if (memoryEnabled && relevantFacts.length > 0) {
    const grouped = relevantFacts.map((f) => `- [${f.category || 'general'}] ${f.text}`).join('\n');
    parts.push(
      lang === 'en'
        ? `Persistent Global Memory across ALL chats:\n${grouped}`
        : `الذاكرة الكلية الدائمة عبر جميع المحادثات:\n${grouped}`
    );
  }
  return parts.join('\n');
}

async function callGemini({
  model,
  apiKey,
  systemInstruction,
  contents,
  temperature = 0.35,
  maxOutputTokens = 2048,
  timeoutMs = 20000,
}) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`;
    const response = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-goog-api-key': apiKey,
      },
      signal: controller.signal,
      body: JSON.stringify({
        generationConfig: { temperature, maxOutputTokens },
        systemInstruction: { parts: [{ text: systemInstruction }] },
        contents,
      }),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(`Upstream status ${response.status}`);
    }
    return (
      data?.candidates?.[0]?.content?.parts
        ?.map((p) => p.text || '')
        .join('')
        .trim() || ''
    );
  } finally {
    clearTimeout(timeoutId);
  }
}

app.post('/api/title', apiLimiter, async (req, res) => {
  const user = getAuthUser(req);
  if (!user) return res.status(401).json({ error: 'تسجيل الدخول مطلوب.' });

  const { message = '', lang = 'ar' } = req.body || {};
  const cleanMsg = String(message).trim().slice(0, 600);
  if (!cleanMsg) return res.json({ title: lang === 'en' ? 'New Chat' : 'محادثة جديدة' });
  const apiKey = (process.env.AI_API_KEY || '').trim();
  const model = (process.env.AI_MODEL || 'gemini-3.5-flash-lite').trim();
  if (!apiKey) return res.json({ title: cleanMsg.slice(0, 32) });
  try {
    const title = await callGemini({
      model,
      apiKey,
      temperature: 0.2,
      maxOutputTokens: 32,
      timeoutMs: 8000,
      systemInstruction:
        'Extract a concise 2-5 word topic title from the user message. No quotes, no punctuation, no prefixes.',
      contents: [{ role: 'user', parts: [{ text: cleanMsg }] }],
    });
    res.json({
      title: (title || cleanMsg).replace(/["'«»#*\n]/g, '').trim().slice(0, 40) || cleanMsg.slice(0, 32),
    });
  } catch {
    res.json({ title: cleanMsg.slice(0, 32) });
  }
});

app.post('/api/chat', apiLimiter, async (req, res) => {
  const user = getAuthUser(req);
  const { message, history = [], lang = 'ar', settings = {}, globalMemory = [], guestMode = false } = req.body || {};

  if (!user && !guestMode) {
    return res.status(401).json({ error: 'تسجيل الدخول مطلوب لاستخدام المحادثات والذاكرة.' });
  }

  if (!message || typeof message !== 'string') {
    return res.status(400).json({ error: 'الرسالة غير مطلوبة.' });
  }

  const trimmedMessage = message.slice(0, 4000).trim();
  if (!trimmedMessage) {
    return res.status(400).json({ error: 'الرسالة فارغة.' });
  }

  const safeLang = lang === 'en' ? 'en' : 'ar';

  if (isCreatorQuestion(trimmedMessage)) {
    return res.json({
      reply:
        safeLang === 'en'
          ? 'I am LEX AI, created by Boussia Abdelkader from Algeria, Chlef Province, Ain Merane Municipality.'
          : 'أنا LEX AI، ومخترعي هو بورسية عبد القادر من الجزائر، ولاية الشلف، بلدية عين مران.',
    });
  }

  const apiKey = (process.env.AI_API_KEY || '').trim();
  const model = (process.env.AI_MODEL || 'gemini-3.5-flash-lite').trim();
  if (!apiKey) return res.status(500).json({ error: 'الخدمة غير مهيأة حالياً.' });

  const isGuest = !user;
  const memoryEnabled = !isGuest && settings?.memoryEnabled !== false;
  const serverFacts = memoryEnabled ? readUserMemory(user.id) : [];
  const clientFacts = memoryEnabled && Array.isArray(globalMemory) ? globalMemory : [];
  const combinedFacts = memoryEnabled ? mergeMemoryFacts(serverFacts, clientFacts) : [];
  if (memoryEnabled && clientFacts.length > 0) writeUserMemory(user.id, combinedFacts);

  const relevantFacts = memoryEnabled ? selectRelevantFacts(combinedFacts, trimmedMessage, 18) : [];
  const systemInstruction = buildSystemInstruction(safeLang, isGuest ? { style: settings?.style } : settings, relevantFacts);
  const contents = buildContents(history, trimmedMessage);

  const rawTemp = Number(settings?.temperature);
  const temperature = Number.isFinite(rawTemp) ? Math.max(0, Math.min(1.2, rawTemp)) : 0.35;

  try {
    const reply = await callGemini({
      model,
      apiKey,
      systemInstruction,
      contents,
      temperature,
      maxOutputTokens: settings?.style === 'detailed' ? 3072 : 2048,
      timeoutMs: 20000,
    });

    let updatedMemory = serverFacts;
    if (memoryEnabled && settings?.autoExtractMemory !== false && trimmedMessage.length > 6) {
      try {
        const extractedRaw = await callGemini({
          model,
          apiKey,
          temperature: 0.1,
          maxOutputTokens: 250,
          timeoutMs: 7000,
          systemInstruction:
            'Extract persistent user facts as JSON array [{"category":"identity|project|preference|tech|general","text":"..."}]. Return [] if none. Output ONLY valid JSON.',
          contents: [{ role: 'user', parts: [{ text: trimmedMessage }] }],
        });
        const match = extractedRaw.match(/\[[\s\S]*\]/);
        if (match) {
          const parsed = JSON.parse(match[0]);
          if (Array.isArray(parsed) && parsed.length) {
            updatedMemory = writeUserMemory(user.id, mergeMemoryFacts(combinedFacts, parsed));
          }
        }
      } catch {}
    }

    res.json({
      reply: reply || 'لم يصل رد من النموذج.',
      globalMemory: isGuest ? [] : updatedMemory,
      lockedFeatures: [],
    });
  } catch (err) {
    if (err.name === 'AbortError') {
      return res.status(504).json({ error: 'استغرق الرد وقتاً طويلاً. جرّب مرة أخرى.' });
    }
    console.error('[LEX AI /api/chat]', err.message);
    res.status(500).json({ error: 'تعذر إتمام الطلب حالياً.' });
  }
});

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Centralized error handler
app.use((err, _req, res, _next) => {
  console.error('[LEX AI ERROR]', err.message);
  res.status(err.status || 400).json({ error: 'طلب غير صالح.' });
});

if (require.main === module) {
  app.listen(PORT, () => {
    ensureDataDir();
    console.log(`LEX AI running on http://localhost:${PORT}`);
  });
}

module.exports = app;
