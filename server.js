'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT || 8080);
const HOST = process.env.HOST || '0.0.0.0';
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const AVATAR_DIR = path.join(DATA_DIR, 'avatars');
const DB_FILE = path.join(DATA_DIR, 'accounts.json');
const SECRET_FILE = path.join(DATA_DIR, '.secret');

// Permanent Supabase storage via REST API (zero external npm dependencies).
const SUPABASE_URL = (process.env.SUPABASE_URL || '').trim().replace(/\/+$/, '');
const SUPABASE_KEY = (process.env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
const USE_SUPABASE = Boolean(SUPABASE_URL && SUPABASE_KEY);

// Server-trusted admin allowlist (never writable by client requests)
const ADMIN_ALLOWLIST = new Set(
  String(process.env.VALORA_ADMIN_USERNAMES || 'admin')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
);

const USERNAME_RE = /^[a-zA-Z0-9._]{3,24}$/;
const MAX_JSON_BYTES = 8 * 1024 * 1024;
const MAX_IMAGE_BYTES = 5 * 1024 * 1024;

// Authoritative 25-ring catalog mapped to tier & required streak days
const RING_TIERS = {
  // Tier 1: Bawaan (0 days)
  matte_obsidian: { tier: 'bawaan', days: 0 },
  brushed_silver: { tier: 'bawaan', days: 0 },
  frosted_glass: { tier: 'bawaan', days: 0 },
  // Tier 2: Biasa (5 days)
  champagne_gold: { tier: 'biasa', days: 5 },
  oceanic_pulse: { tier: 'biasa', days: 5 },
  velvet_crimson: { tier: 'biasa', days: 5 },
  emerald_dew: { tier: 'biasa', days: 5 },
  // Tier 3: Langka (10 days)
  cyber_neon_circuit: { tier: 'langka', days: 10 },
  sakura_drift: { tier: 'langka', days: 10 },
  molten_magma: { tier: 'langka', days: 10 },
  arctic_frost: { tier: 'langka', days: 10 },
  amethyst_prism: { tier: 'langka', days: 10 },
  // Tier 4: Epik (21 days)
  solar_eclipse: { tier: 'epik', days: 21 },
  void_lightning: { tier: 'epik', days: 21 },
  golden_laurel_crown: { tier: 'epik', days: 21 },
  bioluminescent_reef: { tier: 'epik', days: 21 },
  liquid_mercury: { tier: 'epik', days: 21 },
  // Tier 5: Mistik (50 days)
  nebula_singularity: { tier: 'mistik', days: 50 },
  phoenix_ascension: { tier: 'mistik', days: 50 },
  chronos_astrolabe: { tier: 'mistik', days: 50 },
  ethereal_spirit_flame: { tier: 'mistik', days: 50 },
  // Tier 6: Legenda (100 days)
  celestial_sovereign: { tier: 'legenda', days: 100 },
  sovereign_dragon_coil: { tier: 'legenda', days: 100 },
  dimensional_rift: { tier: 'legenda', days: 100 },
  apex_infinity: { tier: 'legenda', days: 100 },
};

const VALID_LAYOUTS = new Set(['klasik', 'kartu', 'minimal', 'poster']);
const VALID_PATTERNS = new Set(['otomatis', 'gumpalan', 'pita', 'cincin', 'gelombang', 'titik', 'kabut']);
const VALID_BADGES = new Set(['none', 'biasa', 'langka', 'epik', 'mistik', 'legenda']);
// Flame tiers 0..9 matching Flames.DAYS in VALORA Android
const FLAME_DAYS = [0, 1, 3, 7, 14, 30, 50, 100, 200, 365];

if (!USE_SUPABASE && !process.env.VERCEL) {
  fs.mkdirSync(AVATAR_DIR, { recursive: true });
}

function loadOrCreateSecret() {
  if (process.env.VALORA_SECRET && process.env.VALORA_SECRET.length >= 16) {
    return process.env.VALORA_SECRET;
  }
  if (!USE_SUPABASE && !process.env.VERCEL && fs.existsSync(SECRET_FILE)) {
    const existing = fs.readFileSync(SECRET_FILE, 'utf8').trim();
    if (existing.length >= 16) return existing;
  }
  const generated = crypto.randomBytes(32).toString('hex');
  if (!USE_SUPABASE && !process.env.VERCEL) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(SECRET_FILE, generated, { mode: 0o600 });
  }
  return generated;
}

const TOKEN_SECRET = loadOrCreateSecret();

function resolveRole(rec) {
  if (!rec) return 'user';
  const dbRole = String(rec.role || '').trim().toLowerCase();
  const uname = String(rec.usernameLower || rec.username || '').trim().toLowerCase();
  if (dbRole === 'admin' || ADMIN_ALLOWLIST.has(uname)) return 'admin';
  return 'user';
}

function sanitizeRingId(id) {
  const clean = String(id || '').trim().toLowerCase();
  return RING_TIERS[clean] ? clean : 'matte_obsidian';
}

function parseClaimedTiers(raw) {
  if (Array.isArray(raw)) return raw.map((x) => String(x).toLowerCase());
  if (typeof raw === 'string' && raw.trim()) {
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) return parsed.map((x) => String(x).toLowerCase());
    } catch {}
  }
  return [];
}

function normalizeRecord(row) {
  if (!row) return null;
  const usernameLower = String(row.username_lower || row.usernameLower || '').toLowerCase();
  return {
    username: row.username || usernameLower,
    usernameLower,
    role: resolveRole({ role: row.role, usernameLower }),
    salt: row.salt,
    hash: row.hash,
    avatarDataUrl: row.avatar_data_url || row.avatarDataUrl || null,
    avatarFile: row.avatarFile || null,
    bannerDataUrl: row.banner_data_url || row.bannerDataUrl || null,
    bannerFile: row.bannerFile || null,
    ringId: sanitizeRingId(row.ring_id || row.ringId),
    badgeId: VALID_BADGES.has(String(row.badge_id || row.badgeId || 'none')) ? String(row.badge_id || row.badgeId || 'none') : 'none',
    layoutId: VALID_LAYOUTS.has(String(row.layout_id || row.layoutId || 'klasik')) ? String(row.layout_id || row.layoutId || 'klasik') : 'klasik',
    patternId: VALID_PATTERNS.has(String(row.pattern_id || row.patternId || 'otomatis')) ? String(row.pattern_id || row.patternId || 'otomatis') : 'otomatis',
    accentColorIndex: Math.max(0, Math.min(8, Number(row.accent_color_index ?? row.accentColorIndex ?? 0) || 0)),
    bgOpacity: Math.max(0, Math.min(1, Number(row.bg_opacity ?? row.bgOpacity ?? 0.65))),
    flameStyle: row.flame_style !== undefined && row.flame_style !== null
      ? Number(row.flame_style)
      : (row.flameStyle !== undefined && row.flameStyle !== null ? Number(row.flameStyle) : null),
    publicVisible: row.public_visible !== undefined ? Boolean(row.public_visible) : (row.publicVisible !== undefined ? Boolean(row.publicVisible) : true),
    bio: String(row.bio || '').slice(0, 160),
    streakDays: Math.max(0, Number(row.streak_days ?? row.streakDays ?? 0) || 0),
    claimedTiers: parseClaimedTiers(row.claimed_tiers ?? row.claimedTiers),
    tokenVersion: Number(row.token_version ?? row.tokenVersion ?? 1),
    createdAt: Number(row.created_at ?? row.createdAt ?? 0),
  };
}

// ---------------- Storage Layer (Supabase REST or Local JSON) ----------------

async function sbRequest(restPath, options = {}) {
  const url = `${SUPABASE_URL}/rest/v1/${restPath}`;
  const authHeaders = SUPABASE_KEY.startsWith('eyJ')
    ? { apikey: SUPABASE_KEY, Authorization: `Bearer ${SUPABASE_KEY}` }
    : { apikey: SUPABASE_KEY };
  const res = await fetch(url, {
    method: options.method || 'GET',
    headers: {
      ...authHeaders,
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(`SUPABASE_${res.status}: ${errText.slice(0, 300)}`);
  }
  const text = await res.text();
  return text ? JSON.parse(text) : null;
}

function readLocalDb() {
  try {
    if (!fs.existsSync(DB_FILE)) return { accounts: {} };
    const parsed = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    if (!parsed || typeof parsed !== 'object' || typeof parsed.accounts !== 'object') {
      return { accounts: {} };
    }
    return parsed;
  } catch {
    return { accounts: {} };
  }
}

function writeLocalDb(db) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = `${DB_FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DB_FILE);
}

async function getAccount(usernameLower) {
  if (USE_SUPABASE) {
    const rows = await sbRequest(
      `valora_accounts?username_lower=eq.${encodeURIComponent(usernameLower)}&select=*&limit=1`
    );
    const row = Array.isArray(rows) ? rows[0] : null;
    return normalizeRecord(row);
  }
  return normalizeRecord(readLocalDb().accounts[usernameLower] || null);
}

async function searchAccounts(rawQuery, rawLimit) {
  const q = String(rawQuery || '').trim().toLowerCase().replace(/[*(),%]/g, '');
  const limit = Math.max(1, Math.min(30, Number(rawLimit) || 20));
  if (USE_SUPABASE) {
    const filter = q ? `username_lower=ilike.*${encodeURIComponent(q)}*&` : '';
    const rows = await sbRequest(
      `valora_accounts?${filter}select=*&order=created_at.desc&limit=${limit}`
    );
    return (Array.isArray(rows) ? rows : []).map(normalizeRecord).filter(Boolean);
  }
  const all = Object.values(readLocalDb().accounts || {}).map(normalizeRecord).filter(Boolean);
  return all
    .filter((rec) => !q || rec.usernameLower.includes(q))
    .sort((a, b) => Number(b.createdAt || 0) - Number(a.createdAt || 0))
    .slice(0, limit);
}

async function countAccounts() {
  if (USE_SUPABASE) {
    const rows = await sbRequest('valora_accounts?select=username_lower');
    return Array.isArray(rows) ? rows.length : 0;
  }
  return Object.keys(readLocalDb().accounts).length;
}

async function createAccount(rec) {
  const role = resolveRole(rec);
  if (USE_SUPABASE) {
    const baseBody = {
      username_lower: rec.usernameLower,
      username: rec.username,
      salt: rec.salt,
      hash: rec.hash,
      avatar_data_url: null,
      token_version: rec.tokenVersion,
      created_at: rec.createdAt,
    };
    const extendedBody = {
      ...baseBody,
      role,
      ring_id: 'matte_obsidian',
      badge_id: 'none',
      layout_id: 'klasik',
      pattern_id: 'otomatis',
      accent_color_index: 0,
      bg_opacity: 0.65,
      public_visible: true,
      bio: '',
      streak_days: 0,
      claimed_tiers: '[]',
    };
    try {
      await sbRequest('valora_accounts', {
        method: 'POST',
        headers: { Prefer: 'return=minimal' },
        body: extendedBody,
      });
    } catch (err) {
      // Fallback if optional profile columns haven't been migrated yet
      if (String(err.message || '').includes('SUPABASE_400')) {
        await sbRequest('valora_accounts', {
          method: 'POST',
          headers: { Prefer: 'return=minimal' },
          body: baseBody,
        });
      } else {
        throw err;
      }
    }
    return;
  }
  const db = readLocalDb();
  db.accounts[rec.usernameLower] = { ...rec, role };
  writeLocalDb(db);
}

async function updateAccount(usernameLower, patch) {
  if (USE_SUPABASE) {
    const body = {};
    if (patch.avatarDataUrl !== undefined) body.avatar_data_url = patch.avatarDataUrl;
    if (patch.bannerDataUrl !== undefined) body.banner_data_url = patch.bannerDataUrl;
    if (patch.ringId !== undefined) body.ring_id = patch.ringId;
    if (patch.badgeId !== undefined) body.badge_id = patch.badgeId;
    if (patch.layoutId !== undefined) body.layout_id = patch.layoutId;
    if (patch.patternId !== undefined) body.pattern_id = patch.patternId;
    if (patch.accentColorIndex !== undefined) body.accent_color_index = patch.accentColorIndex;
    if (patch.bgOpacity !== undefined) body.bg_opacity = patch.bgOpacity;
    if (patch.flameStyle !== undefined) body.flame_style = patch.flameStyle;
    if (patch.publicVisible !== undefined) body.public_visible = patch.publicVisible;
    if (patch.bio !== undefined) body.bio = patch.bio;
    if (patch.streakDays !== undefined) body.streak_days = patch.streakDays;
    if (patch.claimedTiers !== undefined) body.claimed_tiers = JSON.stringify(patch.claimedTiers);
    if (patch.tokenVersion !== undefined) body.token_version = patch.tokenVersion;
    if (Object.keys(body).length === 0) return;

    await sbRequest(`valora_accounts?username_lower=eq.${encodeURIComponent(usernameLower)}`, {
      method: 'PATCH',
      headers: { Prefer: 'return=minimal' },
      body,
    });
    return;
  }
  const db = readLocalDb();
  if (db.accounts[usernameLower]) {
    Object.assign(db.accounts[usernameLower], patch);
    writeLocalDb(db);
  }
}

// ---------------- Auth Helpers ----------------

function hashPassword(password, saltHex) {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : crypto.randomBytes(16);
  const derived = crypto.scryptSync(password, salt, 32);
  return { salt: salt.toString('hex'), hash: derived.toString('hex') };
}

function verifyPassword(password, saltHex, expectedHex) {
  const actual = Buffer.from(hashPassword(password, saltHex).hash, 'hex');
  const expected = Buffer.from(expectedHex, 'hex');
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

function signToken(usernameLower, tokenVersion, role) {
  const payload = Buffer.from(
    JSON.stringify({ u: usernameLower, v: tokenVersion, r: role, iat: Date.now() }),
    'utf8'
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', TOKEN_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', TOKEN_SECRET).update(payload).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

function baseUrl(req) {
  const proto = req.headers['x-forwarded-proto'] || 'http';
  const host = req.headers['x-forwarded-host'] || req.headers.host || `127.0.0.1:${PORT}`;
  return `${proto}://${host}`;
}

/**
 * Formats an account payload.
 * When `isOwner` is false and `rec.publicVisible` is false, private profile fields
 * (banner, bio, streak, flameStyle, theme) are strictly omitted per privacy rules.
 */
function publicAccount(req, rec, isOwner = false) {
  const role = resolveRole(rec);
  const avatarUrl = rec.avatarDataUrl
    ? rec.avatarDataUrl
    : rec.avatarFile
      ? `${baseUrl(req)}/avatars/${rec.avatarFile}`
      : null;
  const bannerUrl = rec.bannerDataUrl
    ? rec.bannerDataUrl
    : rec.bannerFile
      ? `${baseUrl(req)}/avatars/${rec.bannerFile}`
      : null;
  const visible = isOwner || rec.publicVisible !== false;

  return {
    username: rec.username,
    role,
    isAdmin: role === 'admin',
    avatarUrl,
    bannerUrl: visible ? bannerUrl : null,
    ringId: sanitizeRingId(rec.ringId),
    badgeId: visible ? (rec.badgeId || 'none') : 'none',
    layoutId: visible ? (rec.layoutId || 'klasik') : 'minimal',
    patternId: visible ? (rec.patternId || 'otomatis') : 'otomatis',
    accentColorIndex: visible ? (rec.accentColorIndex || 0) : 0,
    bgOpacity: visible ? (rec.bgOpacity ?? 0.65) : 0.65,
    flameStyle: visible ? rec.flameStyle : null,
    publicVisible: rec.publicVisible !== false,
    bio: visible ? (rec.bio || '') : '',
    streakDays: visible ? (rec.streakDays || 0) : 0,
    claimedTiers: isOwner ? (rec.claimedTiers || []) : undefined,
    createdAt: rec.createdAt,
  };
}

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readJsonBody(req) {
  if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) {
    return Promise.resolve(req.body);
  }
  if (typeof req.body === 'string' && req.body.length > 0) {
    try {
      return Promise.resolve(JSON.parse(req.body));
    } catch {
      return Promise.reject(new Error('INVALID_JSON'));
    }
  }
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_JSON_BYTES) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('INVALID_JSON'));
      }
    });
    req.on('error', reject);
  });
}

async function authenticate(req) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) return null;
  const claims = verifyToken(auth.slice(7).trim());
  if (!claims || !claims.u) return null;
  const rec = await getAccount(claims.u);
  if (!rec || rec.tokenVersion !== claims.v) return null;
  return rec;
}

// ---------------- Request Handler (Vercel + Local Node.js) ----------------

async function handleRequest(req, res) {
  const url = new URL(req.url || '/', `http://127.0.0.1:${PORT}`);
  const rawPath = url.searchParams.get('__path') || url.pathname;
  const pathname = rawPath.startsWith('/') ? rawPath : `/${rawPath}`;

  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    });
    return res.end();
  }

  try {
    // Health check
    if (req.method === 'GET' && (pathname === '/' || pathname === '/health' || pathname === '/api/health')) {
      const accounts = await countAccounts();
      return sendJson(res, 200, {
        ok: true,
        service: 'valora-api',
        storage: USE_SUPABASE ? 'supabase' : 'local',
        accounts,
        uptimeSec: Math.round(process.uptime()),
      });
    }

    // Serve local images (local storage mode)
    if (req.method === 'GET' && pathname.startsWith('/avatars/')) {
      const fileName = path.basename(pathname.slice('/avatars/'.length));
      if (!/^[a-zA-Z0-9._-]+$/.test(fileName)) return sendJson(res, 400, { ok: false, error: 'Invalid filename' });
      const fullPath = path.join(AVATAR_DIR, fileName);
      if (!fs.existsSync(fullPath)) return sendJson(res, 404, { ok: false, error: 'Not found' });
      const ext = path.extname(fileName).toLowerCase();
      const mime = ext === '.png' ? 'image/png' : ext === '.webp' ? 'image/webp' : 'image/jpeg';
      const data = fs.readFileSync(fullPath);
      res.writeHead(200, { 'Content-Type': mime, 'Content-Length': data.length, 'Cache-Control': 'public, max-age=86400' });
      return res.end(data);
    }

    // Register
    if (req.method === 'POST' && pathname === '/api/auth/register') {
      const body = await readJsonBody(req);
      const username = String(body.username || '').trim();
      const password = String(body.password || '');
      const confirmPassword = String(body.confirmPassword ?? password);

      if (!username) return sendJson(res, 400, { ok: false, error: 'Username tidak boleh kosong.' });
      if (username.length < 3) return sendJson(res, 400, { ok: false, error: 'Username minimal 3 karakter.' });
      if (!USERNAME_RE.test(username)) {
        return sendJson(res, 400, { ok: false, error: 'Username hanya boleh huruf, angka, titik, atau underscore.' });
      }
      if (password.length < 6) return sendJson(res, 400, { ok: false, error: 'Password minimal 6 karakter.' });
      if (password !== confirmPassword) return sendJson(res, 400, { ok: false, error: 'Ulangi password tidak cocok.' });

      const lower = username.toLowerCase();
      if (await getAccount(lower)) {
        return sendJson(res, 409, { ok: false, error: `Username @${username} sudah digunakan. Pilih username lain.` });
      }

      const { salt, hash } = hashPassword(password);
      const rec = normalizeRecord({
        username,
        usernameLower: lower,
        role: ADMIN_ALLOWLIST.has(lower) ? 'admin' : 'user',
        salt,
        hash,
        tokenVersion: 1,
        createdAt: Date.now(),
      });
      await createAccount(rec);

      const token = signToken(lower, rec.tokenVersion, rec.role);
      return sendJson(res, 201, { ok: true, token, account: publicAccount(req, rec, true) });
    }

    // Login
    if (req.method === 'POST' && pathname === '/api/auth/login') {
      const body = await readJsonBody(req);
      const username = String(body.username || '').trim();
      const password = String(body.password || '');
      if (!username || !password) {
        return sendJson(res, 400, { ok: false, error: 'Masukkan username dan password.' });
      }

      const lower = username.toLowerCase();
      const rec = await getAccount(lower);
      if (!rec || !verifyPassword(password, rec.salt, rec.hash)) {
        return sendJson(res, 401, { ok: false, error: 'Username atau password salah.' });
      }

      const token = signToken(lower, rec.tokenVersion, rec.role);
      return sendJson(res, 200, { ok: true, token, account: publicAccount(req, rec, true) });
    }

    // Current session (returns authoritative server role + full synced profile)
    if (req.method === 'GET' && pathname === '/api/auth/me') {
      const rec = await authenticate(req);
      if (!rec) return sendJson(res, 401, { ok: false, error: 'Sesi tidak valid atau sudah keluar.' });
      return sendJson(res, 200, { ok: true, account: publicAccount(req, rec, true) });
    }

    // Upload / remove profile avatar
    if (req.method === 'POST' && pathname === '/api/auth/avatar') {
      const rec = await authenticate(req);
      if (!rec) return sendJson(res, 401, { ok: false, error: 'Sesi tidak valid.' });

      const body = await readJsonBody(req);
      if (body.remove === true) {
        await updateAccount(rec.usernameLower, { avatarDataUrl: null, avatarFile: null });
        rec.avatarDataUrl = null;
        rec.avatarFile = null;
        return sendJson(res, 200, { ok: true, account: publicAccount(req, rec, true) });
      }

      const rawB64 = String(body.imageBase64 || '').replace(/^data:image\/[a-zA-Z0-9+]+;base64,/, '');
      if (!rawB64) return sendJson(res, 400, { ok: false, error: 'Foto tidak valid.' });

      const buf = Buffer.from(rawB64, 'base64');
      if (buf.length === 0 || buf.length > MAX_IMAGE_BYTES) {
        return sendJson(res, 400, { ok: false, error: 'Ukuran foto maksimal 5 MB.' });
      }

      const mime = String(body.mimeType || 'image/jpeg').toLowerCase();
      const safeMime = mime.includes('png') ? 'image/png' : mime.includes('webp') ? 'image/webp' : 'image/jpeg';
      const ext = safeMime === 'image/png' ? 'png' : safeMime === 'image/webp' ? 'webp' : 'jpg';

      if (USE_SUPABASE) {
        const dataUrl = `data:${safeMime};base64,${buf.toString('base64')}`;
        await updateAccount(rec.usernameLower, { avatarDataUrl: dataUrl });
        rec.avatarDataUrl = dataUrl;
      } else {
        fs.mkdirSync(AVATAR_DIR, { recursive: true });
        const safeName = rec.usernameLower.replace(/[^a-z0-9._]/g, '_');
        const fileName = `avatar_${safeName}_${Date.now()}.${ext}`;
        fs.writeFileSync(path.join(AVATAR_DIR, fileName), buf);
        await updateAccount(rec.usernameLower, { avatarFile: fileName });
        rec.avatarFile = fileName;
      }

      return sendJson(res, 200, { ok: true, account: publicAccount(req, rec, true) });
    }

    // Upload / remove profile banner (persisted to cloud so other users see owner's banner)
    if (req.method === 'POST' && pathname === '/api/auth/banner') {
      const rec = await authenticate(req);
      if (!rec) return sendJson(res, 401, { ok: false, error: 'Sesi tidak valid.' });

      const body = await readJsonBody(req);
      if (body.remove === true) {
        await updateAccount(rec.usernameLower, { bannerDataUrl: null, bannerFile: null });
        rec.bannerDataUrl = null;
        rec.bannerFile = null;
        return sendJson(res, 200, { ok: true, account: publicAccount(req, rec, true) });
      }

      const rawB64 = String(body.imageBase64 || '').replace(/^data:image\/[a-zA-Z0-9+]+;base64,/, '');
      if (!rawB64) return sendJson(res, 400, { ok: false, error: 'Banner tidak valid.' });

      const buf = Buffer.from(rawB64, 'base64');
      if (buf.length === 0 || buf.length > MAX_IMAGE_BYTES) {
        return sendJson(res, 400, { ok: false, error: 'Ukuran banner maksimal 5 MB.' });
      }

      const mime = String(body.mimeType || 'image/jpeg').toLowerCase();
      const safeMime = mime.includes('png') ? 'image/png' : mime.includes('webp') ? 'image/webp' : 'image/jpeg';
      const ext = safeMime === 'image/png' ? 'png' : safeMime === 'image/webp' ? 'webp' : 'jpg';

      if (USE_SUPABASE) {
        const dataUrl = `data:${safeMime};base64,${buf.toString('base64')}`;
        await updateAccount(rec.usernameLower, { bannerDataUrl: dataUrl });
        rec.bannerDataUrl = dataUrl;
      } else {
        fs.mkdirSync(AVATAR_DIR, { recursive: true });
        const safeName = rec.usernameLower.replace(/[^a-z0-9._]/g, '_');
        const fileName = `banner_${safeName}_${Date.now()}.${ext}`;
        fs.writeFileSync(path.join(AVATAR_DIR, fileName), buf);
        await updateAccount(rec.usernameLower, { bannerFile: fileName });
        rec.bannerFile = fileName;
      }

      return sendJson(res, 200, { ok: true, account: publicAccount(req, rec, true) });
    }

    // Update authenticated owner's profile customization (ring, layout, flameStyle, badge, privacy, bio)
    if (req.method === 'POST' && pathname === '/api/auth/profile') {
      const rec = await authenticate(req);
      if (!rec) return sendJson(res, 401, { ok: false, error: 'Sesi tidak valid.' });

      const body = await readJsonBody(req);
      // Security: never allow client to escalate role or edit another username
      if (body.role !== undefined || body.isAdmin !== undefined) {
        return sendJson(res, 403, { ok: false, error: 'Perubahan role tidak diizinkan.' });
      }
      if (body.targetUsername && String(body.targetUsername).trim().toLowerCase() !== rec.usernameLower) {
        return sendJson(res, 403, { ok: false, error: 'Tidak dapat mengubah profil pengguna lain.' });
      }

      const isAdmin = rec.role === 'admin';
      const patch = {};

      // Streak & claimed tiers sync
      let effectiveStreak = rec.streakDays || 0;
      if (body.streakDays !== undefined) {
        const incoming = Math.max(0, Math.min(3650, Number(body.streakDays) || 0));
        effectiveStreak = Math.max(effectiveStreak, incoming);
        patch.streakDays = effectiveStreak;
      }

      let effectiveClaimed = new Set(rec.claimedTiers || []);
      if (Array.isArray(body.claimedTiers)) {
        const tierReqs = { biasa: 5, langka: 10, epik: 21, mistik: 50, legenda: 100 };
        for (const t of body.claimedTiers) {
          const k = String(t).trim().toLowerCase();
          if (tierReqs[k] !== undefined && (isAdmin || effectiveStreak >= tierReqs[k])) {
            effectiveClaimed.add(k);
          }
        }
        patch.claimedTiers = Array.from(effectiveClaimed);
      }

      // Ring validation (server-enforced authorization)
      if (body.ringId !== undefined) {
        const rid = String(body.ringId || '').trim().toLowerCase();
        const spec = RING_TIERS[rid];
        if (!spec) {
          return sendJson(res, 400, { ok: false, error: 'ID cincin profil tidak valid.' });
        }
        const ringAllowed = isAdmin || spec.tier === 'bawaan' || effectiveClaimed.has(spec.tier) || effectiveStreak >= spec.days;
        if (!ringAllowed) {
          return sendJson(res, 403, { ok: false, error: `Cincin tier ${spec.tier} masih terkunci (butuh streak ${spec.days} hari).` });
        }
        patch.ringId = rid;
      }

      // Flame style validation (server-enforced: ADMIN unlocks all 0..9 unconditionally; USER strictly requires streak)
      if (body.flameStyle !== undefined) {
        if (body.flameStyle === null || body.flameStyle === -1) {
          patch.flameStyle = null;
        } else {
          const level = Number(body.flameStyle);
          if (!Number.isInteger(level) || level < 0 || level >= FLAME_DAYS.length) {
            return sendJson(res, 400, { ok: false, error: 'Gaya api tidak valid.' });
          }
          const reqDays = FLAME_DAYS[level];
          if (!isAdmin && effectiveStreak < reqDays) {
            return sendJson(res, 403, { ok: false, error: `Gaya api ini terkunci (butuh streak ${reqDays} hari).` });
          }
          patch.flameStyle = level;
        }
      }

      if (body.layoutId !== undefined) {
        const lid = String(body.layoutId || '').trim().toLowerCase();
        if (!VALID_LAYOUTS.has(lid)) {
          return sendJson(res, 400, { ok: false, error: 'Pilihan layout tidak valid.' });
        }
        patch.layoutId = lid;
      }

      if (body.badgeId !== undefined) {
        const bid = String(body.badgeId || 'none').trim().toLowerCase();
        if (!VALID_BADGES.has(bid)) {
          return sendJson(res, 400, { ok: false, error: 'Pilihan lencana tidak valid.' });
        }
        const badgeAllowed = isAdmin || bid === 'none' || effectiveClaimed.has(bid);
        if (!badgeAllowed) {
          return sendJson(res, 403, { ok: false, error: 'Lencana ini masih terkunci.' });
        }
        patch.badgeId = bid;
      }

      if (body.patternId !== undefined) {
        const pid = String(body.patternId || 'otomatis').trim().toLowerCase();
        if (VALID_PATTERNS.has(pid)) patch.patternId = pid;
      }
      if (body.accentColorIndex !== undefined) {
        patch.accentColorIndex = Math.max(0, Math.min(8, Number(body.accentColorIndex) || 0));
      }
      if (body.bgOpacity !== undefined) {
        patch.bgOpacity = Math.max(0, Math.min(1, Number(body.bgOpacity)));
      }
      if (body.publicVisible !== undefined) {
        patch.publicVisible = Boolean(body.publicVisible);
      }
      if (body.bio !== undefined) {
        patch.bio = String(body.bio || '').trim().slice(0, 160);
      }

      await updateAccount(rec.usernameLower, patch);
      Object.assign(rec, patch);
      return sendJson(res, 200, { ok: true, account: publicAccount(req, rec, true) });
    }

    // Logout (invalidate existing token)
    if (req.method === 'POST' && pathname === '/api/auth/logout') {
      const rec = await authenticate(req);
      if (rec) {
        const nextVersion = (rec.tokenVersion || 1) + 1;
        await updateAccount(rec.usernameLower, { tokenVersion: nextVersion });
      }
      return sendJson(res, 200, { ok: true });
    }

    // Search registered VALORA users (public profile fields only)
    if (req.method === 'GET' && pathname === '/api/users/search') {
      const q = url.searchParams.get('q') || '';
      const limit = url.searchParams.get('limit') || '20';
      const rows = await searchAccounts(q, limit);
      const users = rows.map((rec) => publicAccount(req, rec, false));
      return sendJson(res, 200, { ok: true, users });
    }

    // Fetch single public user profile by profile owner's username (never uses current viewer's data)
    if (req.method === 'GET' && pathname === '/api/users/profile') {
      const rawUsername = String(url.searchParams.get('username') || '').trim();
      if (!rawUsername) {
        return sendJson(res, 400, { ok: false, error: 'Parameter username wajib diisi.' });
      }
      const rec = await getAccount(rawUsername.toLowerCase());
      if (!rec) {
        return sendJson(res, 404, { ok: false, error: 'Pengguna tidak ditemukan.' });
      }
      const viewer = await authenticate(req);
      const isOwner = Boolean(viewer && viewer.usernameLower === rec.usernameLower);
      return sendJson(res, 200, { ok: true, user: publicAccount(req, rec, isOwner) });
    }

    return sendJson(res, 404, { ok: false, error: 'Endpoint tidak ditemukan.' });
  } catch (err) {
    if (err && err.message === 'PAYLOAD_TOO_LARGE') {
      return sendJson(res, 413, { ok: false, error: 'Ukuran data terlalu besar.' });
    }
    if (err && err.message === 'INVALID_JSON') {
      return sendJson(res, 400, { ok: false, error: 'Format JSON tidak valid.' });
    }
    console.error('[valora-api] error:', err);
    return sendJson(res, 500, { ok: false, error: 'Terjadi kesalahan server.' });
  }
}

module.exports = handleRequest;

if (require.main === module) {
  const server = http.createServer(handleRequest);
  server.listen(PORT, HOST, () => {
    console.log(
      `valora-api listening on http://${HOST}:${PORT} (storage: ${USE_SUPABASE ? 'supabase' : `local:${DATA_DIR}`})`
    );
  });
}
