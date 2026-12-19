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

const USERNAME_RE = /^[a-zA-Z0-9._]{3,24}$/;
const MAX_JSON_BYTES = 7 * 1024 * 1024;
const MAX_AVATAR_BYTES = 5 * 1024 * 1024;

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

// ---------------- Storage Layer (Supabase REST or Local JSON) ----------------

async function sbRequest(restPath, options = {}) {
  const url = `${SUPABASE_URL}/rest/v1/${restPath}`;
  // Supports both legacy JWT service_role keys (eyJ...) and new sb_secret_... keys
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
    if (!row) return null;
    return {
      username: row.username,
      usernameLower: row.username_lower,
      salt: row.salt,
      hash: row.hash,
      avatarDataUrl: row.avatar_data_url || null,
      avatarFile: null,
      tokenVersion: Number(row.token_version || 1),
      createdAt: Number(row.created_at || 0),
    };
  }
  return readLocalDb().accounts[usernameLower] || null;
}

async function searchAccounts(rawQuery, rawLimit) {
  const q = String(rawQuery || '').trim().toLowerCase().replace(/[*(),%]/g, '');
  const limit = Math.max(1, Math.min(30, Number(rawLimit) || 20));
  if (USE_SUPABASE) {
    const filter = q
      ? `username_lower=ilike.*${encodeURIComponent(q)}*&`
      : '';
    const rows = await sbRequest(
      `valora_accounts?${filter}select=username,username_lower,avatar_data_url,created_at&order=created_at.desc&limit=${limit}`
    );
    return (Array.isArray(rows) ? rows : []).map((row) => ({
      username: row.username,
      usernameLower: row.username_lower,
      avatarDataUrl: row.avatar_data_url || null,
      avatarFile: null,
      createdAt: Number(row.created_at || 0),
    }));
  }
  const all = Object.values(readLocalDb().accounts || {});
  return all
    .filter((rec) => !q || String(rec.usernameLower || rec.username || '').toLowerCase().includes(q))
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
  if (USE_SUPABASE) {
    await sbRequest('valora_accounts', {
      method: 'POST',
      headers: { Prefer: 'return=minimal' },
      body: {
        username_lower: rec.usernameLower,
        username: rec.username,
        salt: rec.salt,
        hash: rec.hash,
        avatar_data_url: null,
        token_version: rec.tokenVersion,
        created_at: rec.createdAt,
      },
    });
    return;
  }
  const db = readLocalDb();
  db.accounts[rec.usernameLower] = rec;
  writeLocalDb(db);
}

async function updateAccount(usernameLower, patch) {
  if (USE_SUPABASE) {
    const body = {};
    if (patch.avatarDataUrl !== undefined) body.avatar_data_url = patch.avatarDataUrl;
    if (patch.tokenVersion !== undefined) body.token_version = patch.tokenVersion;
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

function signToken(usernameLower, tokenVersion) {
  const payload = Buffer.from(
    JSON.stringify({ u: usernameLower, v: tokenVersion, iat: Date.now() }),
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

function publicAccount(req, rec) {
  const avatarUrl = rec.avatarDataUrl
    ? rec.avatarDataUrl
    : rec.avatarFile
      ? `${baseUrl(req)}/avatars/${rec.avatarFile}`
      : null;
  return {
    username: rec.username,
    avatarUrl,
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
    // Root / Health check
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

    // Serve local profile avatars (local storage mode)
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
      const confirmPassword = body.confirmPassword !== undefined ? String(body.confirmPassword) : password;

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
      const rec = {
        username,
        usernameLower: lower,
        salt,
        hash,
        avatarDataUrl: null,
        avatarFile: null,
        tokenVersion: 1,
        createdAt: Date.now(),
      };
      await createAccount(rec);

      const token = signToken(lower, rec.tokenVersion);
      return sendJson(res, 201, { ok: true, token, account: publicAccount(req, rec) });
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

      const token = signToken(lower, rec.tokenVersion);
      return sendJson(res, 200, { ok: true, token, account: publicAccount(req, rec) });
    }

    // Current session
    if (req.method === 'GET' && pathname === '/api/auth/me') {
      const rec = await authenticate(req);
      if (!rec) return sendJson(res, 401, { ok: false, error: 'Sesi tidak valid atau sudah keluar.' });
      return sendJson(res, 200, { ok: true, account: publicAccount(req, rec) });
    }

    // Upload / update profile photo
    if (req.method === 'POST' && pathname === '/api/auth/avatar') {
      const rec = await authenticate(req);
      if (!rec) return sendJson(res, 401, { ok: false, error: 'Sesi tidak valid.' });

      const body = await readJsonBody(req);
      const rawB64 = String(body.imageBase64 || '').replace(/^data:image\/[a-zA-Z0-9+]+;base64,/, '');
      if (!rawB64) return sendJson(res, 400, { ok: false, error: 'Foto tidak valid.' });

      const buf = Buffer.from(rawB64, 'base64');
      if (buf.length === 0 || buf.length > MAX_AVATAR_BYTES) {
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

      return sendJson(res, 200, { ok: true, account: publicAccount(req, rec) });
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
      const users = rows.map((rec) => publicAccount(req, rec));
      return sendJson(res, 200, { ok: true, users });
    }

    // Fetch single public user profile by username
    if (req.method === 'GET' && pathname === '/api/users/profile') {
      const rawUsername = String(url.searchParams.get('username') || '').trim();
      if (!rawUsername) {
        return sendJson(res, 400, { ok: false, error: 'Parameter username wajib diisi.' });
      }
      const rec = await getAccount(rawUsername.toLowerCase());
      if (!rec) {
        return sendJson(res, 404, { ok: false, error: 'Pengguna tidak ditemukan.' });
      }
      return sendJson(res, 200, { ok: true, user: publicAccount(req, rec) });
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
