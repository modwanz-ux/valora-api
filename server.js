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

const USERNAME_RE = /^[a-zA-Z0-9._]{3,24}$/;
const MAX_JSON_BYTES = 7 * 1024 * 1024; // ~7 MB (supports base64 profile photos up to ~5 MB)
const MAX_AVATAR_BYTES = 5 * 1024 * 1024;

fs.mkdirSync(AVATAR_DIR, { recursive: true });

function loadOrCreateSecret() {
  if (process.env.VALORA_SECRET && process.env.VALORA_SECRET.length >= 16) {
    return process.env.VALORA_SECRET;
  }
  if (fs.existsSync(SECRET_FILE)) {
    const existing = fs.readFileSync(SECRET_FILE, 'utf8').trim();
    if (existing.length >= 16) return existing;
  }
  const generated = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(SECRET_FILE, generated, { mode: 0o600 });
  return generated;
}

const TOKEN_SECRET = loadOrCreateSecret();

function readDb() {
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

function writeDb(db) {
  const tmp = `${DB_FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DB_FILE);
}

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
  return {
    username: rec.username,
    avatarUrl: rec.avatarFile ? `${baseUrl(req)}/avatars/${rec.avatarFile}` : null,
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

function authenticate(req, db) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) return null;
  const claims = verifyToken(auth.slice(7).trim());
  if (!claims || !claims.u) return null;
  const rec = db.accounts[claims.u];
  if (!rec || rec.tokenVersion !== claims.v) return null;
  return rec;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', `http://127.0.0.1:${PORT}`);
  const pathname = url.pathname;

  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    });
    return res.end();
  }

  // Health check
  if (req.method === 'GET' && pathname === '/health') {
    const db = readDb();
    return sendJson(res, 200, {
      ok: true,
      service: 'valora-api',
      accounts: Object.keys(db.accounts).length,
      uptimeSec: Math.round(process.uptime()),
    });
  }

  // Serve profile avatars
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

  try {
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

      const db = readDb();
      const lower = username.toLowerCase();
      if (db.accounts[lower]) {
        return sendJson(res, 409, { ok: false, error: `Username @${username} sudah digunakan. Pilih username lain.` });
      }

      const { salt, hash } = hashPassword(password);
      const rec = {
        username,
        usernameLower: lower,
        salt,
        hash,
        avatarFile: null,
        tokenVersion: 1,
        createdAt: Date.now(),
      };
      db.accounts[lower] = rec;
      writeDb(db);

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

      const db = readDb();
      const lower = username.toLowerCase();
      const rec = db.accounts[lower];
      if (!rec || !verifyPassword(password, rec.salt, rec.hash)) {
        return sendJson(res, 401, { ok: false, error: 'Username atau password salah.' });
      }

      const token = signToken(lower, rec.tokenVersion);
      return sendJson(res, 200, { ok: true, token, account: publicAccount(req, rec) });
    }

    // Current session
    if (req.method === 'GET' && pathname === '/api/auth/me') {
      const db = readDb();
      const rec = authenticate(req, db);
      if (!rec) return sendJson(res, 401, { ok: false, error: 'Sesi tidak valid atau sudah keluar.' });
      return sendJson(res, 200, { ok: true, account: publicAccount(req, rec) });
    }

    // Upload / update profile photo (base64 JSON)
    if (req.method === 'POST' && pathname === '/api/auth/avatar') {
      const db = readDb();
      const rec = authenticate(req, db);
      if (!rec) return sendJson(res, 401, { ok: false, error: 'Sesi tidak valid.' });

      const body = await readJsonBody(req);
      const rawB64 = String(body.imageBase64 || '').replace(/^data:image\/[a-zA-Z0-9+]+;base64,/, '');
      if (!rawB64) return sendJson(res, 400, { ok: false, error: 'Foto tidak valid.' });

      const buf = Buffer.from(rawB64, 'base64');
      if (buf.length === 0 || buf.length > MAX_AVATAR_BYTES) {
        return sendJson(res, 400, { ok: false, error: 'Ukuran foto maksimal 5 MB.' });
      }

      const mime = String(body.mimeType || 'image/jpeg').toLowerCase();
      const ext = mime.includes('png') ? 'png' : mime.includes('webp') ? 'webp' : 'jpg';
      const safeName = rec.usernameLower.replace(/[^a-z0-9._]/g, '_');
      const fileName = `avatar_${safeName}_${Date.now()}.${ext}`;
      fs.writeFileSync(path.join(AVATAR_DIR, fileName), buf);

      rec.avatarFile = fileName;
      writeDb(db);
      return sendJson(res, 200, { ok: true, account: publicAccount(req, rec) });
    }

    // Logout (invalidate existing token)
    if (req.method === 'POST' && pathname === '/api/auth/logout') {
      const db = readDb();
      const rec = authenticate(req, db);
      if (rec) {
        rec.tokenVersion = (rec.tokenVersion || 1) + 1;
        writeDb(db);
      }
      return sendJson(res, 200, { ok: true });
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
});

server.listen(PORT, HOST, () => {
  console.log(`valora-api listening on http://${HOST}:${PORT} (data: ${DATA_DIR})`);
});
