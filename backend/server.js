'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const cookieParser = require('cookie-parser');
const cors = require('cors');
const express = require('express');
const multer = require('multer');

const { buildDb } = require('./db');

const PORT = Number(process.env.PORT || 4000);
const HOST = process.env.HOST || '0.0.0.0';
const ML_SERVICE_URL = (process.env.ML_SERVICE_URL || 'http://127.0.0.1:8001').replace(/\/+$/, '');
const CORS_ORIGIN = process.env.CORS_ORIGIN || 'http://127.0.0.1:3000,http://localhost:3000';
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'collected_data'));
const QR_IMAGES_DIR = path.join(DATA_DIR, 'qr_images');
const JSONL_PATH = path.join(DATA_DIR, 'collected_scans.jsonl');

const ALLOWED_EXTS = new Set(['.png', '.jpg', '.jpeg', '.webp', '.bmp']);
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const ACCOUNT_ID_RE = /^[a-z0-9._@-]{3,64}$/;
const DEFAULT_ADMIN_EMAIL = (process.env.DEFAULT_ADMIN_EMAIL || 'huynguyen2542004@gmail.com')
  .trim()
  .toLowerCase();
const GOOGLE_CLIENT_ID = (process.env.GOOGLE_CLIENT_ID || '').trim();
const GOOGLE_CLIENT_SECRET = (process.env.GOOGLE_CLIENT_SECRET || '').trim();
const GOOGLE_REDIRECT_URI = (process.env.GOOGLE_REDIRECT_URI || '').trim();
const FRONTEND_URL = (process.env.FRONTEND_URL || '').trim().replace(/\/+$/, '');
const OAUTH_HMAC_SECRET = crypto
  .createHash('sha256')
  .update(
    process.env.OAUTH_STATE_SECRET ||
      `${process.env.MONGODB_URI || ''}:${GOOGLE_CLIENT_SECRET || 'quishing-local-oauth-secret'}`
  )
  .digest();

fs.mkdirSync(QR_IMAGES_DIR, { recursive: true });

const db = buildDb({ defaultAdminEmail: DEFAULT_ADMIN_EMAIL, dataDir: DATA_DIR });

function utcNowIso() {
  return new Date().toISOString();
}

function hashPassword(password, saltHex = null) {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : crypto.randomBytes(16);
  const derived = crypto.pbkdf2Sync(password, salt, 200000, 32, 'sha256');
  return { hashHex: derived.toString('hex'), saltHex: salt.toString('hex') };
}

function verifyPassword(password, expectedHashHex, saltHex) {
  const { hashHex } = hashPassword(password, saltHex);
  const a = Buffer.from(hashHex, 'hex');
  const b = Buffer.from(expectedHashHex, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

async function isAdminEmail(email) {
  if (!email) return false;
  const adminEmail = await db.getAdminEmail();
  return String(email).trim().toLowerCase() === adminEmail;
}

async function getCurrentUser(sessionToken) {
  const u = await db.getSessionUser(sessionToken, utcNowIso());
  if (!u) return null;
  return {
    id: Number(u.id),
    email: u.email,
    display_name: u.display_name,
    auth_provider: u.auth_provider || 'local',
    has_password: Boolean(u.has_password),
    avatar_url: u.avatar_url || null,
    is_admin: await isAdminEmail(u.email),
  };
}

function isGoogleOAuthConfigured() {
  return Boolean(GOOGLE_CLIENT_ID && GOOGLE_CLIENT_SECRET);
}

function signOAuthPayload(obj) {
  const payloadB64 = Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
  const sigB64 = crypto.createHmac('sha256', OAUTH_HMAC_SECRET).update(payloadB64).digest('base64url');
  return `${payloadB64}.${sigB64}`;
}

function verifyOAuthPayload(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [payloadB64, sigB64] = token.split('.', 2);
  if (!payloadB64 || !sigB64) return null;
  const expectedSig = crypto
    .createHmac('sha256', OAUTH_HMAC_SECRET)
    .update(payloadB64)
    .digest('base64url');
  const a = Buffer.from(sigB64);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    if (!parsed || typeof parsed.exp !== 'number' || Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

function resolveRequestOrigin(req) {
  const protoHeader = String(req.headers['x-forwarded-proto'] || req.protocol || 'http');
  const proto = protoHeader.split(',')[0].trim() || 'http';
  const hostHeader = String(req.headers['x-forwarded-host'] || req.headers.host || '');
  const host = hostHeader.split(',')[0].trim();
  return host ? `${proto}://${host}` : '';
}

function resolveGoogleRedirectUri(req) {
  if (GOOGLE_REDIRECT_URI) return GOOGLE_REDIRECT_URI;
  if (FRONTEND_URL) return `${FRONTEND_URL}/api/auth/google/callback`;
  const origin = resolveRequestOrigin(req);
  if (origin) return `${origin}/api/auth/google/callback`;
  return `http://127.0.0.1:${PORT}/api/auth/google/callback`;
}

function resolveFrontendRedirectPath(queryStr, returnOrigin = '') {
  const base = (returnOrigin || FRONTEND_URL || '').replace(/\/+$/, '');
  return `${base}/${queryStr ? `?${queryStr}` : ''}`;
}

function isAllowedReturnOrigin(originStr) {
  if (!originStr || typeof originStr !== 'string') return false;
  let u;
  try {
    u = new URL(originStr);
  } catch {
    return false;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
  const normalized = `${u.protocol}//${u.host}`;
  if (FRONTEND_URL && normalized === FRONTEND_URL) return true;
  const corsAllowed = CORS_ORIGIN.split(',')
    .map((s) => s.trim().replace(/\/+$/, ''))
    .filter(Boolean);
  if (corsAllowed.includes(normalized)) return true;
  if (u.hostname === 'localhost' || u.hostname === '127.0.0.1') return true;
  if (u.protocol === 'https:' && u.hostname.endsWith('.vercel.app')) return true;
  return false;
}

function resolveReturnOrigin(req) {
  const qOrigin = String(req.query?.origin || '').trim();
  if (isAllowedReturnOrigin(qOrigin)) {
    return new URL(qOrigin).origin;
  }
  const ref = String(req.headers.referer || '').trim();
  if (ref) {
    try {
      const refOrigin = new URL(ref).origin;
      if (isAllowedReturnOrigin(refOrigin)) return refOrigin;
    } catch {
      // Ignore malformed Referer
    }
  }
  if (FRONTEND_URL) return FRONTEND_URL;
  const reqOrig = resolveRequestOrigin(req);
  if (reqOrig && isAllowedReturnOrigin(reqOrig)) return reqOrig;
  return '';
}

function getSessionTokenFromReq(req) {
  const authHeader = String(req.headers?.authorization || '').trim();
  if (authHeader.toLowerCase().startsWith('bearer ')) {
    const bearer = authHeader.slice(7).trim();
    if (bearer) return bearer;
  }
  return req.cookies?.quishing_session || null;
}

function requireAdmin(req, res, next) {
  getCurrentUser(getSessionTokenFromReq(req))
    .then((user) => {
      if (!user) {
        return res.status(401).json({
          detail: 'Vui lòng đăng nhập bằng tài khoản Admin để xem dữ liệu thu thập và đánh giá.',
        });
      }
      if (!user.is_admin) {
        return res.status(403).json({
          detail: 'Chỉ một tài khoản Admin duy nhất mới có quyền truy cập dữ liệu thu thập và đánh giá.',
        });
      }
      req.currentUser = user;
      return next();
    })
    .catch(next);
}

function canAccessScan(scanRow, user, clientToken) {
  if (!scanRow) return false;
  if (user && user.is_admin) return true;
  if (user && scanRow.user_id !== null && scanRow.user_id !== undefined && Number(scanRow.user_id) === user.id) {
    return true;
  }
  if (clientToken && scanRow.client_token === clientToken) return true;
  return false;
}

function resolveVoterKey(user, clientToken) {
  const tok = clientToken || crypto.randomBytes(16).toString('base64url');
  if (user) {
    return { voterKey: `user:${user.id}`, clientToken: tok };
  }
  return { voterKey: `client:${tok}`, clientToken: tok };
}

function csvCell(val) {
  const s = val === null || val === undefined ? '' : String(val);
  if (/[",\r\n]/.test(s)) {
    return '"' + s.replaceAll('"', '""') + '"';
  }
  return s;
}

const app = express();
app.set('trust proxy', 1);
app.use(
  cors({
    origin: CORS_ORIGIN.split(',').map((s) => s.trim()).filter(Boolean),
    credentials: true,
  })
);
app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_BYTES },
});

function cookieOptions(maxAgeMs, req = null) {
  const isHttps = Boolean(
    req &&
      (req.secure ||
        String(req.headers['x-forwarded-proto'] || '')
          .split(',')[0]
          .trim() === 'https')
  );
  const secure = process.env.COOKIE_SECURE ? process.env.COOKIE_SECURE === 'true' : isHttps;
  return {
    httpOnly: true,
    sameSite: process.env.COOKIE_SAME_SITE || 'lax',
    secure,
    path: '/',
    maxAge: maxAgeMs,
  };
}

app.get(
  '/api/health',
  asyncHandler(async (_req, res) => {
    try {
      const mlRes = await fetch(`${ML_SERVICE_URL}/health`, { signal: AbortSignal.timeout(4000) });
      const mlData = await mlRes.json();
      res.json({
        status: 'ok',
        backend: 'nodejs-express',
        database: db.getMode(),
        ml_service_url: ML_SERVICE_URL,
        ml_service: mlData,
        device: mlData.device || 'cpu',
        model_card: mlData.model_card || {},
      });
    } catch (err) {
      res.status(503).json({
        status: 'degraded',
        backend: 'nodejs-express',
        database: db.getMode(),
        ml_service_url: ML_SERVICE_URL,
        error: `ML inference service unreachable: ${err.message}`,
      });
    }
  })
);

app.get(
  '/api/auth/me',
  asyncHandler(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const user = await getCurrentUser(getSessionTokenFromReq(req));
    res.json({
      authenticated: Boolean(user),
      user,
      google_oauth_enabled: isGoogleOAuthConfigured(),
    });
  })
);

app.get(
  '/api/auth/google',
  asyncHandler(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const returnOrigin = resolveReturnOrigin(req);
    console.log('[OAuth] /api/auth/google start', {
      configured: isGoogleOAuthConfigured(),
      returnOrigin: returnOrigin || '(empty)',
      hasExplicitRedirect: Boolean(GOOGLE_REDIRECT_URI),
    });
    if (!isGoogleOAuthConfigured()) {
      return res.redirect(
        resolveFrontendRedirectPath(
          `oauth_error=${encodeURIComponent('Server chưa cấu hình GOOGLE_CLIENT_ID và GOOGLE_CLIENT_SECRET.')}`,
          returnOrigin
        )
      );
    }

    const state = crypto.randomBytes(24).toString('base64url');
    const codeVerifier = crypto.randomBytes(32).toString('base64url');
    const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');
    const redirectUri = GOOGLE_REDIRECT_URI
      ? GOOGLE_REDIRECT_URI
      : returnOrigin
      ? `${returnOrigin}/api/auth/google/callback`
      : resolveGoogleRedirectUri(req);

    const expiresAtUtc = new Date(Date.now() + 10 * 60 * 1000).toISOString();
    await db.createOAuthState({
      state,
      codeVerifier,
      redirectUri,
      returnOrigin,
      expiresAtUtc,
    });

    const signedCookie = signOAuthPayload({
      state,
      codeVerifier,
      redirectUri,
      returnOrigin,
      exp: Date.now() + 10 * 60 * 1000,
    });
    res.cookie('quishing_oauth_state', signedCookie, cookieOptions(10 * 60 * 1000, req));

    const authParams = new URLSearchParams({
      client_id: GOOGLE_CLIENT_ID,
      redirect_uri: redirectUri,
      response_type: 'code',
      scope: 'openid email profile',
      state,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      prompt: 'select_account',
    });
    return res.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${authParams.toString()}`);
  })
);

async function exchangeGoogleCodeForUser({ code, saved }) {
  const tokenBody = new URLSearchParams({
    client_id: GOOGLE_CLIENT_ID,
    client_secret: GOOGLE_CLIENT_SECRET,
    code,
    code_verifier: saved.codeVerifier,
    redirect_uri: saved.redirectUri,
    grant_type: 'authorization_code',
  });
  const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: tokenBody.toString(),
    signal: AbortSignal.timeout(10000),
  });
  const tokenJson = await tokenRes.json();
  if (!tokenRes.ok || !tokenJson.access_token) {
    const msg = tokenJson.error_description || tokenJson.error || 'Không đổi được mã OAuth token.';
    return { ok: false, status: 400, error: msg };
  }

  const userInfoRes = await fetch('https://openidconnect.googleapis.com/v1/userinfo', {
    headers: { Authorization: `Bearer ${tokenJson.access_token}` },
    signal: AbortSignal.timeout(10000),
  });
  const profile = await userInfoRes.json();
  if (!userInfoRes.ok || !profile.email) {
    return { ok: false, status: 400, error: 'Không lấy được thông tin tài khoản Gmail.' };
  }
  if (profile.email_verified !== true) {
    return { ok: false, status: 403, error: 'Email Google chưa được xác minh.' };
  }

  const email = String(profile.email).trim().toLowerCase();
  const displayName = String(profile.name || '').trim() || email.split('@')[0];
  const googleSub = String(profile.sub || '').trim() || null;
  const avatarUrl = String(profile.picture || '').trim() || null;
  const now = utcNowIso();

  const userId = await db.upsertGoogleUser({
    email,
    displayName,
    googleSub,
    avatarUrl,
    now,
  });
  return { ok: true, userId, email };
}

async function issueSessionPayloadForUser(req, res, userId) {
  const row = await db.getUserById(userId);
  if (!row) return null;
  const now = utcNowIso();
  const sessionToken = crypto.randomBytes(32).toString('base64url');
  const expires = new Date(Date.now() + 14 * 86400 * 1000).toISOString();
  await db.createSession({ token: sessionToken, userId: Number(row.id), now, expires });

  if (req.cookies?.quishing_client) {
    await db.claimAnonymousScans(Number(row.id), req.cookies.quishing_client);
  }

  res.cookie('quishing_session', sessionToken, cookieOptions(14 * 86400 * 1000, req));
  return {
    authenticated: true,
    session_token: sessionToken,
    user: {
      id: Number(row.id),
      email: row.email,
      display_name: row.display_name,
      auth_provider: row.auth_provider || 'google',
      has_password: Boolean(row.password_hash && row.password_salt),
      avatar_url: row.avatar_url || null,
      is_admin: await isAdminEmail(row.email),
    },
  };
}

app.get(
  '/api/auth/google/callback',
  asyncHandler(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const errParam = String(req.query?.error || '').trim();
    const code = String(req.query?.code || '').trim();
    const state = String(req.query?.state || '').trim();
    const stateCookie = req.cookies.quishing_oauth_state;
    res.clearCookie('quishing_oauth_state', { path: '/' });

    const dbState = state ? await db.consumeOAuthState(state, utcNowIso()) : null;
    const cookieState = verifyOAuthPayload(stateCookie);
    const saved =
      dbState ||
      (cookieState &&
      state &&
      Buffer.from(state).length === Buffer.from(String(cookieState.state || '')).length &&
      crypto.timingSafeEqual(Buffer.from(state), Buffer.from(String(cookieState.state || '')))
        ? cookieState
        : null);
    const returnOrigin = (saved && saved.returnOrigin) || resolveReturnOrigin(req);

    if (errParam) {
      return res.redirect(
        resolveFrontendRedirectPath(
          `oauth_error=${encodeURIComponent(`Google từ chối đăng nhập: ${errParam}`)}`,
          returnOrigin
        )
      );
    }

    if (!saved || !code || !state) {
      return res.redirect(
        resolveFrontendRedirectPath(
          `oauth_error=${encodeURIComponent('Phiên OAuth 2.0 không hợp lệ hoặc đã hết hạn. Vui lòng thử lại.')}`,
          returnOrigin
        )
      );
    }

    try {
      const outcome = await exchangeGoogleCodeForUser({ code, saved });
      if (!outcome.ok) {
        return res.redirect(
          resolveFrontendRedirectPath(`oauth_error=${encodeURIComponent(outcome.error)}`, returnOrigin)
        );
      }

      const handoffCode = crypto.randomBytes(24).toString('base64url');
      const codeExpires = new Date(Date.now() + 2 * 60 * 1000).toISOString();
      await db.createOAuthCode({
        code: handoffCode,
        userId: outcome.userId,
        expiresAtUtc: codeExpires,
      });

      console.log('[OAuth] /api/auth/google/callback success', {
        email: outcome.email,
        userId: outcome.userId,
        returnOrigin: returnOrigin || '(empty)',
      });
      return res.redirect(
        resolveFrontendRedirectPath(`oauth_code=${encodeURIComponent(handoffCode)}`, returnOrigin)
      );
    } catch (err) {
      console.error('[OAuth] /api/auth/google/callback error:', err);
      return res.redirect(
        resolveFrontendRedirectPath(
          `oauth_error=${encodeURIComponent(`Lỗi kết nối Google OAuth 2.0: ${err.message}`)}`,
          returnOrigin
        )
      );
    }
  })
);

app.post(
  '/api/auth/oauth/google-complete',
  asyncHandler(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    if (!isGoogleOAuthConfigured()) {
      return res.status(503).json({
        detail: 'Server chưa cấu hình GOOGLE_CLIENT_ID và GOOGLE_CLIENT_SECRET.',
      });
    }
    const code = String(req.body?.code || '').trim();
    const state = String(req.body?.state || '').trim();
    const errParam = String(req.body?.error || '').trim();
    if (errParam) {
      return res.status(400).json({ detail: `Google từ chối đăng nhập: ${errParam}` });
    }
    if (!code || !state) {
      return res.status(400).json({ detail: 'Thiếu code hoặc state từ Google OAuth.' });
    }

    const dbState = await db.consumeOAuthState(state, utcNowIso());
    const cookieState = verifyOAuthPayload(req.cookies?.quishing_oauth_state);
    res.clearCookie('quishing_oauth_state', { path: '/' });
    const saved =
      dbState ||
      (cookieState &&
      Buffer.from(state).length === Buffer.from(String(cookieState.state || '')).length &&
      crypto.timingSafeEqual(Buffer.from(state), Buffer.from(String(cookieState.state || '')))
        ? cookieState
        : null);
    if (!saved) {
      return res.status(401).json({
        detail: 'Phiên OAuth 2.0 không hợp lệ hoặc đã hết hạn. Vui lòng thử lại.',
      });
    }

    try {
      const outcome = await exchangeGoogleCodeForUser({ code, saved });
      if (!outcome.ok) {
        return res.status(outcome.status || 400).json({ detail: outcome.error });
      }
      const payload = await issueSessionPayloadForUser(req, res, outcome.userId);
      if (!payload) {
        return res.status(404).json({ detail: 'Không tìm thấy tài khoản.' });
      }
      console.log('[OAuth] /api/auth/oauth/google-complete ok', {
        email: outcome.email,
        userId: outcome.userId,
      });
      return res.json(payload);
    } catch (err) {
      console.error('[OAuth] /api/auth/oauth/google-complete error:', err);
      return res.status(502).json({ detail: `Lỗi kết nối Google OAuth 2.0: ${err.message}` });
    }
  })
);

app.post(
  '/api/auth/oauth/exchange',
  asyncHandler(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const code = String(req.body?.code || '').trim();
    if (!code) {
      return res.status(400).json({ detail: 'Thiếu mã xác nhận OAuth.' });
    }
    const consumed = await db.consumeOAuthCode(code, utcNowIso());
    if (!consumed) {
      console.warn('[OAuth] /api/auth/oauth/exchange invalid or expired code');
      return res.status(401).json({
        detail: 'Mã đăng nhập Google không hợp lệ hoặc đã hết hạn. Vui lòng thử lại.',
      });
    }
    const payload = await issueSessionPayloadForUser(req, res, consumed.userId);
    if (!payload) {
      return res.status(404).json({ detail: 'Không tìm thấy tài khoản.' });
    }
    console.log('[OAuth] /api/auth/oauth/exchange ok', {
      email: payload.user.email,
      userId: payload.user.id,
    });
    return res.json(payload);
  })
);

app.post(
  '/api/auth/register',
  asyncHandler(async (req, res) => {
    const email = String(req.body?.username || req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const rawName = String(req.body?.display_name || '').trim();

    if (!ACCOUNT_ID_RE.test(email)) {
      return res.status(400).json({
        detail:
          'Tên tài khoản phải từ 3–64 ký tự (chữ không dấu, số, ., _, -, @) và không chứa khoảng trắng.',
      });
    }
    if (password.length < 6 || password.length > 128) {
      return res.status(400).json({ detail: 'Mật khẩu phải từ 6 đến 128 ký tự.' });
    }

    const existing = await db.getUserByEmail(email);
    if (existing) {
      return res.status(409).json({ detail: 'Tên tài khoản này đã được đăng ký.' });
    }

    const displayName = rawName || (email.includes('@') ? email.split('@')[0] : email);
    const { hashHex, saltHex } = hashPassword(password);
    const now = utcNowIso();
    const userId = await db.createUser({ email, displayName, hashHex, saltHex, now });

    const token = crypto.randomBytes(32).toString('base64url');
    const expires = new Date(Date.now() + 14 * 86400 * 1000).toISOString();
    await db.createSession({ token, userId, now, expires });

    if (req.cookies.quishing_client) {
      await db.claimAnonymousScans(userId, req.cookies.quishing_client);
    }

    res.cookie('quishing_session', token, cookieOptions(14 * 86400 * 1000, req));
    return res.json({
      authenticated: true,
      session_token: token,
      user: {
        id: userId,
        email,
        display_name: displayName,
        auth_provider: 'local',
        has_password: true,
        avatar_url: null,
        is_admin: await isAdminEmail(email),
      },
    });
  })
);

app.post(
  '/api/auth/login',
  asyncHandler(async (req, res) => {
    const email = String(req.body?.username || req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    const row = await db.getUserByEmail(email);
    if (!row) {
      return res.status(401).json({ detail: 'Tên tài khoản hoặc mật khẩu không đúng.' });
    }
    if (!row.password_hash || !row.password_salt) {
      return res.status(401).json({
        detail: 'Tài khoản này được đăng nhập qua Google. Vui lòng bấm "Đăng nhập bằng Gmail".',
      });
    }
    if (!verifyPassword(password, row.password_hash, row.password_salt)) {
      return res.status(401).json({ detail: 'Tên tài khoản hoặc mật khẩu không đúng.' });
    }

    const userId = Number(row.id);
    const now = utcNowIso();
    const token = crypto.randomBytes(32).toString('base64url');
    const expires = new Date(Date.now() + 14 * 86400 * 1000).toISOString();
    await db.createSession({ token, userId, now, expires });

    if (req.cookies.quishing_client) {
      await db.claimAnonymousScans(userId, req.cookies.quishing_client);
    }

    res.cookie('quishing_session', token, cookieOptions(14 * 86400 * 1000, req));
    return res.json({
      authenticated: true,
      session_token: token,
      user: {
        id: userId,
        email: row.email,
        display_name: row.display_name,
        auth_provider: row.auth_provider || 'local',
        has_password: Boolean(row.password_hash && row.password_salt),
        avatar_url: row.avatar_url || null,
        is_admin: await isAdminEmail(row.email),
      },
    });
  })
);

app.post(
  '/api/auth/logout',
  asyncHandler(async (req, res) => {
    const tok = getSessionTokenFromReq(req);
    if (tok) {
      await db.deleteSession(tok);
    }
    res.clearCookie('quishing_session', { path: '/' });
    res.json({ authenticated: false });
  })
);

app.post(
  '/api/qr-decode',
  upload.single('file'),
  asyncHandler(async (req, res) => {
    if (!req.file) {
      return res.status(400).json({ detail: 'Thiếu ảnh khung hình.' });
    }
    try {
      const form = new FormData();
      const blob = new Blob([req.file.buffer], { type: req.file.mimetype || 'image/jpeg' });
      form.append('file', blob, req.file.originalname || 'frame.jpg');
      const mlRes = await fetch(`${ML_SERVICE_URL}/decode-only`, {
        method: 'POST',
        body: form,
        signal: AbortSignal.timeout(5000),
      });
      if (!mlRes.ok) {
        return res.status(502).json({ decoded_ok: false });
      }
      return res.json(await mlRes.json());
    } catch {
      return res.status(503).json({ decoded_ok: false });
    }
  })
);

async function saveAnalyzedScan(
  req,
  res,
  { scanId, savedFilename, relPath, imgSha256, imageBuffer, contentType, analysis, scanType = 'qr_image' }
) {
  const user = await getCurrentUser(getSessionTokenFromReq(req));
  const { voterKey, clientToken } = resolveVoterKey(user, req.cookies.quishing_client);
  if (!req.cookies.quishing_client) {
    res.cookie('quishing_client', clientToken, cookieOptions(90 * 86400 * 1000, req));
  }

  const now = utcNowIso();
  const initialNote = user ? String(req.query.note || req.body?.note || '').trim() : '';

  const scanDoc = {
    scan_id: scanId,
    user_id: user ? user.id : null,
    client_token: clientToken,
    created_at_utc: now,
    scan_type: scanType,
    image_filename: savedFilename,
    image_path: relPath,
    image_sha256: imgSha256,
    decoded_ok: Boolean(analysis.decoded_ok),
    decoder_stage: analysis.decoder_stage || 'unknown',
    raw_payload: analysis.raw_payload ?? null,
    payload_type: analysis.payload_type || 'unknown',
    had_pandas_wrapper: Boolean(analysis.had_pandas_wrapper),
    initial_url: analysis.initial_url ?? null,
    initial_domain: analysis.initial_domain ?? '',
    expansion_status: analysis.expansion_status || 'unknown',
    final_url: analysis.final_url ?? null,
    final_domain: analysis.final_domain ?? '',
    redirect_count: Number(analysis.redirect_count || 0),
    domain_changed: Boolean(analysis.domain_changed),
    used_get_fallback: Boolean(analysis.used_get_fallback),
    redirect_chain: analysis.redirect_chain || [],
    expansion_error: analysis.expansion_error ?? null,
    model_name: analysis.model_name || 'DistilBERT',
    predicted_label: analysis.predicted_label || 'UNDECODABLE',
    predicted_label_id:
      analysis.predicted_label_id !== null && analysis.predicted_label_id !== undefined
        ? Number(analysis.predicted_label_id)
        : null,
    prob_benign:
      analysis.prob_benign !== null && analysis.prob_benign !== undefined
        ? Number(analysis.prob_benign)
        : null,
    prob_phishing:
      analysis.prob_phishing !== null && analysis.prob_phishing !== undefined
        ? Number(analysis.prob_phishing)
        : null,
    initial_prob_phishing:
      analysis.initial_prob_phishing !== null && analysis.initial_prob_phishing !== undefined
        ? Number(analysis.initial_prob_phishing)
        : null,
    inference_ms: Number(analysis.inference_ms || 0),
    user_note: initialNote,
  };

  await db.insertScan(scanDoc, imageBuffer, contentType);

  try {
    fs.appendFileSync(
      JSONL_PATH,
      JSON.stringify({
        scan_id: scanId,
        created_at_utc: now,
        image_path: relPath,
        image_sha256: imgSha256,
        ...analysis,
      }) + '\n',
      'utf-8'
    );
  } catch {
    // Best-effort JSONL mirror
  }

  const row = await db.getScanById(scanId);
  return res.json(await db.hydrateScan(row, voterKey));
}

app.post(
  '/api/scan-url',
  asyncHandler(async (req, res) => {
    const rawUrl = String(req.body?.url || '').trim();
    if (!rawUrl) {
      return res.status(400).json({ detail: 'Vui lòng nhập hoặc dán đường link cần kiểm tra.' });
    }
    if (rawUrl.length > 2048) {
      return res.status(400).json({ detail: 'Đường link vượt quá giới hạn 2048 ký tự.' });
    }

    let analysis;
    try {
      const mlRes = await fetch(`${ML_SERVICE_URL}/analyze-url`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: rawUrl }),
        signal: AbortSignal.timeout(25000),
      });
      if (!mlRes.ok) {
        const errText = await mlRes.text();
        return res.status(502).json({ detail: `ML Service lỗi (${mlRes.status}): ${errText}` });
      }
      analysis = await mlRes.json();
    } catch (err) {
      return res.status(503).json({
        detail: `Không thể kết nối tới dịch vụ DistilBERT ML (${ML_SERVICE_URL}): ${err.message}`,
      });
    }

    const scanId = crypto.randomUUID().replaceAll('-', '');
    const imgSha256 = crypto.createHash('sha256').update(rawUrl).digest('hex');
    return saveAnalyzedScan(req, res, {
      scanId,
      savedFilename: `${scanId}.url`,
      relPath: 'url_direct',
      imgSha256,
      imageBuffer: null,
      contentType: null,
      analysis,
      scanType: 'url_direct',
    });
  })
);

app.post(
  '/api/scan',
  upload.single('file'),
  asyncHandler(async (req, res) => {
    if (!req.file) {
      return res.status(400).json({ detail: 'Vui lòng chọn tệp ảnh QR.' });
    }
    const ext = path.extname(req.file.originalname || 'upload.png').toLowerCase() || '.png';
    if (!ALLOWED_EXTS.has(ext)) {
      return res.status(400).json({
        detail: `Định dạng ảnh không hỗ trợ (${ext}). Chỉ chấp nhận: ${[...ALLOWED_EXTS].join(', ')}`,
      });
    }

    const scanId = crypto.randomUUID().replaceAll('-', '');
    const savedFilename = `${scanId}${ext}`;
    const savedPath = path.join(QR_IMAGES_DIR, savedFilename);
    try {
      fs.writeFileSync(savedPath, req.file.buffer);
    } catch {
      // Ephemeral filesystem write may be skipped if read-only; MongoDB scan_images holds the binary.
    }
    const imgSha256 = crypto.createHash('sha256').update(req.file.buffer).digest('hex');

    let analysis;
    try {
      const form = new FormData();
      const blob = new Blob([req.file.buffer], { type: req.file.mimetype || 'image/png' });
      form.append('file', blob, req.file.originalname || savedFilename);
      const mlRes = await fetch(`${ML_SERVICE_URL}/analyze`, {
        method: 'POST',
        body: form,
        signal: AbortSignal.timeout(30000),
      });
      if (!mlRes.ok) {
        const errText = await mlRes.text();
        return res.status(502).json({ detail: `ML Service lỗi (${mlRes.status}): ${errText}` });
      }
      analysis = await mlRes.json();
    } catch (err) {
      return res.status(503).json({
        detail: `Không thể kết nối tới dịch vụ DistilBERT ML (${ML_SERVICE_URL}): ${err.message}`,
      });
    }

    return saveAnalyzedScan(req, res, {
      scanId,
      savedFilename,
      relPath: path.relative(DATA_DIR, savedPath),
      imgSha256,
      imageBuffer: req.file.buffer,
      contentType: req.file.mimetype || 'image/png',
      analysis,
      scanType: 'qr_image',
    });
  })
);

app.get(
  '/api/scans/:scanId',
  asyncHandler(async (req, res) => {
    const row = await db.getScanById(req.params.scanId);
    if (!row) return res.status(404).json({ detail: 'Không tìm thấy lượt quét QR.' });
    const user = await getCurrentUser(getSessionTokenFromReq(req));
    if (!canAccessScan(row, user, req.cookies.quishing_client)) {
      return res.status(403).json({
        detail: 'Bạn không có quyền xem dữ liệu quét của người dùng khác. Chỉ tài khoản Admin mới có quyền này.',
      });
    }
    const { voterKey } = resolveVoterKey(user, req.cookies.quishing_client);
    return res.json(await db.hydrateScan(row, voterKey));
  })
);

app.post(
  '/api/scans/:scanId/vote',
  asyncHandler(async (req, res) => {
    const row = await db.getScanById(req.params.scanId);
    if (!row) return res.status(404).json({ detail: 'Không tìm thấy lượt quét QR.' });

    const isCorrect = Boolean(req.body?.is_correct);
    const user = await getCurrentUser(getSessionTokenFromReq(req));
    if (!canAccessScan(row, user, req.cookies.quishing_client)) {
      return res.status(403).json({ detail: 'Bạn chỉ có thể đánh giá kết quả quét của mình.' });
    }
    const { voterKey, clientToken } = resolveVoterKey(user, req.cookies.quishing_client);
    if (!req.cookies.quishing_client) {
      res.cookie('quishing_client', clientToken, cookieOptions(90 * 86400 * 1000));
    }

    await db.upsertVote({
      scanId: req.params.scanId,
      userId: user ? user.id : null,
      voterKey,
      isCorrect,
      now: utcNowIso(),
    });

    return res.json(await db.hydrateScan(row, voterKey));
  })
);

app.post(
  '/api/scans/:scanId/comments',
  asyncHandler(async (req, res) => {
    const commentText = String(req.body?.comment_text || '').trim();
    if (!commentText) {
      return res.status(400).json({ detail: 'Nội dung bình luận không được để trống.' });
    }
    const row = await db.getScanById(req.params.scanId);
    if (!row) return res.status(404).json({ detail: 'Không tìm thấy lượt quét QR.' });

    const user = await getCurrentUser(getSessionTokenFromReq(req));
    if (!canAccessScan(row, user, req.cookies.quishing_client)) {
      return res.status(403).json({ detail: 'Bạn chỉ có thể bình luận trên lượt quét của mình.' });
    }
    const { voterKey, clientToken } = resolveVoterKey(user, req.cookies.quishing_client);
    if (!req.cookies.quishing_client) {
      res.cookie('quishing_client', clientToken, cookieOptions(90 * 86400 * 1000));
    }

    const mv = await db.getUserVote(req.params.scanId, voterKey);
    const voteSnap = !mv ? 'none' : mv.is_correct === 1 || mv.is_correct === true ? 'correct' : 'incorrect';
    const authorLabel = user ? user.email : 'Khách (Guest)';

    await db.insertComment({
      scanId: req.params.scanId,
      userId: user ? user.id : null,
      authorLabel,
      voteSnapshot: voteSnap,
      commentText: commentText.slice(0, 1000),
      now: utcNowIso(),
    });

    return res.json(await db.hydrateScan(row, voterKey));
  })
);

app.put(
  '/api/scans/:scanId/note',
  asyncHandler(async (req, res) => {
    const user = await getCurrentUser(getSessionTokenFromReq(req));
    if (!user) {
      return res.status(401).json({
        detail: 'Vui lòng đăng nhập bằng email để lưu ghi chú cho ảnh QR.',
      });
    }
    const row = await db.getScanById(req.params.scanId);
    if (!row) return res.status(404).json({ detail: 'Không tìm thấy lượt quét QR.' });

    if (
      (row.user_id === null || row.user_id === undefined) &&
      req.cookies.quishing_client &&
      row.client_token === req.cookies.quishing_client
    ) {
      await db.updateScanOwnership(req.params.scanId, user.id);
    } else if (Number(row.user_id) !== user.id) {
      return res.status(403).json({
        detail: 'Bạn chỉ có thể chỉnh sửa ghi chú cho các ảnh QR trong lịch sử của mình.',
      });
    }

    const note = String(req.body?.note || '').trim().slice(0, 2000);
    const updated = await db.updateScanNote({ scanId: req.params.scanId, note });
    return res.json(await db.hydrateScan(updated, `user:${user.id}`));
  })
);

app.get(
  '/api/history',
  asyncHandler(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const user = await getCurrentUser(getSessionTokenFromReq(req));
    if (!user) return res.status(401).json({ detail: 'Vui lòng đăng nhập để xem lịch sử.' });

    if (req.cookies.quishing_client) {
      await db.claimAnonymousScans(user.id, req.cookies.quishing_client);
    }
    const rawType = String(req.query.type || 'all');
    const scanType = rawType === 'qr_image' || rawType === 'url_direct' ? rawType : 'all';
    const rows = await db.getUserHistory(user.id, 100, scanType);
    const voterKey = `user:${user.id}`;
    return res.json({ items: await db.hydrateScans(rows, voterKey) });
  })
);

app.get(
  '/api/url-history',
  asyncHandler(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const user = await getCurrentUser(getSessionTokenFromReq(req));
    if (user && req.cookies.quishing_client) {
      await db.claimAnonymousScans(user.id, req.cookies.quishing_client);
    }
    const limit = Math.min(30, Math.max(1, Number(req.query.limit || 10)));
    const clientTok = req.cookies.quishing_client || null;
    const rows = await db.getUserOrClientUrlHistory({
      userId: user ? user.id : null,
      clientToken: clientTok,
      limit,
    });
    const { voterKey } = resolveVoterKey(user, clientTok);
    return res.json({ items: await db.hydrateScans(rows, voterKey) });
  })
);

app.get(
  '/api/community/recent',
  requireAdmin,
  asyncHandler(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    const limit = Math.min(100, Math.max(1, Number(req.query.limit || 20)));
    const rawType = String(req.query.type || 'all');
    const scanType = rawType === 'qr_image' || rawType === 'url_direct' ? rawType : 'all';
    const user = req.currentUser;
    const { voterKey } = resolveVoterKey(user, req.cookies.quishing_client);
    const rows = await db.getRecentScans(limit, scanType);
    return res.json({ items: await db.hydrateScans(rows, voterKey) });
  })
);

app.get(
  '/api/evaluation/stats',
  requireAdmin,
  asyncHandler(async (_req, res) => {
    const rows = await db.getAllScansWithStats();

    const totalScans = rows.length;
    const decodedCount = rows.filter((r) => r.decoded_ok).length;
    const expandedCount = rows.filter((r) => r.expansion_status === 'expanded').length;
    const domainChangedCount = rows.filter((r) => r.domain_changed).length;
    const phishingPredCount = rows.filter((r) => r.predicted_label === 'PHISHING').length;
    const benignPredCount = rows.filter((r) => r.predicted_label === 'BENIGN').length;

    let tp = 0;
    let fp = 0;
    let tn = 0;
    let fn = 0;
    let votedBinaryCount = 0;
    const disagreedSamples = [];

    for (const r of rows) {
      const vc = Number(r.votes_correct);
      const vi = Number(r.votes_incorrect);
      const predId = r.predicted_label_id !== null ? Number(r.predicted_label_id) : null;
      if ((predId === 0 || predId === 1) && vc + vi > 0 && vc !== vi) {
        votedBinaryCount += 1;
        const majorityCorrect = vc > vi;
        const gt = majorityCorrect ? predId : 1 - predId;
        if (gt === 1 && predId === 1) tp += 1;
        else if (gt === 0 && predId === 1) fp += 1;
        else if (gt === 0 && predId === 0) tn += 1;
        else if (gt === 1 && predId === 0) fn += 1;
        if (!majorityCorrect) {
          disagreedSamples.push({
            scan_id: r.scan_id,
            initial_url: r.initial_url,
            final_url: r.final_url,
            predicted_label: r.predicted_label,
            prob_phishing: r.prob_phishing,
            votes_correct: vc,
            votes_incorrect: vi,
          });
        }
      }
    }

    const accuracy = votedBinaryCount > 0 ? (tp + tn) / votedBinaryCount : null;
    const precision = tp + fp > 0 ? tp / (tp + fp) : null;
    const recall = tp + fn > 0 ? tp / (tp + fn) : null;
    const f1 =
      precision !== null && recall !== null && precision + recall > 0
        ? (2 * precision * recall) / (precision + recall)
        : null;

    let modelCard = {};
    try {
      const mlRes = await fetch(`${ML_SERVICE_URL}/health`, { signal: AbortSignal.timeout(2500) });
      if (mlRes.ok) {
        const mlData = await mlRes.json();
        modelCard = mlData.model_card || {};
      }
    } catch {
      // Ignore if ML service is offline during static stats query
    }

    return res.json({
      admin_email: await db.getAdminEmail(),
      total_collected_scans: totalScans,
      decoded_count: decodedCount,
      expanded_redirect_count: expandedCount,
      domain_changed_count: domainChangedCount,
      predicted_phishing_count: phishingPredCount,
      predicted_benign_count: benignPredCount,
      voted_consensus_count: votedBinaryCount,
      feedback_metrics: { tp, fp, tn, fn, accuracy, precision, recall, f1 },
      disagreed_samples: disagreedSamples.slice(0, 20),
      model_card: modelCard,
    });
  })
);

app.get(
  '/api/admin/info',
  requireAdmin,
  asyncHandler(async (_req, res) => {
    const [adminEmail, transferLogs, usersCount] = await Promise.all([
      db.getAdminEmail(),
      db.getTransferLogs(20),
      db.countUsers(),
    ]);
    return res.json({
      admin_email: adminEmail,
      registered_users_count: usersCount,
      transfer_logs: transferLogs,
    });
  })
);

app.post(
  '/api/admin/transfer',
  requireAdmin,
  asyncHandler(async (req, res) => {
    const targetEmail = String(req.body?.target_email || '').trim().toLowerCase();
    const currentPassword = String(req.body?.current_password || '');
    const adminUser = req.currentUser;

    if (!ACCOUNT_ID_RE.test(targetEmail) && !EMAIL_RE.test(targetEmail)) {
      return res.status(400).json({ detail: 'Tên tài khoản hoặc email nhận chuyển giao không hợp lệ.' });
    }
    if (targetEmail === adminUser.email.toLowerCase()) {
      return res.status(400).json({ detail: 'Tài khoản này đang giữ quyền Admin hiện tại.' });
    }
    if (!currentPassword) {
      return res.status(400).json({ detail: 'Vui lòng nhập mật khẩu hiện tại để xác nhận chuyển giao.' });
    }

    const adminRow = await db.getUserById(adminUser.id);
    if (!adminRow) {
      return res.status(401).json({ detail: 'Không tìm thấy tài khoản Admin.' });
    }
    const hasLocalPassword = Boolean(adminRow.password_hash && adminRow.password_salt);
    const verified = hasLocalPassword
      ? verifyPassword(currentPassword, adminRow.password_hash, adminRow.password_salt)
      : currentPassword.trim().toLowerCase() === adminUser.email.toLowerCase();
    if (!verified) {
      return res.status(401).json({
        detail: hasLocalPassword
          ? 'Mật khẩu xác nhận không chính xác.'
          : 'Vui lòng nhập đúng email Admin hiện tại để xác nhận chuyển giao.',
      });
    }

    const targetUser = await db.getUserByEmail(targetEmail);
    if (!targetUser) {
      return res.status(404).json({
        detail: `Tài khoản ${targetEmail} chưa đăng ký trên hệ thống. Vui lòng tạo tài khoản trước khi chuyển giao quyền Admin.`,
      });
    }

    const now = utcNowIso();
    await db.transferAdminEmail({ fromEmail: adminUser.email, toEmail: targetEmail, now });

    return res.json({
      ok: true,
      previous_admin: adminUser.email,
      new_admin: targetEmail,
      transferred_at_utc: now,
    });
  })
);

app.get(
  '/api/evaluation/export.csv',
  requireAdmin,
  asyncHandler(async (_req, res) => {
    const rows = await db.getAllScansWithStats();

    const header = [
      'scan_id',
      'created_at_utc',
      'image_path',
      'image_sha256',
      'decoded_ok',
      'decoder_stage',
      'raw_payload',
      'payload_type',
      'initial_url',
      'final_url',
      'expansion_status',
      'redirect_count',
      'domain_changed',
      'model_name',
      'predicted_label',
      'predicted_label_id',
      'prob_benign',
      'prob_phishing',
      'votes_correct',
      'votes_incorrect',
      'derived_ground_truth_label',
      'comment_count',
      'user_note',
    ];

    const lines = [header.map(csvCell).join(',')];
    for (const r of rows) {
      const vc = Number(r.votes_correct);
      const vi = Number(r.votes_incorrect);
      const predId = r.predicted_label_id !== null ? Number(r.predicted_label_id) : null;
      const gt =
        (predId === 0 || predId === 1) && vc + vi > 0 && vc !== vi
          ? predId === 1
            ? vc > vi
              ? 1
              : 0
            : vc > vi
            ? 0
            : 1
          : '';

      lines.push(
        [
          r.scan_id,
          r.created_at_utc,
          r.image_path,
          r.image_sha256,
          r.decoded_ok ? 1 : 0,
          r.decoder_stage,
          r.raw_payload || '',
          r.payload_type,
          r.initial_url || '',
          r.final_url || '',
          r.expansion_status,
          r.redirect_count,
          r.domain_changed ? 1 : 0,
          r.model_name,
          r.predicted_label,
          predId === null ? '' : predId,
          r.prob_benign === null ? '' : r.prob_benign,
          r.prob_phishing === null ? '' : r.prob_phishing,
          vc,
          vi,
          gt,
          r.comment_count,
          r.user_note || '',
        ]
          .map(csvCell)
          .join(',')
      );
    }

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="collected_qr_evaluation_dataset.csv"');
    res.send('\ufeff' + lines.join('\r\n'));
  })
);

app.get(
  '/collected-images/:filename',
  asyncHandler(async (req, res) => {
    const safeName = path.basename(req.params.filename);
    const scanRow = await db.getScanByFilename(safeName);
    const user = await getCurrentUser(getSessionTokenFromReq(req));
    if (scanRow && !canAccessScan(scanRow, user, req.cookies.quishing_client)) {
      return res.status(403).json({ detail: 'Bạn không có quyền truy cập ảnh QR này.' });
    }
    const stored = await db.getStoredImage(safeName);
    if (!stored) {
      return res.status(404).json({ detail: 'Không tìm thấy ảnh.' });
    }
    if (stored.filePath) {
      return res.sendFile(stored.filePath);
    }
    res.setHeader('Content-Type', stored.contentType || 'image/png');
    res.setHeader('Cache-Control', 'private, max-age=86400');
    return res.send(stored.buffer);
  })
);

app.use((err, _req, res, _next) => {
  console.error('Backend error:', err);
  res.status(500).json({ detail: err.message || 'Internal Server Error' });
});

db.init()
  .then(({ mode, dbName }) => {
    app.listen(PORT, HOST, () => {
      console.log(
        `Quishing Node.js backend listening on http://${HOST}:${PORT} (DB=${mode}:${dbName}, ML=${ML_SERVICE_URL})`
      );
    });
  })
  .catch((err) => {
    console.error('Failed to initialize database:', err);
    process.exit(1);
  });
