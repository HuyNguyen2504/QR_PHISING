'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { Binary, MongoClient } = require('mongodb');

function buildDb({ defaultAdminEmail, dataDir }) {
  const qrImagesDir = path.join(dataDir, 'qr_images');
  const sqlitePath = path.join(dataDir, 'quishing_web.db');
  const rawMongoUri = (process.env.MONGODB_URI || '').trim();
  const mongoUri = rawMongoUri.replace(/^['"]+|['"]+$/g, '');
  const mongoDbName = (process.env.MONGODB_DB_NAME || 'quishing_guard').trim();

  let mode = 'sqlite';
  let sqliteDb = null;
  let mongoClient = null;
  let mdb = null;

  async function nextSeq(name) {
    const res = await mdb.collection('counters').findOneAndUpdate(
      { _id: name },
      { $inc: { seq: 1 } },
      { upsert: true, returnDocument: 'after' }
    );
    return Number(res.seq);
  }

  async function init() {
    fs.mkdirSync(qrImagesDir, { recursive: true });
    if (mongoUri) {
      mode = 'mongodb';
      const clientOpts = {
        serverSelectionTimeoutMS: 15000,
        connectTimeoutMS: 15000,
        family: 4,
      };
      if (mongoUri.startsWith('mongodb+srv://')) {
        clientOpts.tls = true;
      }
      if (process.env.MONGODB_TLS_ALLOW_INVALID_CERTS === 'true') {
        clientOpts.tlsAllowInvalidCertificates = true;
      }
      mongoClient = new MongoClient(mongoUri, clientOpts);
      try {
        await mongoClient.connect();
      } catch (err) {
        if (String(err?.message || '').includes('alert number 80') || String(err?.message || '').includes('TLSV1_ALERT')) {
          console.error(
            '\n[MongoDB Atlas TLS Alert 80] Ket noi bi tu choi o buoc TLS handshake.\n' +
              '-> Hay vao MongoDB Atlas -> Security -> Network Access -> Add IP Address -> chon "Allow Access from Anywhere" (0.0.0.0/0).\n' +
              '-> Dong thoi kiem tra Cluster Atlas khong o trang thai Paused.\n'
          );
        }
        throw err;
      }
      mdb = mongoClient.db(mongoDbName);

      await Promise.all([
        mdb.collection('users').createIndex({ email: 1 }, { unique: true }),
        mdb.collection('users').createIndex({ id: 1 }, { unique: true }),
        mdb.collection('sessions').createIndex({ token: 1 }, { unique: true }),
        mdb.collection('sessions').createIndex({ expires_at_utc: 1 }),
        mdb.collection('scans').createIndex({ scan_id: 1 }, { unique: true }),
        mdb.collection('scans').createIndex({ user_id: 1 }),
        mdb.collection('scans').createIndex({ scan_type: 1, created_at_utc: -1 }),
        mdb.collection('scans').createIndex({ created_at_utc: -1 }),
        mdb.collection('scans').createIndex({ image_filename: 1 }),
        mdb.collection('url_scans').createIndex({ scan_id: 1 }, { unique: true }),
        mdb.collection('url_scans').createIndex({ user_id: 1, created_at_utc: -1 }),
        mdb.collection('url_scans').createIndex({ client_token: 1, created_at_utc: -1 }),
        mdb.collection('scan_images').createIndex({ filename: 1 }, { unique: true }),
        mdb.collection('votes').createIndex({ scan_id: 1, voter_key: 1 }, { unique: true }),
        mdb.collection('comments').createIndex({ scan_id: 1, id: -1 }),
        mdb.collection('admin_transfer_logs').createIndex({ id: -1 }),
        mdb.collection('oauth_states').createIndex({ state: 1 }, { unique: true }),
        mdb.collection('oauth_codes').createIndex({ code: 1 }, { unique: true }),
      ]);

      await mdb.collection('app_settings').updateOne(
        { _id: 'admin_email' },
        { $setOnInsert: { value: defaultAdminEmail, updated_at_utc: new Date().toISOString() } },
        { upsert: true }
      );
      return { mode, dbName: mongoDbName };
    }

    if (process.env.REQUIRE_MONGODB === 'true') {
      throw new Error('MONGODB_URI is required when REQUIRE_MONGODB=true.');
    }

    const { DatabaseSync } = require('node:sqlite');
    sqliteDb = new DatabaseSync(sqlitePath);
    sqliteDb.exec('PRAGMA foreign_keys = ON;');
    sqliteDb.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        password_salt TEXT NOT NULL,
        auth_provider TEXT NOT NULL DEFAULT 'local',
        google_sub TEXT,
        avatar_url TEXT,
        created_at_utc TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        created_at_utc TEXT NOT NULL,
        expires_at_utc TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );
      CREATE TABLE IF NOT EXISTS scans (
        scan_id TEXT PRIMARY KEY,
        user_id INTEGER,
        client_token TEXT NOT NULL,
        created_at_utc TEXT NOT NULL,
        image_filename TEXT NOT NULL,
        image_path TEXT NOT NULL,
        image_sha256 TEXT NOT NULL,
        decoded_ok INTEGER NOT NULL,
        decoder_stage TEXT NOT NULL,
        raw_payload TEXT,
        payload_type TEXT NOT NULL,
        had_pandas_wrapper INTEGER NOT NULL DEFAULT 0,
        initial_url TEXT,
        initial_domain TEXT,
        expansion_status TEXT NOT NULL,
        final_url TEXT,
        final_domain TEXT,
        redirect_count INTEGER NOT NULL DEFAULT 0,
        domain_changed INTEGER NOT NULL DEFAULT 0,
        used_get_fallback INTEGER NOT NULL DEFAULT 0,
        redirect_chain_json TEXT NOT NULL,
        expansion_error TEXT,
        model_name TEXT NOT NULL,
        predicted_label TEXT NOT NULL,
        predicted_label_id INTEGER,
        prob_benign REAL,
        prob_phishing REAL,
        initial_prob_phishing REAL,
        inference_ms REAL NOT NULL DEFAULT 0.0,
        user_note TEXT NOT NULL DEFAULT '',
        scan_type TEXT NOT NULL DEFAULT 'qr_image',
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
      );
      CREATE TABLE IF NOT EXISTS url_scans (
        scan_id TEXT PRIMARY KEY,
        user_id INTEGER,
        client_token TEXT NOT NULL,
        created_at_utc TEXT NOT NULL,
        raw_url TEXT NOT NULL,
        initial_url TEXT,
        initial_domain TEXT,
        expansion_status TEXT NOT NULL,
        final_url TEXT,
        final_domain TEXT,
        redirect_count INTEGER NOT NULL DEFAULT 0,
        domain_changed INTEGER NOT NULL DEFAULT 0,
        predicted_label TEXT NOT NULL,
        predicted_label_id INTEGER,
        prob_benign REAL,
        prob_phishing REAL,
        inference_ms REAL NOT NULL DEFAULT 0.0,
        user_note TEXT NOT NULL DEFAULT '',
        FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
      );
      CREATE TABLE IF NOT EXISTS votes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id TEXT NOT NULL,
        user_id INTEGER,
        voter_key TEXT NOT NULL,
        is_correct INTEGER NOT NULL,
        created_at_utc TEXT NOT NULL,
        updated_at_utc TEXT NOT NULL,
        UNIQUE (scan_id, voter_key),
        FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
      );
      CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id TEXT NOT NULL,
        user_id INTEGER,
        author_label TEXT NOT NULL,
        vote_snapshot TEXT NOT NULL DEFAULT 'none',
        comment_text TEXT NOT NULL,
        created_at_utc TEXT NOT NULL,
        FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
      );
      CREATE TABLE IF NOT EXISTS app_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at_utc TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS admin_transfer_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        from_email TEXT NOT NULL,
        to_email TEXT NOT NULL,
        transferred_at_utc TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS oauth_states (
        state TEXT PRIMARY KEY,
        code_verifier TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        return_origin TEXT NOT NULL,
        expires_at_utc TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS oauth_codes (
        code TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        expires_at_utc TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );
      CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id);
      CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at_utc DESC);
      CREATE INDEX IF NOT EXISTS idx_votes_scan_id ON votes(scan_id);
      CREATE INDEX IF NOT EXISTS idx_comments_scan_id ON comments(scan_id);
      CREATE INDEX IF NOT EXISTS idx_url_scans_user ON url_scans(user_id, created_at_utc DESC);
      CREATE INDEX IF NOT EXISTS idx_url_scans_client ON url_scans(client_token, created_at_utc DESC);
    `);
    sqliteDb
      .prepare(`INSERT OR IGNORE INTO app_settings (key, value, updated_at_utc) VALUES ('admin_email', ?, ?)`)
      .run(defaultAdminEmail, new Date().toISOString());

    const userCols = new Set(sqliteDb.prepare('PRAGMA table_info(users)').all().map((c) => c.name));
    if (!userCols.has('auth_provider')) {
      sqliteDb.exec("ALTER TABLE users ADD COLUMN auth_provider TEXT NOT NULL DEFAULT 'local';");
    }
    if (!userCols.has('google_sub')) {
      sqliteDb.exec('ALTER TABLE users ADD COLUMN google_sub TEXT;');
    }
    if (!userCols.has('avatar_url')) {
      sqliteDb.exec('ALTER TABLE users ADD COLUMN avatar_url TEXT;');
    }
    const scanCols = new Set(sqliteDb.prepare('PRAGMA table_info(scans)').all().map((c) => c.name));
    if (!scanCols.has('scan_type')) {
      sqliteDb.exec("ALTER TABLE scans ADD COLUMN scan_type TEXT NOT NULL DEFAULT 'qr_image';");
      sqliteDb.exec("UPDATE scans SET scan_type = 'url_direct' WHERE decoder_stage = 'direct_url_input';");
    }
    sqliteDb.exec('CREATE INDEX IF NOT EXISTS idx_scans_type ON scans(scan_type, created_at_utc DESC);');
    return { mode, dbName: sqlitePath };
  }

  async function close() {
    if (mongoClient) await mongoClient.close();
    if (sqliteDb) sqliteDb.close();
  }

  async function getAdminEmail() {
    if (mode === 'mongodb') {
      const doc = await mdb.collection('app_settings').findOne({ _id: 'admin_email' });
      return String(doc?.value || defaultAdminEmail).trim().toLowerCase();
    }
    const row = sqliteDb.prepare("SELECT value FROM app_settings WHERE key = 'admin_email'").get();
    return String(row?.value || defaultAdminEmail).trim().toLowerCase();
  }

  async function transferAdminEmail({ fromEmail, toEmail, now }) {
    if (mode === 'mongodb') {
      await mdb.collection('app_settings').updateOne(
        { _id: 'admin_email' },
        { $set: { value: toEmail, updated_at_utc: now } },
        { upsert: true }
      );
      const id = await nextSeq('admin_transfer_logs');
      await mdb.collection('admin_transfer_logs').insertOne({
        id,
        from_email: fromEmail,
        to_email: toEmail,
        transferred_at_utc: now,
      });
      return;
    }
    sqliteDb
      .prepare(
        `INSERT INTO app_settings (key, value, updated_at_utc) VALUES ('admin_email', ?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at_utc = excluded.updated_at_utc`
      )
      .run(toEmail, now);
    sqliteDb
      .prepare(`INSERT INTO admin_transfer_logs (from_email, to_email, transferred_at_utc) VALUES (?, ?, ?)`)
      .run(fromEmail, toEmail, now);
  }

  async function getTransferLogs(limit = 20) {
    if (mode === 'mongodb') {
      return mdb
        .collection('admin_transfer_logs')
        .find({}, { projection: { _id: 0 } })
        .sort({ id: -1 })
        .limit(limit)
        .toArray();
    }
    return sqliteDb
      .prepare('SELECT id, from_email, to_email, transferred_at_utc FROM admin_transfer_logs ORDER BY id DESC LIMIT ?')
      .all(limit)
      .map((r) => ({ ...r, id: Number(r.id) }));
  }

  async function countUsers() {
    if (mode === 'mongodb') {
      return mdb.collection('users').countDocuments();
    }
    return Number(sqliteDb.prepare('SELECT COUNT(*) AS cnt FROM users').get()?.cnt || 0);
  }

  async function getUserByEmail(email) {
    if (mode === 'mongodb') {
      return mdb.collection('users').findOne({ email }, { projection: { _id: 0 } });
    }
    const row = sqliteDb
      .prepare(
        'SELECT id, email, display_name, password_hash, password_salt, auth_provider, google_sub, avatar_url, created_at_utc FROM users WHERE email = ?'
      )
      .get(email);
    return row ? { ...row, id: Number(row.id) } : null;
  }

  async function getUserById(id) {
    if (mode === 'mongodb') {
      return mdb.collection('users').findOne({ id: Number(id) }, { projection: { _id: 0 } });
    }
    const row = sqliteDb
      .prepare(
        'SELECT id, email, display_name, password_hash, password_salt, auth_provider, google_sub, avatar_url, created_at_utc FROM users WHERE id = ?'
      )
      .get(Number(id));
    return row ? { ...row, id: Number(row.id) } : null;
  }

  async function createUser({ email, displayName, hashHex, saltHex, now }) {
    if (mode === 'mongodb') {
      const id = await nextSeq('users');
      await mdb.collection('users').insertOne({
        id,
        email,
        display_name: displayName,
        password_hash: hashHex,
        password_salt: saltHex,
        auth_provider: 'local',
        google_sub: null,
        avatar_url: null,
        created_at_utc: now,
      });
      return id;
    }
    const info = sqliteDb
      .prepare(
        `INSERT INTO users (email, display_name, password_hash, password_salt, auth_provider, google_sub, avatar_url, created_at_utc)
         VALUES (?, ?, ?, ?, 'local', NULL, NULL, ?)`
      )
      .run(email, displayName, hashHex, saltHex, now);
    return Number(info.lastInsertRowid);
  }

  async function upsertGoogleUser({ email, displayName, googleSub, avatarUrl, now }) {
    const existing = await getUserByEmail(email);
    if (existing) {
      const hasLocalPass = Boolean(existing.password_hash && existing.password_salt);
      const nextProvider = hasLocalPass ? 'local,google' : 'google';
      const nextName = existing.display_name || displayName || email.split('@')[0];
      if (mode === 'mongodb') {
        await mdb.collection('users').updateOne(
          { id: Number(existing.id) },
          {
            $set: {
              display_name: nextName,
              auth_provider: nextProvider,
              google_sub: googleSub || existing.google_sub || null,
              avatar_url: avatarUrl || existing.avatar_url || null,
            },
          }
        );
      } else {
        sqliteDb
          .prepare(
            `UPDATE users
             SET display_name = ?, auth_provider = ?, google_sub = ?, avatar_url = ?
             WHERE id = ?`
          )
          .run(
            nextName,
            nextProvider,
            googleSub || existing.google_sub || null,
            avatarUrl || existing.avatar_url || null,
            Number(existing.id)
          );
      }
      return Number(existing.id);
    }

    const cleanName = displayName || email.split('@')[0];
    if (mode === 'mongodb') {
      const id = await nextSeq('users');
      await mdb.collection('users').insertOne({
        id,
        email,
        display_name: cleanName,
        password_hash: '',
        password_salt: '',
        auth_provider: 'google',
        google_sub: googleSub || null,
        avatar_url: avatarUrl || null,
        created_at_utc: now,
      });
      return id;
    }
    const info = sqliteDb
      .prepare(
        `INSERT INTO users (email, display_name, password_hash, password_salt, auth_provider, google_sub, avatar_url, created_at_utc)
         VALUES (?, ?, '', '', 'google', ?, ?, ?)`
      )
      .run(email, cleanName, googleSub || null, avatarUrl || null, now);
    return Number(info.lastInsertRowid);
  }

  async function createSession({ token, userId, now, expires }) {
    if (mode === 'mongodb') {
      await mdb.collection('sessions').insertOne({
        token,
        user_id: Number(userId),
        created_at_utc: now,
        expires_at_utc: expires,
      });
      return;
    }
    sqliteDb
      .prepare('INSERT INTO sessions (token, user_id, created_at_utc, expires_at_utc) VALUES (?, ?, ?, ?)')
      .run(token, userId, now, expires);
  }

  async function getSessionUser(sessionToken, nowIso) {
    if (!sessionToken) return null;
    if (mode === 'mongodb') {
      const sess = await mdb.collection('sessions').findOne({ token: sessionToken });
      if (!sess) return null;
      if (sess.expires_at_utc < nowIso) {
        await mdb.collection('sessions').deleteOne({ token: sessionToken });
        return null;
      }
      const u = await getUserById(sess.user_id);
      if (!u) return null;
      return {
        id: Number(u.id),
        email: u.email,
        display_name: u.display_name,
        auth_provider: u.auth_provider || 'local',
        has_password: Boolean(u.password_hash && u.password_salt),
        avatar_url: u.avatar_url || null,
      };
    }
    const row = sqliteDb
      .prepare(
        `SELECT u.id, u.email, u.display_name, u.password_hash, u.password_salt, u.auth_provider, u.avatar_url, s.expires_at_utc
         FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token = ?`
      )
      .get(sessionToken);
    if (!row) return null;
    if (row.expires_at_utc < nowIso) {
      sqliteDb.prepare('DELETE FROM sessions WHERE token = ?').run(sessionToken);
      return null;
    }
    return {
      id: Number(row.id),
      email: row.email,
      display_name: row.display_name,
      auth_provider: row.auth_provider || 'local',
      has_password: Boolean(row.password_hash && row.password_salt),
      avatar_url: row.avatar_url || null,
    };
  }

  async function deleteSession(sessionToken) {
    if (!sessionToken) return;
    if (mode === 'mongodb') {
      await mdb.collection('sessions').deleteOne({ token: sessionToken });
      return;
    }
    sqliteDb.prepare('DELETE FROM sessions WHERE token = ?').run(sessionToken);
  }

  async function createOAuthState({ state, codeVerifier, redirectUri, returnOrigin, expiresAtUtc }) {
    if (mode === 'mongodb') {
      await mdb.collection('oauth_states').insertOne({
        state,
        code_verifier: codeVerifier,
        redirect_uri: redirectUri,
        return_origin: returnOrigin,
        expires_at_utc: expiresAtUtc,
      });
      return;
    }
    sqliteDb
      .prepare(
        `INSERT INTO oauth_states (state, code_verifier, redirect_uri, return_origin, expires_at_utc)
         VALUES (?, ?, ?, ?, ?)`
      )
      .run(state, codeVerifier, redirectUri, returnOrigin, expiresAtUtc);
  }

  async function consumeOAuthState(state, nowIso) {
    if (!state) return null;
    if (mode === 'mongodb') {
      const doc = await mdb.collection('oauth_states').findOneAndDelete({ state });
      if (!doc || doc.expires_at_utc < nowIso) return null;
      return {
        state: doc.state,
        codeVerifier: doc.code_verifier,
        redirectUri: doc.redirect_uri,
        returnOrigin: doc.return_origin,
      };
    }
    const row = sqliteDb
      .prepare(
        'SELECT state, code_verifier, redirect_uri, return_origin, expires_at_utc FROM oauth_states WHERE state = ?'
      )
      .get(state);
    sqliteDb.prepare('DELETE FROM oauth_states WHERE state = ?').run(state);
    if (!row || row.expires_at_utc < nowIso) return null;
    return {
      state: row.state,
      codeVerifier: row.code_verifier,
      redirectUri: row.redirect_uri,
      returnOrigin: row.return_origin,
    };
  }

  async function createOAuthCode({ code, userId, expiresAtUtc }) {
    if (mode === 'mongodb') {
      await mdb.collection('oauth_codes').insertOne({
        code,
        user_id: Number(userId),
        expires_at_utc: expiresAtUtc,
      });
      return;
    }
    sqliteDb
      .prepare('INSERT INTO oauth_codes (code, user_id, expires_at_utc) VALUES (?, ?, ?)')
      .run(code, Number(userId), expiresAtUtc);
  }

  async function consumeOAuthCode(code, nowIso) {
    if (!code) return null;
    if (mode === 'mongodb') {
      const doc = await mdb.collection('oauth_codes').findOneAndDelete({ code });
      if (!doc || doc.expires_at_utc < nowIso) return null;
      return { userId: Number(doc.user_id) };
    }
    const row = sqliteDb
      .prepare('SELECT user_id, expires_at_utc FROM oauth_codes WHERE code = ?')
      .get(code);
    sqliteDb.prepare('DELETE FROM oauth_codes WHERE code = ?').run(code);
    if (!row || row.expires_at_utc < nowIso) return null;
    return { userId: Number(row.user_id) };
  }

  async function claimAnonymousScans(userId, clientToken) {
    if (!clientToken) return;
    if (mode === 'mongodb') {
      await Promise.all([
        mdb
          .collection('scans')
          .updateMany({ user_id: null, client_token: clientToken }, { $set: { user_id: Number(userId) } }),
        mdb
          .collection('url_scans')
          .updateMany({ user_id: null, client_token: clientToken }, { $set: { user_id: Number(userId) } }),
      ]);
      return;
    }
    sqliteDb
      .prepare('UPDATE scans SET user_id = ? WHERE user_id IS NULL AND client_token = ?')
      .run(userId, clientToken);
    sqliteDb
      .prepare('UPDATE url_scans SET user_id = ? WHERE user_id IS NULL AND client_token = ?')
      .run(userId, clientToken);
  }

  function buildUrlScanRecord(scanDoc) {
    return {
      scan_id: scanDoc.scan_id,
      user_id: scanDoc.user_id !== null && scanDoc.user_id !== undefined ? Number(scanDoc.user_id) : null,
      client_token: scanDoc.client_token,
      created_at_utc: scanDoc.created_at_utc,
      raw_url: scanDoc.raw_payload || scanDoc.initial_url || '',
      initial_url: scanDoc.initial_url,
      initial_domain: scanDoc.initial_domain || '',
      expansion_status: scanDoc.expansion_status,
      final_url: scanDoc.final_url,
      final_domain: scanDoc.final_domain || '',
      redirect_count: Number(scanDoc.redirect_count || 0),
      domain_changed: Boolean(scanDoc.domain_changed),
      predicted_label: scanDoc.predicted_label,
      predicted_label_id:
        scanDoc.predicted_label_id !== null && scanDoc.predicted_label_id !== undefined
          ? Number(scanDoc.predicted_label_id)
          : null,
      prob_benign: scanDoc.prob_benign ?? null,
      prob_phishing: scanDoc.prob_phishing ?? null,
      inference_ms: Number(scanDoc.inference_ms || 0),
      user_note: scanDoc.user_note || '',
    };
  }

  async function insertScan(scanDoc, imageBuffer, contentType) {
    const scanType =
      scanDoc.scan_type ||
      (scanDoc.decoder_stage === 'direct_url_input' ? 'url_direct' : 'qr_image');
    if (mode === 'mongodb') {
      await mdb.collection('scans').insertOne({ ...scanDoc, scan_type: scanType });
      if (scanType === 'url_direct') {
        await mdb.collection('url_scans').insertOne(buildUrlScanRecord(scanDoc));
      }
      if (imageBuffer && Buffer.isBuffer(imageBuffer)) {
        await mdb.collection('scan_images').updateOne(
          { filename: scanDoc.image_filename },
          {
            $set: {
              scan_id: scanDoc.scan_id,
              filename: scanDoc.image_filename,
              content_type: contentType || 'image/png',
              data: new Binary(imageBuffer),
              created_at_utc: scanDoc.created_at_utc,
            },
          },
          { upsert: true }
        );
      }
      return;
    }
    sqliteDb
      .prepare(
        `INSERT INTO scans (
          scan_id, user_id, client_token, created_at_utc,
          image_filename, image_path, image_sha256,
          decoded_ok, decoder_stage, raw_payload, payload_type, had_pandas_wrapper,
          initial_url, initial_domain, expansion_status, final_url, final_domain,
          redirect_count, domain_changed, used_get_fallback, redirect_chain_json,
          expansion_error, model_name, predicted_label, predicted_label_id,
          prob_benign, prob_phishing, initial_prob_phishing, inference_ms, user_note, scan_type
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        scanDoc.scan_id,
        scanDoc.user_id,
        scanDoc.client_token,
        scanDoc.created_at_utc,
        scanDoc.image_filename,
        scanDoc.image_path,
        scanDoc.image_sha256,
        scanDoc.decoded_ok ? 1 : 0,
        scanDoc.decoder_stage,
        scanDoc.raw_payload,
        scanDoc.payload_type,
        scanDoc.had_pandas_wrapper ? 1 : 0,
        scanDoc.initial_url,
        scanDoc.initial_domain,
        scanDoc.expansion_status,
        scanDoc.final_url,
        scanDoc.final_domain,
        Number(scanDoc.redirect_count || 0),
        scanDoc.domain_changed ? 1 : 0,
        scanDoc.used_get_fallback ? 1 : 0,
        JSON.stringify(scanDoc.redirect_chain || []),
        scanDoc.expansion_error,
        scanDoc.model_name,
        scanDoc.predicted_label,
        scanDoc.predicted_label_id,
        scanDoc.prob_benign,
        scanDoc.prob_phishing,
        scanDoc.initial_prob_phishing,
        Number(scanDoc.inference_ms || 0),
        scanDoc.user_note || '',
        scanType
      );
    if (scanType === 'url_direct') {
      const uRec = buildUrlScanRecord(scanDoc);
      sqliteDb
        .prepare(
          `INSERT INTO url_scans (
            scan_id, user_id, client_token, created_at_utc, raw_url,
            initial_url, initial_domain, expansion_status, final_url, final_domain,
            redirect_count, domain_changed, predicted_label, predicted_label_id,
            prob_benign, prob_phishing, inference_ms, user_note
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          uRec.scan_id,
          uRec.user_id,
          uRec.client_token,
          uRec.created_at_utc,
          uRec.raw_url,
          uRec.initial_url,
          uRec.initial_domain,
          uRec.expansion_status,
          uRec.final_url,
          uRec.final_domain,
          uRec.redirect_count,
          uRec.domain_changed ? 1 : 0,
          uRec.predicted_label,
          uRec.predicted_label_id,
          uRec.prob_benign,
          uRec.prob_phishing,
          uRec.inference_ms,
          uRec.user_note
        );
    }
  }

  async function getScanById(scanId) {
    if (mode === 'mongodb') {
      return mdb.collection('scans').findOne({ scan_id: scanId }, { projection: { _id: 0 } });
    }
    return sqliteDb.prepare('SELECT * FROM scans WHERE scan_id = ?').get(scanId) || null;
  }

  async function getScanByFilename(filename) {
    if (mode === 'mongodb') {
      return mdb.collection('scans').findOne({ image_filename: filename }, { projection: { _id: 0 } });
    }
    return sqliteDb.prepare('SELECT * FROM scans WHERE image_filename = ?').get(filename) || null;
  }

  async function getStoredImage(filename) {
    if (mode === 'mongodb') {
      const doc = await mdb.collection('scan_images').findOne({ filename });
      if (doc && doc.data) {
        const buf = Buffer.isBuffer(doc.data)
          ? doc.data
          : Buffer.from(doc.data.buffer ? doc.data.buffer : doc.data.value(true));
        return { buffer: buf, contentType: doc.content_type || 'image/png' };
      }
    }
    const safeName = path.basename(filename);
    const target = path.resolve(qrImagesDir, safeName);
    if (target.startsWith(qrImagesDir) && fs.existsSync(target)) {
      return { buffer: fs.readFileSync(target), contentType: null, filePath: target };
    }
    return null;
  }

  function normalizeScanFields(scanRow) {
    const isSqlite = typeof scanRow.decoded_ok === 'number';
    return {
      scan_id: scanRow.scan_id,
      user_id: scanRow.user_id !== null && scanRow.user_id !== undefined ? Number(scanRow.user_id) : null,
      client_token: scanRow.client_token,
      created_at_utc: scanRow.created_at_utc,
      image_filename: scanRow.image_filename,
      image_path: scanRow.image_path,
      image_url:
        scanRow.image_path === 'url_direct' || scanRow.decoder_stage === 'direct_url_input'
          ? ''
          : `/collected-images/${scanRow.image_filename}`,
      image_sha256: scanRow.image_sha256,
      decoded_ok: isSqlite ? scanRow.decoded_ok === 1 : Boolean(scanRow.decoded_ok),
      decoder_stage: scanRow.decoder_stage,
      raw_payload: scanRow.raw_payload,
      payload_type: scanRow.payload_type,
      had_pandas_wrapper: isSqlite ? scanRow.had_pandas_wrapper === 1 : Boolean(scanRow.had_pandas_wrapper),
      initial_url: scanRow.initial_url,
      initial_domain: scanRow.initial_domain || '',
      expansion_status: scanRow.expansion_status,
      final_url: scanRow.final_url,
      final_domain: scanRow.final_domain || '',
      redirect_count: Number(scanRow.redirect_count || 0),
      domain_changed: isSqlite ? scanRow.domain_changed === 1 : Boolean(scanRow.domain_changed),
      used_get_fallback: isSqlite ? scanRow.used_get_fallback === 1 : Boolean(scanRow.used_get_fallback),
      redirect_chain: isSqlite
        ? JSON.parse(scanRow.redirect_chain_json || '[]')
        : Array.isArray(scanRow.redirect_chain)
        ? scanRow.redirect_chain
        : [],
      expansion_error: scanRow.expansion_error,
      model_name: scanRow.model_name,
      predicted_label: scanRow.predicted_label,
      predicted_label_id:
        scanRow.predicted_label_id !== null && scanRow.predicted_label_id !== undefined
          ? Number(scanRow.predicted_label_id)
          : null,
      prob_benign: scanRow.prob_benign ?? null,
      prob_phishing: scanRow.prob_phishing ?? null,
      initial_prob_phishing: scanRow.initial_prob_phishing ?? null,
      inference_ms: Number(scanRow.inference_ms || 0),
      user_note: scanRow.user_note || '',
      scan_type:
        scanRow.scan_type ||
        (scanRow.decoder_stage === 'direct_url_input' ? 'url_direct' : 'qr_image'),
    };
  }

  async function hydrateScans(scanRows, voterKey = null) {
    if (!scanRows.length) return [];
    if (mode === 'mongodb') {
      const scanIds = scanRows.map((r) => r.scan_id);
      const [votesList, commentsList] = await Promise.all([
        mdb.collection('votes').find({ scan_id: { $in: scanIds } }).toArray(),
        mdb.collection('comments').find({ scan_id: { $in: scanIds } }).sort({ id: -1 }).toArray(),
      ]);

      const voteAgg = new Map();
      for (const v of votesList) {
        let entry = voteAgg.get(v.scan_id);
        if (!entry) {
          entry = { correct: 0, incorrect: 0, myVote: null };
          voteAgg.set(v.scan_id, entry);
        }
        if (v.is_correct === 1 || v.is_correct === true) entry.correct += 1;
        else entry.incorrect += 1;
        if (voterKey && v.voter_key === voterKey) {
          entry.myVote = v.is_correct === 1 || v.is_correct === true;
        }
      }

      const commMap = new Map();
      for (const c of commentsList) {
        if (!commMap.has(c.scan_id)) commMap.set(c.scan_id, []);
        commMap.get(c.scan_id).push({
          id: Number(c.id),
          author_label: c.author_label,
          vote_snapshot: c.vote_snapshot,
          comment_text: c.comment_text,
          created_at_utc: c.created_at_utc,
        });
      }

      return scanRows.map((r) => {
        const base = normalizeScanFields(r);
        delete base.client_token;
        delete base.image_filename;
        delete base.image_path;
        const va = voteAgg.get(r.scan_id) || { correct: 0, incorrect: 0, myVote: null };
        return {
          ...base,
          votes_correct: va.correct,
          votes_incorrect: va.incorrect,
          my_vote: va.myVote,
          comments: commMap.get(r.scan_id) || [],
        };
      });
    }

    return scanRows.map((scanRow) => {
      const voteStats = sqliteDb
        .prepare(
          `SELECT
             COALESCE(SUM(CASE WHEN is_correct = 1 THEN 1 ELSE 0 END), 0) AS votes_correct,
             COALESCE(SUM(CASE WHEN is_correct = 0 THEN 1 ELSE 0 END), 0) AS votes_incorrect
           FROM votes WHERE scan_id = ?`
        )
        .get(scanRow.scan_id);

      let myVote = null;
      if (voterKey) {
        const mv = sqliteDb
          .prepare('SELECT is_correct FROM votes WHERE scan_id = ? AND voter_key = ?')
          .get(scanRow.scan_id, voterKey);
        if (mv) myVote = mv.is_correct === 1;
      }
      const comments = sqliteDb
        .prepare(
          `SELECT id, author_label, vote_snapshot, comment_text, created_at_utc
           FROM comments WHERE scan_id = ? ORDER BY id DESC`
        )
        .all(scanRow.scan_id)
        .map((c) => ({
          id: Number(c.id),
          author_label: c.author_label,
          vote_snapshot: c.vote_snapshot,
          comment_text: c.comment_text,
          created_at_utc: c.created_at_utc,
        }));

      const base = normalizeScanFields(scanRow);
      delete base.client_token;
      delete base.image_filename;
      delete base.image_path;
      return {
        ...base,
        votes_correct: Number(voteStats.votes_correct || 0),
        votes_incorrect: Number(voteStats.votes_incorrect || 0),
        my_vote: myVote,
        comments,
      };
    });
  }

  async function hydrateScan(scanRow, voterKey = null) {
    const res = await hydrateScans([scanRow], voterKey);
    return res[0];
  }

  async function upsertVote({ scanId, userId, voterKey, isCorrect, now }) {
    if (mode === 'mongodb') {
      const val = isCorrect ? 1 : 0;
      const update = {
        $set: { is_correct: val, updated_at_utc: now },
        $setOnInsert: { scan_id: scanId, voter_key: voterKey, created_at_utc: now },
      };
      if (userId !== null && userId !== undefined) {
        update.$set.user_id = Number(userId);
      } else {
        update.$setOnInsert.user_id = null;
      }
      await mdb.collection('votes').updateOne({ scan_id: scanId, voter_key: voterKey }, update, { upsert: true });
      return;
    }
    sqliteDb
      .prepare(
        `INSERT INTO votes (scan_id, user_id, voter_key, is_correct, created_at_utc, updated_at_utc)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(scan_id, voter_key) DO UPDATE SET
           is_correct = excluded.is_correct,
           user_id = COALESCE(excluded.user_id, votes.user_id),
           updated_at_utc = excluded.updated_at_utc`
      )
      .run(scanId, userId, voterKey, isCorrect ? 1 : 0, now, now);
  }

  async function getUserVote(scanId, voterKey) {
    if (mode === 'mongodb') {
      return mdb.collection('votes').findOne({ scan_id: scanId, voter_key: voterKey });
    }
    return sqliteDb.prepare('SELECT is_correct FROM votes WHERE scan_id = ? AND voter_key = ?').get(scanId, voterKey);
  }

  async function insertComment({ scanId, userId, authorLabel, voteSnapshot, commentText, now }) {
    if (mode === 'mongodb') {
      const id = await nextSeq('comments');
      await mdb.collection('comments').insertOne({
        id,
        scan_id: scanId,
        user_id: userId !== null && userId !== undefined ? Number(userId) : null,
        author_label: authorLabel,
        vote_snapshot: voteSnapshot,
        comment_text: commentText,
        created_at_utc: now,
      });
      return;
    }
    sqliteDb
      .prepare(
        `INSERT INTO comments (scan_id, user_id, author_label, vote_snapshot, comment_text, created_at_utc)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(scanId, userId, authorLabel, voteSnapshot, commentText, now);
  }

  async function updateScanOwnership(scanId, userId) {
    if (mode === 'mongodb') {
      await Promise.all([
        mdb.collection('scans').updateOne({ scan_id: scanId }, { $set: { user_id: Number(userId) } }),
        mdb.collection('url_scans').updateOne({ scan_id: scanId }, { $set: { user_id: Number(userId) } }),
      ]);
      return;
    }
    sqliteDb.prepare('UPDATE scans SET user_id = ? WHERE scan_id = ?').run(userId, scanId);
    sqliteDb.prepare('UPDATE url_scans SET user_id = ? WHERE scan_id = ?').run(userId, scanId);
  }

  async function updateScanNote({ scanId, note }) {
    if (mode === 'mongodb') {
      await Promise.all([
        mdb.collection('scans').updateOne({ scan_id: scanId }, { $set: { user_note: note } }),
        mdb.collection('url_scans').updateOne({ scan_id: scanId }, { $set: { user_note: note } }),
      ]);
      return getScanById(scanId);
    }
    sqliteDb.prepare('UPDATE scans SET user_note = ? WHERE scan_id = ?').run(note, scanId);
    sqliteDb.prepare('UPDATE url_scans SET user_note = ? WHERE scan_id = ?').run(note, scanId);
    return getScanById(scanId);
  }

  async function getUserHistory(userId, limit = 100, scanType = 'all') {
    if (mode === 'mongodb') {
      const query = { user_id: Number(userId) };
      if (scanType === 'url_direct') {
        query.$or = [{ scan_type: 'url_direct' }, { decoder_stage: 'direct_url_input' }];
      } else if (scanType === 'qr_image') {
        query.decoder_stage = { $ne: 'direct_url_input' };
      }
      return mdb
        .collection('scans')
        .find(query, { projection: { _id: 0 } })
        .sort({ created_at_utc: -1 })
        .limit(limit)
        .toArray();
    }
    if (scanType === 'url_direct') {
      return sqliteDb
        .prepare(
          "SELECT * FROM scans WHERE user_id = ? AND (scan_type = 'url_direct' OR decoder_stage = 'direct_url_input') ORDER BY created_at_utc DESC LIMIT ?"
        )
        .all(userId, limit);
    }
    if (scanType === 'qr_image') {
      return sqliteDb
        .prepare(
          "SELECT * FROM scans WHERE user_id = ? AND decoder_stage != 'direct_url_input' ORDER BY created_at_utc DESC LIMIT ?"
        )
        .all(userId, limit);
    }
    return sqliteDb
      .prepare('SELECT * FROM scans WHERE user_id = ? ORDER BY created_at_utc DESC LIMIT ?')
      .all(userId, limit);
  }

  async function getUserOrClientUrlHistory({ userId, clientToken, limit = 15 }) {
    if (!userId && !clientToken) return [];
    if (mode === 'mongodb') {
      const ownerFilter = userId ? { user_id: Number(userId) } : { client_token: clientToken };
      return mdb
        .collection('scans')
        .find(
          {
            ...ownerFilter,
            $or: [{ scan_type: 'url_direct' }, { decoder_stage: 'direct_url_input' }],
          },
          { projection: { _id: 0 } }
        )
        .sort({ created_at_utc: -1 })
        .limit(limit)
        .toArray();
    }
    if (userId) {
      return sqliteDb
        .prepare(
          "SELECT * FROM scans WHERE user_id = ? AND (scan_type = 'url_direct' OR decoder_stage = 'direct_url_input') ORDER BY created_at_utc DESC LIMIT ?"
        )
        .all(Number(userId), limit);
    }
    return sqliteDb
      .prepare(
        "SELECT * FROM scans WHERE client_token = ? AND (scan_type = 'url_direct' OR decoder_stage = 'direct_url_input') ORDER BY created_at_utc DESC LIMIT ?"
      )
      .all(clientToken, limit);
  }

  async function getRecentScans(limit = 20, scanType = 'all') {
    if (mode === 'mongodb') {
      const query = {};
      if (scanType === 'url_direct') {
        query.$or = [{ scan_type: 'url_direct' }, { decoder_stage: 'direct_url_input' }];
      } else if (scanType === 'qr_image') {
        query.decoder_stage = { $ne: 'direct_url_input' };
      }
      return mdb
        .collection('scans')
        .find(query, { projection: { _id: 0 } })
        .sort({ created_at_utc: -1 })
        .limit(limit)
        .toArray();
    }
    if (scanType === 'url_direct') {
      return sqliteDb
        .prepare(
          "SELECT * FROM scans WHERE (scan_type = 'url_direct' OR decoder_stage = 'direct_url_input') ORDER BY created_at_utc DESC LIMIT ?"
        )
        .all(limit);
    }
    if (scanType === 'qr_image') {
      return sqliteDb
        .prepare(
          "SELECT * FROM scans WHERE decoder_stage != 'direct_url_input' ORDER BY created_at_utc DESC LIMIT ?"
        )
        .all(limit);
    }
    return sqliteDb.prepare('SELECT * FROM scans ORDER BY created_at_utc DESC LIMIT ?').all(limit);
  }

  async function getAllScansWithStats() {
    if (mode === 'mongodb') {
      const [scans, votesList, commentsList] = await Promise.all([
        mdb.collection('scans').find({}, { projection: { _id: 0 } }).sort({ created_at_utc: -1 }).toArray(),
        mdb.collection('votes').find({}).toArray(),
        mdb.collection('comments').find({}, { projection: { scan_id: 1 } }).toArray(),
      ]);
      const voteCounts = new Map();
      for (const v of votesList) {
        let vc = voteCounts.get(v.scan_id);
        if (!vc) {
          vc = { correct: 0, incorrect: 0 };
          voteCounts.set(v.scan_id, vc);
        }
        if (v.is_correct === 1 || v.is_correct === true) vc.correct += 1;
        else vc.incorrect += 1;
      }
      const commCounts = new Map();
      for (const c of commentsList) {
        commCounts.set(c.scan_id, (commCounts.get(c.scan_id) || 0) + 1);
      }
      return scans.map((r) => {
        const norm = normalizeScanFields(r);
        const vc = voteCounts.get(r.scan_id) || { correct: 0, incorrect: 0 };
        return {
          ...norm,
          votes_correct: vc.correct,
          votes_incorrect: vc.incorrect,
          comment_count: commCounts.get(r.scan_id) || 0,
        };
      });
    }

    return sqliteDb
      .prepare(
        `SELECT s.*,
           COALESCE(SUM(CASE WHEN v.is_correct = 1 THEN 1 ELSE 0 END), 0) AS votes_correct,
           COALESCE(SUM(CASE WHEN v.is_correct = 0 THEN 1 ELSE 0 END), 0) AS votes_incorrect,
           (SELECT COUNT(*) FROM comments c WHERE c.scan_id = s.scan_id) AS comment_count
         FROM scans s
         LEFT JOIN votes v ON v.scan_id = s.scan_id
         GROUP BY s.scan_id
         ORDER BY s.created_at_utc DESC`
      )
      .all()
      .map((r) => ({
        ...normalizeScanFields(r),
        votes_correct: Number(r.votes_correct || 0),
        votes_incorrect: Number(r.votes_incorrect || 0),
        comment_count: Number(r.comment_count || 0),
      }));
  }

  return {
    init,
    close,
    getMode: () => mode,
    getAdminEmail,
    transferAdminEmail,
    getTransferLogs,
    countUsers,
    getUserByEmail,
    getUserById,
    createUser,
    upsertGoogleUser,
    createSession,
    getSessionUser,
    deleteSession,
    createOAuthState,
    consumeOAuthState,
    createOAuthCode,
    consumeOAuthCode,
    claimAnonymousScans,
    insertScan,
    getScanById,
    getScanByFilename,
    getStoredImage,
    hydrateScan,
    hydrateScans,
    upsertVote,
    getUserVote,
    insertComment,
    updateScanOwnership,
    updateScanNote,
    getUserHistory,
    getUserOrClientUrlHistory,
    getRecentScans,
    getAllScansWithStats,
  };
}

module.exports = { buildDb };
