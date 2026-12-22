#!/usr/bin/env node
'use strict';

/**
 * Migrate existing local SQLite data (`collected_data/quishing_web.db` + `qr_images/`)
 * into MongoDB (`MONGODB_URI` + `MONGODB_DB_NAME`).
 */
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { Binary, MongoClient } = require('mongodb');

const MIME_BY_EXT = {
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.bmp': 'image/bmp',
};

async function main() {
  const mongoUri = (process.env.MONGODB_URI || '').trim();
  if (!mongoUri) {
    console.error('ERROR: Please set MONGODB_URI environment variable first.');
    process.exit(1);
  }
  const dbName = (process.env.MONGODB_DB_NAME || 'quishing_guard').trim();
  const dataDir = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'collected_data'));
  const sqlitePath = path.join(dataDir, 'quishing_web.db');
  const imagesDir = path.join(dataDir, 'qr_images');

  if (!fs.existsSync(sqlitePath)) {
    console.log('No local SQLite DB found at', sqlitePath, '- nothing to migrate.');
    return;
  }

  const sqlite = new DatabaseSync(sqlitePath);
  const client = new MongoClient(mongoUri);
  await client.connect();
  const mdb = client.db(dbName);

  try {
    const users = sqlite.prepare('SELECT * FROM users').all();
    for (const u of users) {
      await mdb.collection('users').updateOne(
        { email: u.email },
        {
          $setOnInsert: {
            id: Number(u.id),
            email: u.email,
            display_name: u.display_name,
            password_hash: u.password_hash,
            password_salt: u.password_salt,
            created_at_utc: u.created_at_utc,
          },
        },
        { upsert: true }
      );
    }

    const scans = sqlite.prepare('SELECT * FROM scans').all();
    for (const s of scans) {
      await mdb.collection('scans').updateOne(
        { scan_id: s.scan_id },
        {
          $setOnInsert: {
            scan_id: s.scan_id,
            user_id: s.user_id !== null ? Number(s.user_id) : null,
            client_token: s.client_token,
            created_at_utc: s.created_at_utc,
            image_filename: s.image_filename,
            image_path: s.image_path,
            image_sha256: s.image_sha256,
            decoded_ok: s.decoded_ok === 1,
            decoder_stage: s.decoder_stage,
            raw_payload: s.raw_payload,
            payload_type: s.payload_type,
            had_pandas_wrapper: s.had_pandas_wrapper === 1,
            initial_url: s.initial_url,
            initial_domain: s.initial_domain || '',
            expansion_status: s.expansion_status,
            final_url: s.final_url,
            final_domain: s.final_domain || '',
            redirect_count: Number(s.redirect_count || 0),
            domain_changed: s.domain_changed === 1,
            used_get_fallback: s.used_get_fallback === 1,
            redirect_chain: JSON.parse(s.redirect_chain_json || '[]'),
            expansion_error: s.expansion_error,
            model_name: s.model_name,
            predicted_label: s.predicted_label,
            predicted_label_id: s.predicted_label_id !== null ? Number(s.predicted_label_id) : null,
            prob_benign: s.prob_benign,
            prob_phishing: s.prob_phishing,
            initial_prob_phishing: s.initial_prob_phishing,
            inference_ms: Number(s.inference_ms || 0),
            user_note: s.user_note || '',
          },
        },
        { upsert: true }
      );

      const imgPath = path.join(imagesDir, path.basename(s.image_filename));
      if (fs.existsSync(imgPath)) {
        const ext = path.extname(s.image_filename).toLowerCase();
        await mdb.collection('scan_images').updateOne(
          { filename: s.image_filename },
          {
            $setOnInsert: {
              scan_id: s.scan_id,
              filename: s.image_filename,
              content_type: MIME_BY_EXT[ext] || 'image/png',
              data: new Binary(fs.readFileSync(imgPath)),
              created_at_utc: s.created_at_utc,
            },
          },
          { upsert: true }
        );
      }
    }

    const votes = sqlite.prepare('SELECT * FROM votes').all();
    for (const v of votes) {
      await mdb.collection('votes').updateOne(
        { scan_id: v.scan_id, voter_key: v.voter_key },
        {
          $setOnInsert: {
            scan_id: v.scan_id,
            user_id: v.user_id !== null ? Number(v.user_id) : null,
            voter_key: v.voter_key,
            is_correct: Number(v.is_correct),
            created_at_utc: v.created_at_utc,
            updated_at_utc: v.updated_at_utc,
          },
        },
        { upsert: true }
      );
    }

    const comments = sqlite.prepare('SELECT * FROM comments').all();
    for (const c of comments) {
      await mdb.collection('comments').updateOne(
        { id: Number(c.id), scan_id: c.scan_id },
        {
          $setOnInsert: {
            id: Number(c.id),
            scan_id: c.scan_id,
            user_id: c.user_id !== null ? Number(c.user_id) : null,
            author_label: c.author_label,
            vote_snapshot: c.vote_snapshot,
            comment_text: c.comment_text,
            created_at_utc: c.created_at_utc,
          },
        },
        { upsert: true }
      );
    }

    const adminRow = sqlite.prepare("SELECT * FROM app_settings WHERE key = 'admin_email'").get();
    if (adminRow) {
      await mdb.collection('app_settings').updateOne(
        { _id: 'admin_email' },
        { $setOnInsert: { value: adminRow.value, updated_at_utc: adminRow.updated_at_utc } },
        { upsert: true }
      );
    }

    const logs = sqlite.prepare('SELECT * FROM admin_transfer_logs').all();
    for (const l of logs) {
      await mdb.collection('admin_transfer_logs').updateOne(
        { id: Number(l.id) },
        { $setOnInsert: { id: Number(l.id), from_email: l.from_email, to_email: l.to_email, transferred_at_utc: l.transferred_at_utc } },
        { upsert: true }
      );
    }

    const maxUserId = users.reduce((m, r) => Math.max(m, Number(r.id)), 0);
    const maxCommId = comments.reduce((m, r) => Math.max(m, Number(r.id)), 0);
    const maxLogId = logs.reduce((m, r) => Math.max(m, Number(r.id)), 0);
    for (const [name, val] of [['users', maxUserId], ['comments', maxCommId], ['admin_transfer_logs', maxLogId]]) {
      if (val > 0) {
        await mdb.collection('counters').updateOne({ _id: name }, { $max: { seq: val } }, { upsert: true });
      }
    }

    console.log(`Migrated to MongoDB (${dbName}): users=${users.length}, scans=${scans.length}, votes=${votes.length}, comments=${comments.length}`);
  } finally {
    sqlite.close();
    await client.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
