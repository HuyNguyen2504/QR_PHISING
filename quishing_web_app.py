#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""FastAPI Web Application for Quishing Detection using DistilBERT + QR Decoding + HTTP URL Expansion.

Features:
- Free QR image upload (PNG/JPG/WEBP/BMP) with multi-stage QR decoding & Kaggle wrapper sanitization.
- Controlled HTTP redirect chain expansion (HEAD + bounded GET Range, SSRF protection, loop/max-hop guards).
- Lightweight DistilBERT URL phishing classification on the recovered destination URL (plus initial URL comparison).
- Community / user Vote (Correct / Incorrect) and Comment system per scan.
- Email-based account registration & login (PBKDF2-HMAC-SHA256 + HTTP-only session cookie).
- Logged-in user QR scan history with image thumbnails and editable personal Notes.
- Continuous QR dataset collection (archived images + SQLite + JSONL + exportable CSV + evaluation dashboard).
"""
from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import numpy as np
import joblib
import torch
from fastapi import Cookie, FastAPI, File, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from qr_decoder import QRCodeDecoder, classify_and_normalize_payload
from url_expander import URLExpander

BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = Path(os.environ.get("QUISHING_MODEL_DIR", str(BASE_DIR / "models" / "distilbert_quishing")))
DATA_DIR = Path(os.environ.get("QUISHING_WEB_DATA_DIR", str(BASE_DIR / "collected_data")))
QR_IMAGES_DIR = DATA_DIR / "qr_images"
DB_PATH = DATA_DIR / "quishing_web.db"
JSONL_PATH = DATA_DIR / "collected_scans.jsonl"
TEMPLATES_DIR = BASE_DIR / "templates"

ALLOWED_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".bmp"}
MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PANDAS_SERIES_RE = re.compile(
    r"^\s*(\d+)\s+(.+?)\s*\nName:\s*url,\s*dtype:\s*object\s*$",
    re.DOTALL,
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    salt_bytes = salt if salt is not None else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 200_000)
    return dk.hex(), salt_bytes.hex()


def verify_password(password: str, expected_hash_hex: str, salt_hex: str) -> bool:
    dk_hex, _ = hash_password(password, bytes.fromhex(salt_hex))
    return hmac.compare_digest(dk_hex, expected_hash_hex)


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_storage() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    QR_IMAGES_DIR.mkdir(parents=True, exist_ok=True)
    conn = get_db()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                display_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                password_salt TEXT NOT NULL,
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

            CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id);
            CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at_utc DESC);
            CREATE INDEX IF NOT EXISTS idx_votes_scan_id ON votes(scan_id);
            CREATE INDEX IF NOT EXISTS idx_comments_scan_id ON comments(scan_id);
            """
        )
        conn.commit()
    finally:
        conn.close()


def _ensure_model_dir_ready(model_dir: Path) -> None:
    """Hydrate model directory from QUISHING_MODEL_BUNDLE_URL or QUISHING_HF_REPO if missing/LFS pointer."""
    weights_path = model_dir / "model.safetensors"
    has_real_weights = weights_path.exists() and weights_path.stat().st_size > 10_000
    if has_real_weights and (model_dir / "config.json").exists():
        return

    bundle_url = os.environ.get("QUISHING_MODEL_BUNDLE_URL", "").strip()
    if bundle_url:
        import tarfile
        import tempfile
        import zipfile
        import requests

        model_dir.mkdir(parents=True, exist_ok=True)
        resp = requests.get(bundle_url, timeout=180, stream=True)
        resp.raise_for_status()
        suffix = ".zip" if bundle_url.lower().endswith(".zip") else ".tar.gz"
        with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp:
            for chunk in resp.iter_content(chunk_size=1024 * 1024):
                if chunk:
                    tmp.write(chunk)
            tmp_path = Path(tmp.name)
        try:
            if suffix == ".zip":
                with zipfile.ZipFile(tmp_path, "r") as zf:
                    zf.extractall(model_dir)
            else:
                with tarfile.open(tmp_path, "r:gz") as tf:
                    tf.extractall(model_dir)
        finally:
            tmp_path.unlink(missing_ok=True)
        return

    hf_repo = os.environ.get("QUISHING_HF_REPO", "").strip()
    if hf_repo:
        from huggingface_hub import snapshot_download

        model_dir.mkdir(parents=True, exist_ok=True)
        snapshot_download(repo_id=hf_repo, local_dir=str(model_dir))


class QuishingAnalyzer:
    """Combines QRCodeDecoder + URLExpander + fine-tuned DistilBERT."""

    def __init__(self, model_dir: Path) -> None:
        self.model_dir = model_dir
        _ensure_model_dir_ready(model_dir)
        self.qr_decoder = QRCodeDecoder(allow_localhost=False)
        self.url_expander = URLExpander(
            timeout=1.8,
            max_redirects=6,
            allow_loopback_ips=None,
            allow_localhost=False,
            skip_direct_file_extensions=True,
            max_total_timeout=3.8,
        )
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        if self.device.type == "cpu":
            raw_threads = os.environ.get("QUISHING_TORCH_THREADS", "").strip()
            target_threads = int(raw_threads) if raw_threads.isdigit() else min(2, os.cpu_count() or 1)
            try:
                torch.set_num_threads(max(1, target_threads))
            except RuntimeError:
                pass
        weights_path = model_dir / "model.safetensors"
        if not (model_dir / "config.json").exists() or (weights_path.exists() and weights_path.stat().st_size < 10_000):
            raise FileNotFoundError(
                f"DistilBERT model directory not found or incomplete: {model_dir}. "
                "Ensure Git LFS pulled model.safetensors or set QUISHING_MODEL_BUNDLE_URL / QUISHING_HF_REPO."
            )
        self.tokenizer = AutoTokenizer.from_pretrained(str(model_dir))
        self.model = (
            AutoModelForSequenceClassification.from_pretrained(str(model_dir))
            .to(self.device)
            .eval()
        )
        card_path = model_dir / "model_card.json"
        self.model_card: dict[str, Any] = (
            json.loads(card_path.read_text(encoding="utf-8"))
            if card_path.exists()
            else {"model_name": str(model_dir.name)}
        )
        self.max_len = int(self.model_card.get("max_len", 128))
        self.scheme_www_stripped = bool(self.model_card.get("scheme_www_stripped", False))
        self.decision_threshold = float(self.model_card.get("decision_threshold", 0.5))
        self.distilbert_temperature = float(self.model_card.get("distilbert_temperature", 1.0))
        self.calibrator_weight = float(self.model_card.get("calibrator_weight", 0.0))
        cal_file = self.model_card.get("calibrator_file", "tfidf_calibrator.joblib")
        cal_path = model_dir / cal_file
        self.calibrator = joblib.load(cal_path) if (self.calibrator_weight > 0 and cal_path.exists()) else None
        if self.calibrator is not None:
            self.model_label = f"DistilBERT + TF-IDF Calibrator ({self.model_card.get('model_name', 'distilbert-base-uncased')})"
        else:
            self.model_label = f"DistilBERT ({self.model_card.get('model_name', 'distilbert-base-uncased')})"

    def predict_urls(self, urls: list[str]) -> list[dict[str, Any]]:
        if not urls:
            return []
        model_inputs = [
            re.sub(r"^https?://(?:www\.)?", "", str(u).strip().lower())
            if self.scheme_www_stripped
            else str(u)
            for u in urls
        ]
        inp = self.tokenizer(
            model_inputs,
            truncation=True,
            padding=True,
            max_length=self.max_len,
            return_tensors="pt",
        )
        inp = {k: v.to(self.device) for k, v in inp.items()}
        t0 = time.perf_counter()
        with torch.inference_mode():
            logits = self.model(**inp).logits / max(1e-3, self.distilbert_temperature)
            probs_arr = torch.softmax(logits, dim=1).cpu().numpy()

        cal_probs: list[float] | None = None
        if self.calibrator is not None:
            cal_inputs = [
                re.sub(r"^https?://(?:www\.)?", "", str(u).strip().lower())
                for u in urls
            ]
            cal_probs = self.calibrator.predict_proba(cal_inputs)[:, 1].tolist()

        total_ms = 1000.0 * (time.perf_counter() - t0)
        results: list[dict[str, Any]] = []
        for idx, probs in enumerate(probs_arr):
            p_phish = float(probs[1])
            if cal_probs is not None:
                w = self.calibrator_weight
                p_phish = (1.0 - w) * p_phish + w * float(cal_probs[idx])
            p_benign = 1.0 - p_phish
            pred_id = 1 if p_phish >= self.decision_threshold else 0
            results.append(
                {
                    "label_id": pred_id,
                    "label": "PHISHING" if pred_id == 1 else "BENIGN",
                    "prob_benign": p_benign,
                    "prob_phishing": p_phish,
                    "inference_ms": total_ms,
                }
            )
        return results

    def predict_url(self, url: str) -> dict[str, Any]:
        return self.predict_urls([url])[0]

    def _decode_qr_payload(self, image_path: Path) -> dict[str, Any]:
        """Decode QR image across multi-stage OpenCV/pyzbar and strip pandas wrappers."""
        d_res = self.qr_decoder.decode_image(image_path, mode="multistage")
        had_pandas_wrapper = False
        payload_type = d_res.payload_type
        is_http = d_res.is_http_url
        initial_url = d_res.normalized_url
        decode_err = d_res.error

        # Handle Kaggle pandas-Series wrapped QR codes transparently if uploaded
        if d_res.decoded_ok and not is_http and d_res.raw_payload:
            m = PANDAS_SERIES_RE.match(d_res.raw_payload)
            if m:
                had_pandas_wrapper = True
                cleaned = m.group(2).strip()
                payload_type, is_http, initial_url, decode_err = (
                    classify_and_normalize_payload(cleaned, allow_localhost=False)
                )
        return {
            "d_res": d_res,
            "had_pandas_wrapper": had_pandas_wrapper,
            "payload_type": payload_type,
            "is_http": is_http,
            "initial_url": initial_url,
            "decode_err": decode_err,
        }

    def decode_only(self, image_path: Path) -> dict[str, Any]:
        """Fast QR decode check for live mobile camera viewfinder frames."""
        dec = self._decode_qr_payload(image_path)
        d_res = dec["d_res"]
        return {
            "decoded_ok": bool(d_res.decoded_ok),
            "decoder_stage": d_res.decoder_stage,
            "payload_type": dec["payload_type"] if d_res.decoded_ok else "undecodable",
            "is_http_url": bool(dec["is_http"]),
            "initial_url": dec["initial_url"],
            "raw_payload": d_res.raw_payload if d_res.decoded_ok else None,
        }

    def _analyze_payload_parts(
        self,
        *,
        decoder_stage: str,
        raw_payload: str | None,
        payload_type: str,
        had_pandas_wrapper: bool,
        is_http: bool,
        initial_url: str | None,
        decode_err: str | None,
    ) -> dict[str, Any]:
        if not is_http or not initial_url:
            return {
                "decoded_ok": True,
                "decoder_stage": decoder_stage,
                "raw_payload": raw_payload,
                "payload_type": payload_type,
                "had_pandas_wrapper": had_pandas_wrapper,
                "initial_url": None,
                "initial_domain": "",
                "expansion_status": "non_http_payload",
                "final_url": None,
                "final_domain": "",
                "redirect_count": 0,
                "domain_changed": False,
                "used_get_fallback": False,
                "redirect_chain": [],
                "expansion_error": decode_err or f"Payload không phải liên kết HTTP/HTTPS ({payload_type}).",
                "model_name": self.model_label,
                "predicted_label": "NON_URL",
                "predicted_label_id": None,
                "prob_benign": None,
                "prob_phishing": None,
                "initial_prob_phishing": None,
                "inference_ms": 0.0,
            }

        exp = self.url_expander.expand(initial_url)
        target_for_model = exp.final_url or exp.normalized_initial_url or initial_url
        if target_for_model != initial_url:
            preds = self.predict_urls([target_for_model, initial_url])
            pred = preds[0]
            initial_prob_phish = preds[1]["prob_phishing"]
        else:
            pred = self.predict_url(target_for_model)
            initial_prob_phish = pred["prob_phishing"]

        chain = [
            {
                "hop": h.hop,
                "url": h.url,
                "registered_domain": h.registered_domain,
                "method": h.method,
                "status_code": h.status_code,
                "location_header": h.location_header,
                "hop_latency_ms": round(h.hop_latency_ms, 2),
                "is_shortener": h.is_shortener,
            }
            for h in exp.redirect_chain
        ]

        return {
            "decoded_ok": True,
            "decoder_stage": decoder_stage,
            "raw_payload": raw_payload,
            "payload_type": payload_type,
            "had_pandas_wrapper": had_pandas_wrapper,
            "initial_url": initial_url,
            "initial_domain": exp.initial_domain,
            "expansion_status": exp.status,
            "final_url": exp.final_url,
            "final_domain": exp.final_domain,
            "redirect_count": exp.redirect_count,
            "domain_changed": exp.domain_changed,
            "used_get_fallback": exp.used_get_fallback,
            "redirect_chain": chain,
            "expansion_error": exp.error,
            "model_name": self.model_label,
            "predicted_label": pred["label"],
            "predicted_label_id": pred["label_id"],
            "prob_benign": pred["prob_benign"],
            "prob_phishing": pred["prob_phishing"],
            "initial_prob_phishing": initial_prob_phish,
            "inference_ms": pred["inference_ms"],
        }

    def analyze_url(self, raw_url: str) -> dict[str, Any]:
        cleaned = str(raw_url or "").strip()
        payload_type, is_http, initial_url, decode_err = classify_and_normalize_payload(
            cleaned, allow_localhost=False
        )
        return self._analyze_payload_parts(
            decoder_stage="direct_url_input",
            raw_payload=cleaned,
            payload_type=payload_type,
            had_pandas_wrapper=False,
            is_http=is_http,
            initial_url=initial_url,
            decode_err=decode_err,
        )

    def analyze_image(self, image_path: Path) -> dict[str, Any]:
        dec = self._decode_qr_payload(image_path)
        d_res = dec["d_res"]

        if not d_res.decoded_ok:
            return {
                "decoded_ok": False,
                "decoder_stage": d_res.decoder_stage,
                "raw_payload": None,
                "payload_type": "undecodable",
                "had_pandas_wrapper": False,
                "initial_url": None,
                "initial_domain": "",
                "expansion_status": "not_applicable",
                "final_url": None,
                "final_domain": "",
                "redirect_count": 0,
                "domain_changed": False,
                "used_get_fallback": False,
                "redirect_chain": [],
                "expansion_error": dec["decode_err"] or "Không tìm thấy mã QR hợp lệ trong ảnh.",
                "model_name": self.model_label,
                "predicted_label": "UNDECODABLE",
                "predicted_label_id": None,
                "prob_benign": None,
                "prob_phishing": None,
                "initial_prob_phishing": None,
                "inference_ms": 0.0,
            }

        return self._analyze_payload_parts(
            decoder_stage=d_res.decoder_stage,
            raw_payload=d_res.raw_payload,
            payload_type=dec["payload_type"],
            had_pandas_wrapper=dec["had_pandas_wrapper"],
            is_http=dec["is_http"],
            initial_url=dec["initial_url"],
            decode_err=dec["decode_err"],
        )


analyzer: QuishingAnalyzer | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global analyzer
    init_storage()
    analyzer = QuishingAnalyzer(MODEL_DIR)
    yield


app = FastAPI(
    title="Quishing Guard — DistilBERT QR Phishing & URL Expansion",
    lifespan=lifespan,
)


class RegisterReq(BaseModel):
    email: str = Field(..., min_length=5, max_length=160)
    password: str = Field(..., min_length=6, max_length=128)
    display_name: str = Field(default="", max_length=80)


class LoginReq(BaseModel):
    email: str = Field(..., min_length=5, max_length=160)
    password: str = Field(..., min_length=1, max_length=128)


class VoteReq(BaseModel):
    is_correct: bool


class CommentReq(BaseModel):
    comment_text: str = Field(..., min_length=1, max_length=1000)


class NoteReq(BaseModel):
    note: str = Field(default="", max_length=2000)


def get_current_user(conn: sqlite3.Connection, session_token: str | None) -> dict[str, Any] | None:
    if not session_token:
        return None
    row = conn.execute(
        """
        SELECT u.id, u.email, u.display_name, s.expires_at_utc
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token = ?
        """,
        (session_token,),
    ).fetchone()
    if not row:
        return None
    if row["expires_at_utc"] < utc_now_iso():
        conn.execute("DELETE FROM sessions WHERE token = ?", (session_token,))
        conn.commit()
        return None
    return {"id": row["id"], "email": row["email"], "display_name": row["display_name"]}


def hydrate_scan(
    conn: sqlite3.Connection,
    scan_row: sqlite3.Row,
    voter_key: str | None = None,
) -> dict[str, Any]:
    scan_id = scan_row["scan_id"]
    vote_stats = conn.execute(
        """
        SELECT
            COALESCE(SUM(CASE WHEN is_correct = 1 THEN 1 ELSE 0 END), 0) AS votes_correct,
            COALESCE(SUM(CASE WHEN is_correct = 0 THEN 1 ELSE 0 END), 0) AS votes_incorrect
        FROM votes WHERE scan_id = ?
        """,
        (scan_id,),
    ).fetchone()
    my_vote = None
    if voter_key:
        mv = conn.execute(
            "SELECT is_correct FROM votes WHERE scan_id = ? AND voter_key = ?",
            (scan_id, voter_key),
        ).fetchone()
        if mv is not None:
            my_vote = bool(mv["is_correct"])

    comments_rows = conn.execute(
        """
        SELECT id, author_label, vote_snapshot, comment_text, created_at_utc
        FROM comments WHERE scan_id = ?
        ORDER BY id DESC
        """,
        (scan_id,),
    ).fetchall()

    return {
        "scan_id": scan_id,
        "user_id": scan_row["user_id"],
        "created_at_utc": scan_row["created_at_utc"],
        "image_url": f"/collected-images/{scan_row['image_filename']}",
        "image_sha256": scan_row["image_sha256"],
        "decoded_ok": bool(scan_row["decoded_ok"]),
        "decoder_stage": scan_row["decoder_stage"],
        "raw_payload": scan_row["raw_payload"],
        "payload_type": scan_row["payload_type"],
        "had_pandas_wrapper": bool(scan_row["had_pandas_wrapper"]),
        "initial_url": scan_row["initial_url"],
        "initial_domain": scan_row["initial_domain"],
        "expansion_status": scan_row["expansion_status"],
        "final_url": scan_row["final_url"],
        "final_domain": scan_row["final_domain"],
        "redirect_count": scan_row["redirect_count"],
        "domain_changed": bool(scan_row["domain_changed"]),
        "used_get_fallback": bool(scan_row["used_get_fallback"]),
        "redirect_chain": json.loads(scan_row["redirect_chain_json"]),
        "expansion_error": scan_row["expansion_error"],
        "model_name": scan_row["model_name"],
        "predicted_label": scan_row["predicted_label"],
        "predicted_label_id": scan_row["predicted_label_id"],
        "prob_benign": scan_row["prob_benign"],
        "prob_phishing": scan_row["prob_phishing"],
        "initial_prob_phishing": scan_row["initial_prob_phishing"],
        "inference_ms": scan_row["inference_ms"],
        "user_note": scan_row["user_note"] or "",
        "votes_correct": int(vote_stats["votes_correct"]),
        "votes_incorrect": int(vote_stats["votes_incorrect"]),
        "my_vote": my_vote,
        "comments": [
            {
                "id": c["id"],
                "author_label": c["author_label"],
                "vote_snapshot": c["vote_snapshot"],
                "comment_text": c["comment_text"],
                "created_at_utc": c["created_at_utc"],
            }
            for c in comments_rows
        ],
    }


def resolve_voter_key(user: dict[str, Any] | None, client_token: str | None) -> tuple[str, str]:
    tok = client_token or secrets.token_urlsafe(16)
    if user is not None:
        return f"user:{user['id']}", tok
    return f"client:{tok}", tok


@app.get("/", response_class=HTMLResponse)
def index_page():
    return HTMLResponse((TEMPLATES_DIR / "index.html").read_text(encoding="utf-8"))


@app.get("/api/health")
def health_check():
    assert analyzer is not None
    return {
        "status": "ok",
        "device": str(analyzer.device),
        "model_dir": str(analyzer.model_dir),
        "model_card": analyzer.model_card,
    }


@app.get("/api/auth/me")
def auth_me(quishing_session: str | None = Cookie(default=None)):
    conn = get_db()
    try:
        user = get_current_user(conn, quishing_session)
        return {"authenticated": user is not None, "user": user}
    finally:
        conn.close()


@app.post("/api/auth/register")
def register_account(
    payload: RegisterReq,
    response: Response,
    quishing_client: str | None = Cookie(default=None),
):
    email = payload.email.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(status_code=400, detail="Địa chỉ email không hợp lệ.")
    display_name = payload.display_name.strip() or email.split("@", 1)[0]
    pw_hash, pw_salt = hash_password(payload.password)

    conn = get_db()
    try:
        exists = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if exists:
            raise HTTPException(status_code=409, detail="Email này đã được đăng ký.")
        now = utc_now_iso()
        cur = conn.execute(
            """
            INSERT INTO users (email, display_name, password_hash, password_salt, created_at_utc)
            VALUES (?, ?, ?, ?, ?)
            """,
            (email, display_name, pw_hash, pw_salt, now),
        )
        user_id = int(cur.lastrowid)
        token = secrets.token_urlsafe(32)
        expires = (datetime.now(timezone.utc) + timedelta(days=14)).isoformat()
        conn.execute(
            "INSERT INTO sessions (token, user_id, created_at_utc, expires_at_utc) VALUES (?, ?, ?, ?)",
            (token, user_id, now, expires),
        )
        # Claim anonymous scans from this browser session if any
        if quishing_client:
            conn.execute(
                "UPDATE scans SET user_id = ? WHERE user_id IS NULL AND client_token = ?",
                (user_id, quishing_client),
            )
        conn.commit()
        response.set_cookie(
            key="quishing_session",
            value=token,
            httponly=True,
            samesite="lax",
            max_age=14 * 86400,
        )
        return {
            "authenticated": True,
            "user": {"id": user_id, "email": email, "display_name": display_name},
        }
    finally:
        conn.close()


@app.post("/api/auth/login")
def login_account(
    payload: LoginReq,
    response: Response,
    quishing_client: str | None = Cookie(default=None),
):
    email = payload.email.strip().lower()
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT id, email, display_name, password_hash, password_salt FROM users WHERE email = ?",
            (email,),
        ).fetchone()
        if not row or not verify_password(payload.password, row["password_hash"], row["password_salt"]):
            raise HTTPException(status_code=401, detail="Email hoặc mật khẩu không đúng.")

        now = utc_now_iso()
        token = secrets.token_urlsafe(32)
        expires = (datetime.now(timezone.utc) + timedelta(days=14)).isoformat()
        conn.execute(
            "INSERT INTO sessions (token, user_id, created_at_utc, expires_at_utc) VALUES (?, ?, ?, ?)",
            (token, row["id"], now, expires),
        )
        if quishing_client:
            conn.execute(
                "UPDATE scans SET user_id = ? WHERE user_id IS NULL AND client_token = ?",
                (row["id"], quishing_client),
            )
        conn.commit()
        response.set_cookie(
            key="quishing_session",
            value=token,
            httponly=True,
            samesite="lax",
            max_age=14 * 86400,
        )
        return {
            "authenticated": True,
            "user": {"id": row["id"], "email": row["email"], "display_name": row["display_name"]},
        }
    finally:
        conn.close()


@app.post("/api/auth/logout")
def logout_account(
    response: Response,
    quishing_session: str | None = Cookie(default=None),
):
    if quishing_session:
        conn = get_db()
        try:
            conn.execute("DELETE FROM sessions WHERE token = ?", (quishing_session,))
            conn.commit()
        finally:
            conn.close()
    response.delete_cookie("quishing_session")
    return {"authenticated": False}


@app.post("/api/scan")
async def scan_qr_image(
    response: Response,
    file: UploadFile = File(...),
    note: str = Query(default=""),
    quishing_session: str | None = Cookie(default=None),
    quishing_client: str | None = Cookie(default=None),
):
    assert analyzer is not None
    raw_name = Path(file.filename or "upload.png")
    ext = raw_name.suffix.lower()
    if ext not in ALLOWED_IMAGE_EXTS:
        raise HTTPException(
            status_code=400,
            detail=f"Định dạng ảnh không hỗ trợ ({ext}). Chỉ chấp nhận: {', '.join(sorted(ALLOWED_IMAGE_EXTS))}",
        )

    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="File ảnh rỗng.")
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=400, detail="Ảnh vượt quá giới hạn 10 MB.")

    scan_id = uuid.uuid4().hex
    saved_filename = f"{scan_id}{ext}"
    saved_path = QR_IMAGES_DIR / saved_filename
    saved_path.write_bytes(content)
    img_sha256 = hashlib.sha256(content).hexdigest()

    analysis = analyzer.analyze_image(saved_path)

    conn = get_db()
    try:
        user = get_current_user(conn, quishing_session)
        voter_key, client_tok = resolve_voter_key(user, quishing_client)
        if not quishing_client:
            response.set_cookie(
                key="quishing_client",
                value=client_tok,
                httponly=True,
                samesite="lax",
                max_age=90 * 86400,
            )

        user_id = user["id"] if user else None
        initial_note = note.strip() if user else ""
        now = utc_now_iso()

        conn.execute(
            """
            INSERT INTO scans (
                scan_id, user_id, client_token, created_at_utc,
                image_filename, image_path, image_sha256,
                decoded_ok, decoder_stage, raw_payload, payload_type, had_pandas_wrapper,
                initial_url, initial_domain, expansion_status, final_url, final_domain,
                redirect_count, domain_changed, used_get_fallback, redirect_chain_json,
                expansion_error, model_name, predicted_label, predicted_label_id,
                prob_benign, prob_phishing, initial_prob_phishing, inference_ms, user_note
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                user_id,
                client_tok,
                now,
                saved_filename,
                str(saved_path.relative_to(DATA_DIR)),
                img_sha256,
                int(analysis["decoded_ok"]),
                analysis["decoder_stage"],
                analysis["raw_payload"],
                analysis["payload_type"],
                int(analysis["had_pandas_wrapper"]),
                analysis["initial_url"],
                analysis["initial_domain"],
                analysis["expansion_status"],
                analysis["final_url"],
                analysis["final_domain"],
                int(analysis["redirect_count"]),
                int(analysis["domain_changed"]),
                int(analysis["used_get_fallback"]),
                json.dumps(analysis["redirect_chain"], ensure_ascii=False),
                analysis["expansion_error"],
                analysis["model_name"],
                analysis["predicted_label"],
                analysis["predicted_label_id"],
                analysis["prob_benign"],
                analysis["prob_phishing"],
                analysis["initial_prob_phishing"],
                float(analysis["inference_ms"]),
                initial_note,
            ),
        )
        conn.commit()

        # Append to collected JSONL for downstream dataset curation
        jsonl_record = {
            "scan_id": scan_id,
            "created_at_utc": now,
            "image_path": str(saved_path.relative_to(DATA_DIR)),
            "image_sha256": img_sha256,
            **analysis,
        }
        with JSONL_PATH.open("a", encoding="utf-8") as fp:
            fp.write(json.dumps(jsonl_record, ensure_ascii=False) + "\n")

        row = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        return hydrate_scan(conn, row, voter_key=voter_key)
    finally:
        conn.close()


@app.get("/api/scans/{scan_id}")
def get_scan(
    scan_id: str,
    quishing_session: str | None = Cookie(default=None),
    quishing_client: str | None = Cookie(default=None),
):
    conn = get_db()
    try:
        row = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Không tìm thấy lượt quét QR.")
        user = get_current_user(conn, quishing_session)
        voter_key, _ = resolve_voter_key(user, quishing_client)
        return hydrate_scan(conn, row, voter_key=voter_key)
    finally:
        conn.close()


@app.post("/api/scans/{scan_id}/vote")
def vote_scan(
    scan_id: str,
    payload: VoteReq,
    response: Response,
    quishing_session: str | None = Cookie(default=None),
    quishing_client: str | None = Cookie(default=None),
):
    conn = get_db()
    try:
        row = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Không tìm thấy lượt quét QR.")
        user = get_current_user(conn, quishing_session)
        voter_key, client_tok = resolve_voter_key(user, quishing_client)
        if not quishing_client:
            response.set_cookie(
                key="quishing_client",
                value=client_tok,
                httponly=True,
                samesite="lax",
                max_age=90 * 86400,
            )
        now = utc_now_iso()
        val = 1 if payload.is_correct else 0
        user_id = user["id"] if user else None
        conn.execute(
            """
            INSERT INTO votes (scan_id, user_id, voter_key, is_correct, created_at_utc, updated_at_utc)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(scan_id, voter_key) DO UPDATE SET
                is_correct = excluded.is_correct,
                user_id = COALESCE(excluded.user_id, votes.user_id),
                updated_at_utc = excluded.updated_at_utc
            """,
            (scan_id, user_id, voter_key, val, now, now),
        )
        conn.commit()
        return hydrate_scan(conn, row, voter_key=voter_key)
    finally:
        conn.close()


@app.post("/api/scans/{scan_id}/comments")
def add_comment(
    scan_id: str,
    payload: CommentReq,
    response: Response,
    quishing_session: str | None = Cookie(default=None),
    quishing_client: str | None = Cookie(default=None),
):
    text = payload.comment_text.strip()
    if not text:
        raise HTTPException(status_code=400, detail="Nội dung bình luận không được để trống.")
    conn = get_db()
    try:
        row = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Không tìm thấy lượt quét QR.")
        user = get_current_user(conn, quishing_session)
        voter_key, client_tok = resolve_voter_key(user, quishing_client)
        if not quishing_client:
            response.set_cookie(
                key="quishing_client",
                value=client_tok,
                httponly=True,
                samesite="lax",
                max_age=90 * 86400,
            )

        mv = conn.execute(
            "SELECT is_correct FROM votes WHERE scan_id = ? AND voter_key = ?",
            (scan_id, voter_key),
        ).fetchone()
        vote_snap = "none" if mv is None else ("correct" if mv["is_correct"] == 1 else "incorrect")
        author_label = user["email"] if user else "Khách (Guest)"
        now = utc_now_iso()
        conn.execute(
            """
            INSERT INTO comments (scan_id, user_id, author_label, vote_snapshot, comment_text, created_at_utc)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (scan_id, user["id"] if user else None, author_label, vote_snap, text, now),
        )
        conn.commit()
        return hydrate_scan(conn, row, voter_key=voter_key)
    finally:
        conn.close()


@app.put("/api/scans/{scan_id}/note")
def update_scan_note(
    scan_id: str,
    payload: NoteReq,
    quishing_session: str | None = Cookie(default=None),
    quishing_client: str | None = Cookie(default=None),
):
    conn = get_db()
    try:
        user = get_current_user(conn, quishing_session)
        if not user:
            raise HTTPException(
                status_code=401,
                detail="Vui lòng đăng nhập bằng email để lưu ghi chú cho ảnh QR.",
            )
        row = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Không tìm thấy lượt quét QR.")
        if row["user_id"] is None and quishing_client and row["client_token"] == quishing_client:
            conn.execute(
                "UPDATE scans SET user_id = ? WHERE scan_id = ?", (user["id"], scan_id)
            )
        elif row["user_id"] != user["id"]:
            raise HTTPException(
                status_code=403,
                detail="Bạn chỉ có thể chỉnh sửa ghi chú cho các ảnh QR trong lịch sử của mình.",
            )

        conn.execute(
            "UPDATE scans SET user_note = ? WHERE scan_id = ?",
            (payload.note.strip(), scan_id),
        )
        conn.commit()
        updated = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        return hydrate_scan(conn, updated, voter_key=f"user:{user['id']}")
    finally:
        conn.close()


@app.get("/api/history")
def get_user_history(
    quishing_session: str | None = Cookie(default=None),
    quishing_client: str | None = Cookie(default=None),
):
    conn = get_db()
    try:
        user = get_current_user(conn, quishing_session)
        if not user:
            raise HTTPException(status_code=401, detail="Vui lòng đăng nhập để xem lịch sử.")
        if quishing_client:
            conn.execute(
                "UPDATE scans SET user_id = ? WHERE user_id IS NULL AND client_token = ?",
                (user["id"], quishing_client),
            )
            conn.commit()
        rows = conn.execute(
            "SELECT * FROM scans WHERE user_id = ? ORDER BY created_at_utc DESC LIMIT 100",
            (user["id"],),
        ).fetchall()
        voter_key = f"user:{user['id']}"
        return {"items": [hydrate_scan(conn, r, voter_key=voter_key) for r in rows]}
    finally:
        conn.close()


@app.get("/api/community/recent")
def get_recent_scans(
    limit: int = Query(default=20, ge=1, le=100),
    quishing_session: str | None = Cookie(default=None),
    quishing_client: str | None = Cookie(default=None),
):
    conn = get_db()
    try:
        user = get_current_user(conn, quishing_session)
        voter_key, _ = resolve_voter_key(user, quishing_client)
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY created_at_utc DESC LIMIT ?", (limit,)
        ).fetchall()
        return {"items": [hydrate_scan(conn, r, voter_key=voter_key) for r in rows]}
    finally:
        conn.close()


@app.get("/api/evaluation/stats")
def get_evaluation_stats():
    conn = get_db()
    try:
        rows = conn.execute(
            """
            SELECT s.*,
                COALESCE(SUM(CASE WHEN v.is_correct = 1 THEN 1 ELSE 0 END), 0) AS votes_correct,
                COALESCE(SUM(CASE WHEN v.is_correct = 0 THEN 1 ELSE 0 END), 0) AS votes_incorrect,
                (SELECT COUNT(*) FROM comments c WHERE c.scan_id = s.scan_id) AS comment_count
            FROM scans s
            LEFT JOIN votes v ON v.scan_id = s.scan_id
            GROUP BY s.scan_id
            ORDER BY s.created_at_utc DESC
            """
        ).fetchall()

        total_scans = len(rows)
        decoded_count = sum(1 for r in rows if r["decoded_ok"] == 1)
        expanded_count = sum(1 for r in rows if r["expansion_status"] == "expanded")
        domain_changed_count = sum(1 for r in rows if r["domain_changed"] == 1)
        phishing_pred_count = sum(1 for r in rows if r["predicted_label"] == "PHISHING")
        benign_pred_count = sum(1 for r in rows if r["predicted_label"] == "BENIGN")

        tp = fp = tn = fn = 0
        voted_binary_count = 0
        disagreed_samples: list[dict[str, Any]] = []
        for r in rows:
            vc = int(r["votes_correct"])
            vi = int(r["votes_incorrect"])
            pred_id = r["predicted_label_id"]
            if pred_id in (0, 1) and (vc + vi) > 0 and vc != vi:
                voted_binary_count += 1
                majority_correct = vc > vi
                gt = pred_id if majority_correct else (1 - pred_id)
                if gt == 1 and pred_id == 1:
                    tp += 1
                elif gt == 0 and pred_id == 1:
                    fp += 1
                elif gt == 0 and pred_id == 0:
                    tn += 1
                elif gt == 1 and pred_id == 0:
                    fn += 1
                if not majority_correct:
                    disagreed_samples.append(
                        {
                            "scan_id": r["scan_id"],
                            "initial_url": r["initial_url"],
                            "final_url": r["final_url"],
                            "predicted_label": r["predicted_label"],
                            "prob_phishing": r["prob_phishing"],
                            "votes_correct": vc,
                            "votes_incorrect": vi,
                        }
                    )

        accuracy = (tp + tn) / voted_binary_count if voted_binary_count > 0 else None
        precision = tp / (tp + fp) if (tp + fp) > 0 else None
        recall = tp / (tp + fn) if (tp + fn) > 0 else None
        f1 = (
            (2 * precision * recall) / (precision + recall)
            if precision is not None and recall is not None and (precision + recall) > 0
            else None
        )

        return {
            "total_collected_scans": total_scans,
            "decoded_count": decoded_count,
            "expanded_redirect_count": expanded_count,
            "domain_changed_count": domain_changed_count,
            "predicted_phishing_count": phishing_pred_count,
            "predicted_benign_count": benign_pred_count,
            "voted_consensus_count": voted_binary_count,
            "feedback_metrics": {
                "tp": tp,
                "fp": fp,
                "tn": tn,
                "fn": fn,
                "accuracy": accuracy,
                "precision": precision,
                "recall": recall,
                "f1": f1,
            },
            "disagreed_samples": disagreed_samples[:20],
            "model_card": analyzer.model_card if analyzer else {},
        }
    finally:
        conn.close()


@app.get("/api/evaluation/export.csv")
def export_evaluation_csv():
    conn = get_db()
    try:
        rows = conn.execute(
            """
            SELECT s.*,
                COALESCE(SUM(CASE WHEN v.is_correct = 1 THEN 1 ELSE 0 END), 0) AS votes_correct,
                COALESCE(SUM(CASE WHEN v.is_correct = 0 THEN 1 ELSE 0 END), 0) AS votes_incorrect,
                (SELECT COUNT(*) FROM comments c WHERE c.scan_id = s.scan_id) AS comment_count
            FROM scans s
            LEFT JOIN votes v ON v.scan_id = s.scan_id
            GROUP BY s.scan_id
            ORDER BY s.created_at_utc DESC
            """
        ).fetchall()

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "scan_id",
                "created_at_utc",
                "image_path",
                "image_sha256",
                "decoded_ok",
                "decoder_stage",
                "raw_payload",
                "payload_type",
                "initial_url",
                "final_url",
                "expansion_status",
                "redirect_count",
                "domain_changed",
                "model_name",
                "predicted_label",
                "predicted_label_id",
                "prob_benign",
                "prob_phishing",
                "votes_correct",
                "votes_incorrect",
                "derived_ground_truth_label",
                "comment_count",
                "user_note",
            ]
        )
        for r in rows:
            vc = int(r["votes_correct"])
            vi = int(r["votes_incorrect"])
            pred_id = r["predicted_label_id"]
            if pred_id in (0, 1) and (vc + vi) > 0 and vc != vi:
                gt = pred_id if vc > vi else (1 - pred_id)
            else:
                gt = ""
            writer.writerow(
                [
                    r["scan_id"],
                    r["created_at_utc"],
                    r["image_path"],
                    r["image_sha256"],
                    r["decoded_ok"],
                    r["decoder_stage"],
                    r["raw_payload"] or "",
                    r["payload_type"],
                    r["initial_url"] or "",
                    r["final_url"] or "",
                    r["expansion_status"],
                    r["redirect_count"],
                    r["domain_changed"],
                    r["model_name"],
                    r["predicted_label"],
                    "" if pred_id is None else pred_id,
                    "" if r["prob_benign"] is None else r["prob_benign"],
                    "" if r["prob_phishing"] is None else r["prob_phishing"],
                    vc,
                    vi,
                    gt,
                    r["comment_count"],
                    r["user_note"] or "",
                ]
            )

        csv_bytes = ("\ufeff" + buf.getvalue()).encode("utf-8")
        return StreamingResponse(
            io.BytesIO(csv_bytes),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": "attachment; filename=collected_qr_evaluation_dataset.csv"
            },
        )
    finally:
        conn.close()


@app.get("/collected-images/{filename}")
def serve_collected_image(filename: str):
    safe_name = Path(filename).name
    target = (QR_IMAGES_DIR / safe_name).resolve()
    if not str(target).startswith(str(QR_IMAGES_DIR.resolve())) or not target.is_file():
        raise HTTPException(status_code=404, detail="Không tìm thấy ảnh.")
    return FileResponse(target)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("quishing_web_app:app", host="127.0.0.1", port=8000, reload=False)
