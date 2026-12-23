#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Stateless Python ML Microservice for QR Decoding + HTTP URL Expansion + DistilBERT.

Called by the Node.js Express backend (`backend/server.js`) over HTTP (`POST /analyze`).
Reuses `QuishingAnalyzer` from `quishing_web_app.py` (which combines `QRCodeDecoder`,
`URLExpander`, and the fine-tuned DistilBERT checkpoint in `models/distilbert_quishing/`).
"""
from __future__ import annotations

import os
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel

from quishing_web_app import ALLOWED_IMAGE_EXTS, MAX_UPLOAD_BYTES, MODEL_DIR, QuishingAnalyzer

ml_analyzer: QuishingAnalyzer | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global ml_analyzer
    ml_analyzer = QuishingAnalyzer(MODEL_DIR)
    yield


app = FastAPI(
    title="Quishing ML Inference Service (DistilBERT + QR + URL Expansion)",
    lifespan=lifespan,
)


@app.get("/health")
def health():
    assert ml_analyzer is not None
    return {
        "status": "ok",
        "service": "ml_inference",
        "device": str(ml_analyzer.device),
        "model_dir": str(ml_analyzer.model_dir),
        "model_card": ml_analyzer.model_card,
    }


async def _run_on_uploaded_image(file: UploadFile, fn):
    ext = Path(file.filename or "upload.png").suffix.lower() or ".png"
    if ext not in ALLOWED_IMAGE_EXTS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported image extension: {ext}",
        )
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Empty file.")
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=400, detail="Image exceeds 10 MB limit.")

    with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tmp:
        tmp.write(content)
        tmp_path = Path(tmp.name)

    try:
        return await run_in_threadpool(fn, tmp_path)
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


@app.post("/decode-only")
async def decode_qr_only(file: UploadFile = File(...)):
    assert ml_analyzer is not None
    return await _run_on_uploaded_image(file, ml_analyzer.decode_only)


@app.post("/analyze")
async def analyze_qr(file: UploadFile = File(...)):
    assert ml_analyzer is not None
    return await _run_on_uploaded_image(file, ml_analyzer.analyze_image)


class UrlAnalyzeRequest(BaseModel):
    url: str


@app.post("/analyze-url")
async def analyze_url_endpoint(payload: UrlAnalyzeRequest):
    assert ml_analyzer is not None
    raw_url = payload.url.strip()
    if not raw_url:
        raise HTTPException(status_code=400, detail="URL cannot be empty.")
    if len(raw_url) > 2048:
        raise HTTPException(status_code=400, detail="URL exceeds 2048 character limit.")
    return await run_in_threadpool(ml_analyzer.analyze_url, raw_url)


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("ML_PORT", "8001"))
    uvicorn.run("ml_service:app", host="127.0.0.1", port=port, reload=False)
