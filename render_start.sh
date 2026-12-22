#!/usr/bin/env bash
set -euo pipefail

echo "[render_start] Starting Python ML Service (DistilBERT + QR + URL Expansion) on 127.0.0.1:${ML_PORT:-8001}..."
uvicorn ml_service:app --host 127.0.0.1 --port "${ML_PORT:-8001}" &
ML_PID=$!

cleanup() {
  kill "$ML_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "[render_start] Starting Node.js Backend on ${HOST:-0.0.0.0}:${PORT:-4000}..."
exec node /app/backend/server.js
