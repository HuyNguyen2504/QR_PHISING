FROM python:3.13-slim

WORKDIR /app

# Install system libraries for OpenCV, pyzbar (libzbar0), and Node.js 22 LTS
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl ca-certificates gnupg libzbar0 libgl1 libglib2.0-0 \
    && mkdir -p /etc/apt/keyrings \
    && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg \
    && echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" > /etc/apt/sources.list.d/nodesource.list \
    && apt-get update && apt-get install -y --no-install-recommends nodejs \
    && update-ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install CPU-only PyTorch + ML/QR/HTTP Python dependencies
RUN pip install --no-cache-dir --index-url https://download.pytorch.org/whl/cpu torch \
    && pip install --no-cache-dir transformers fastapi uvicorn python-multipart opencv-python-headless pyzbar requests tldextract idna pillow numpy scikit-learn joblib

# Install Node.js backend dependencies (Express, MongoDB, Multer, etc.)
COPY backend/package*.json ./backend/
RUN cd backend && npm ci --omit=dev

# Copy Python ML + QR + URL Expansion modules, model weights, and Node.js backend
COPY qr_decoder.py url_expander.py quishing_web_app.py ml_service.py render_start.sh ./
COPY templates ./templates
COPY models/distilbert_quishing ./models/distilbert_quishing
COPY backend ./backend

RUN chmod +x /app/render_start.sh

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV ML_PORT=8001
ENV ML_SERVICE_URL=http://127.0.0.1:8001
ENV QUISHING_MODEL_DIR=/app/models/distilbert_quishing
ENV OMP_NUM_THREADS=2
ENV OPENBLAS_NUM_THREADS=2
ENV MKL_NUM_THREADS=2
ENV QUISHING_TORCH_THREADS=2

EXPOSE 4000
CMD ["/bin/bash", "/app/render_start.sh"]
