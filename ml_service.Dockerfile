FROM python:3.13-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libzbar0 libgl1 libglib2.0-0 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir --index-url https://download.pytorch.org/whl/cpu torch \
    && pip install --no-cache-dir transformers fastapi uvicorn python-multipart opencv-python-headless pyzbar requests tldextract idna pillow numpy scikit-learn joblib
COPY qr_decoder.py url_expander.py quishing_web_app.py ml_service.py ./
COPY templates ./templates
EXPOSE 8001
CMD ["uvicorn", "ml_service:app", "--host", "0.0.0.0", "--port", "8001"]
