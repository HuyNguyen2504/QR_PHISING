# Quishing Guard — Triển khai Production: Vercel (Frontend) + Render (Node.js & Python ML) + MongoDB

Hệ thống sử dụng kiến trúc 3 tầng:
1. **Frontend (`frontend/` — Next.js 15)** → Deploy lên **Vercel**, proxy `/api/*` và `/collected-images/*` qua `BACKEND_INTERNAL_URL`.
2. **Backend + Python ML (`render.Dockerfile` / `render.yaml`)** → Deploy lên **Render** bằng Docker container hợp nhất chạy đồng thời:
   - **Python FastAPI (`ml_service.py` cổng `127.0.0.1:8001`):** `qr_decoder.py`, `url_expander.py`, `quishing_web_app.py` (`DistilBERT + TF-IDF Calibrator + Temperature Scaling + Cảnh báo 5 dải rủi ro`).
   - **Node.js 22 Express (`backend/server.js` cổng `$PORT`):** Xác thực tài khoản, RBAC 1 Admin duy nhất (`huynguyen2542004@gmail.com`) & chuyển giao Admin, lưu toàn bộ dữ liệu + ảnh QR nhị phân vào **MongoDB**.
3. **Database (MongoDB Atlas)** → Lưu `users`, `sessions`, `scans`, `scan_images` (ảnh QR gốc dạng Binary bền vững không mất khi Render restart), `votes`, `comments`, `app_settings`, `admin_transfer_logs`.

---

## Bước 1: Chuẩn bị MongoDB Atlas
1. Tạo Cluster (Free M0) trên **MongoDB Atlas**, tạo Database User và mở Network Access (`0.0.0.0/0` để Render kết nối).
2. Lấy chuỗi kết nối dạng:
   ```text
   mongodb+srv://<user>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority
   ```
3. *(Tùy chọn)* Nếu muốn chuyển dữ liệu QR đã quét ở máy local (`backend/collected_data/quishing_web.db`) lên MongoDB Atlas:
   ```powershell
   $env:MONGODB_URI="mongodb+srv://..."
   node backend/migrate_sqlite_to_mongo.js
   ```

---

## Bước 2: Đưa mã nguồn + mô hình lên GitHub
Lưu ý: tệp trọng số `models/distilbert_quishing/model.safetensors` có kích thước **~255 MB** (vượt giới hạn 100 MB thông thường của GitHub), nên đã cấu hình sẵn `.gitignore` và `.gitattributes` (Git LFS):
1. Đảm bảo không commit các thư mục dataset thô (`malicious_phish.csv/`, `data/`, `datasets/`, `artifacts/distilbert_trainer/`).
2. Dùng `git lfs install` rồi `git push` lên repo `https://github.com/HuyNguyen2504/QR_PHISING.git`, **HOẶC** upload thư mục `models/distilbert_quishing/` lên Hugging Face / tải gói `.tar.gz` và truyền biến `QUISHING_HF_REPO` hoặc `QUISHING_MODEL_BUNDLE_URL` trên Render (mã `quishing_web_app.py` sẽ tự động tải khi khởi động nếu thiếu file trọng số).

---

## Bước 3: Deploy Backend + Python ML lên Render
1. Vào **Render Dashboard → New → Blueprint** (hoặc **Web Service → Docker**), chọn repo GitHub.
2. Render tự đọc [render.yaml](render.yaml) và [render.Dockerfile](render.Dockerfile).
   - **Lưu ý RAM:** Mô hình `DistilBERT + PyTorch CPU + TF-IDF` cần khoảng **1–1.5 GB RAM** khi suy luận. Khuyến nghị chọn gói Render **Standard / Starter (2 GB RAM)** trở lên để tránh lỗi tràn RAM (OOM) ở gói Free 512 MB.
3. Cấu hình Environment Variables trên Render:
   - `MONGODB_URI`: Chuỗi kết nối MongoDB Atlas từ Bước 1.
   - `MONGODB_DB_NAME`: `quishing_guard`
   - `REQUIRE_MONGODB`: `true`
   - `DEFAULT_ADMIN_EMAIL`: `huynguyen2542004@gmail.com`
   - `CORS_ORIGIN`: `https://<ten-app-cua-ban>.vercel.app`
   - *(Tùy chọn - Đăng nhập Gmail bằng Google OAuth 2.0)*:
     - `GOOGLE_CLIENT_ID`: Client ID tạo từ **Google Cloud Console → APIs & Services → Credentials → OAuth 2.0 Client IDs (Web application)**.
     - `GOOGLE_CLIENT_SECRET`: Client Secret tương ứng.
     - `GOOGLE_REDIRECT_URI`: `https://<ten-app-cua-ban>.vercel.app/api/auth/google/callback` (khai báo trùng khớp trong mục **Authorized redirect URIs** trên Google Cloud Console; khi chạy local thêm thêm `http://localhost:3000/api/auth/google/callback`).
   - *(Nếu dùng HF/URL cho model)* `QUISHING_HF_REPO` hoặc `QUISHING_MODEL_BUNDLE_URL`
4. Sau khi deploy xong, kiểm tra `https://<ten-backend>.onrender.com/api/health` trả về `"status": "ok"`, `"database": "mongodb"`, `"ml_service": {"status": "ok"}`.

---

## Bước 4: Deploy Frontend lên Vercel
1. Vào **Vercel → Add New Project → Import Git Repo**.
2. Thiết lập **Root Directory**: `frontend` (Vercel sẽ dùng [frontend/vercel.json](frontend/vercel.json)).
3. Thêm Environment Variable trên Vercel:
   - `BACKEND_INTERNAL_URL`: `https://<ten-backend>.onrender.com` (không có dấu `/` ở cuối).
4. Bấm **Deploy**. Khi xong, truy cập URL `https://<ten-app>.vercel.app`:
   - Vì Vercel đã hỗ trợ sẵn HTTPS, tính năng **Quét QR trực tiếp bằng Camera điện thoại (`getUserMedia`)** sẽ hoạt động đầy đủ trên cả Android Chrome và iOS Safari.
   - Đăng ký/đăng nhập bằng `huynguyen2542004@gmail.com` để mở quyền **Admin duy nhất** (xem dữ liệu thu thập, biểu đồ hiệu năng phản hồi, xuất CSV và chuyển giao quyền Admin).

---

## Chạy thử bằng Docker Compose / Local
- **Local (dùng MongoDB hoặc SQLite fallback nếu chưa đặt `MONGODB_URI`):**
  ```powershell
  .\start_all.ps1
  ```
- **Docker Compose kèm MongoDB:**
  ```bash
  docker compose up --build -d
  ```
