$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "1/3 Starting Python ML Inference Service (DistilBERT + QR + URL Expansion) on :8001..."
$ml = Start-Process -FilePath "C:\Python313\python.exe" -ArgumentList "-m uvicorn ml_service:app --host 127.0.0.1 --port 8001" -WorkingDirectory $root -PassThru

Write-Host "2/3 Starting Node.js Express Backend on :4000..."
$be = Start-Process -FilePath "node" -ArgumentList "server.js" -WorkingDirectory (Join-Path $root "backend") -PassThru

Write-Host "3/3 Starting Next.js Frontend on :3000..."
$fe = Start-Process -FilePath "cmd.exe" -ArgumentList "/c npm run start" -WorkingDirectory (Join-Path $root "frontend") -PassThru

Write-Host "All services launched:"
Write-Host "  Frontend (Next.js): http://127.0.0.1:3000"
Write-Host "  Backend  (Node.js): http://127.0.0.1:4000"
Write-Host "  ML API   (Python) : http://127.0.0.1:8001"
Write-Host "PIDs -> ML=$($ml.Id), Backend=$($be.Id), Frontend=$($fe.Id)"
