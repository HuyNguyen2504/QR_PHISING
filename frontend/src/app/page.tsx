'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import AdminFeedbackChart from '@/components/AdminFeedbackChart';
import { RISK_SEGMENTS, getRiskTier } from '@/lib/riskTier';
import type { AdminInfo, EvaluationStats, ScanResult, UserProfile } from '@/types/quishing';

type TabKey = 'scan' | 'history' | 'community' | 'eval';
type ScanFilter = 'all' | 'qr_image' | 'url_direct';

const SESSION_TOKEN_KEY = 'quishing_session_token';

function getStoredSessionToken(): string | null {
  if (typeof window === 'undefined') return null;
  try {
    return window.localStorage.getItem(SESSION_TOKEN_KEY);
  } catch {
    return null;
  }
}

function setStoredSessionToken(token: string | null): void {
  if (typeof window === 'undefined') return;
  try {
    if (token) {
      window.localStorage.setItem(SESSION_TOKEN_KEY, token);
    } else {
      window.localStorage.removeItem(SESSION_TOKEN_KEY);
    }
  } catch {
    // Ignore storage quota / private mode restrictions
  }
}

function apiFetch(input: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers || {});
  const tok = getStoredSessionToken();
  if (tok && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${tok}`);
  }
  return fetch(input, {
    ...init,
    headers,
    credentials: 'include',
    cache: init.cache ?? 'no-store',
  });
}

interface BarcodeDetectorLike {
  detect: (source: ImageBitmapSource) => Promise<Array<{ rawValue?: string }>>;
}

export default function HomePage() {
  const [activeTab, setActiveTab] = useState<TabKey>('scan');
  const [user, setUser] = useState<UserProfile | null>(null);
  const [authLoaded, setAuthLoaded] = useState(false);
  const [modelSubtitle, setModelSubtitle] = useState(
    'Next.js Frontend + Node.js Backend + DistilBERT & URL Expansion'
  );

  // Auth modal
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [authMode, setAuthMode] = useState<'login' | 'register'>('login');
  const [authEmail, setAuthEmail] = useState('');
  const [authPass, setAuthPass] = useState('');
  const [authName, setAuthName] = useState('');
  const [authError, setAuthError] = useState('');
  const [googleOAuthEnabled, setGoogleOAuthEnabled] = useState(false);
  const oauthBootHandledRef = useRef(false);

  // Scan state
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const mobileCamInputRef = useRef<HTMLInputElement | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const camStreamRef = useRef<MediaStream | null>(null);
  const camLoopBusyRef = useRef(false);
  const [dragOver, setDragOver] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [previewSrc, setPreviewSrc] = useState<string>('');
  const [initialNote, setInitialNote] = useState('');
  const [scanning, setScanning] = useState(false);
  const [hasScannedCurrentFile, setHasScannedCurrentFile] = useState(false);
  const [urlInput, setUrlInput] = useState('');
  const [scanningUrl, setScanningUrl] = useState(false);
  const [lastScannedUrlValue, setLastScannedUrlValue] = useState('');
  const [cameraOpen, setCameraOpen] = useState(false);
  const [cameraFacing, setCameraFacing] = useState<'environment' | 'user'>('environment');
  const [cameraStatus, setCameraStatus] = useState('');
  const [currentScan, setCurrentScan] = useState<ScanResult | null>(null);
  const [resultNote, setResultNote] = useState('');
  const [commentText, setCommentText] = useState('');

  // Lists & stats (admin-only for community & eval)
  const [urlHistoryItems, setUrlHistoryItems] = useState<ScanResult[]>([]);
  const [historyItems, setHistoryItems] = useState<ScanResult[]>([]);
  const [historyFilter, setHistoryFilter] = useState<ScanFilter>('all');
  const [historyNotes, setHistoryNotes] = useState<Record<string, string>>({});
  const [communityItems, setCommunityItems] = useState<ScanResult[]>([]);
  const [communityFilter, setCommunityFilter] = useState<ScanFilter>('all');
  const [evalStats, setEvalStats] = useState<EvaluationStats | null>(null);
  const [adminInfo, setAdminInfo] = useState<AdminInfo | null>(null);
  const [transferTargetEmail, setTransferTargetEmail] = useState('');
  const [transferPassword, setTransferPassword] = useState('');
  const [transferring, setTransferring] = useState(false);
  const [toastMsg, setToastMsg] = useState('');

  const showToast = useCallback((msg: string) => {
    setToastMsg(msg);
    setTimeout(() => setToastMsg(''), 3000);
  }, []);

  const refreshAuth = useCallback(async () => {
    try {
      const res = await apiFetch('/api/auth/me');
      const data = await res.json();
      if (data.authenticated && data.user) {
        setUser(data.user);
      } else {
        setUser(null);
        setStoredSessionToken(null);
      }
      setGoogleOAuthEnabled(Boolean(data.google_oauth_enabled));
    } finally {
      setAuthLoaded(true);
    }
  }, []);

  const loadUrlHistory = useCallback(async () => {
    const res = await apiFetch('/api/url-history?limit=10');
    if (!res.ok) return;
    const data = await res.json();
    setUrlHistoryItems(data.items || []);
  }, []);

  const loadHistory = useCallback(
    async (filterVal: ScanFilter = historyFilter) => {
      const res = await apiFetch(`/api/history?type=${encodeURIComponent(filterVal)}`);
      if (!res.ok) return;
      const data = await res.json();
      const items: ScanResult[] = data.items || [];
      setHistoryItems(items);
      const notesMap: Record<string, string> = {};
      items.forEach((it) => {
        notesMap[it.scan_id] = it.user_note || '';
      });
      setHistoryNotes(notesMap);
    },
    [historyFilter]
  );

  const loadCommunity = useCallback(
    async (filterVal: ScanFilter = communityFilter) => {
      const res = await apiFetch(
        `/api/community/recent?limit=30&type=${encodeURIComponent(filterVal)}`
      );
      if (!res.ok) return;
      const data = await res.json();
      setCommunityItems(data.items || []);
    },
    [communityFilter]
  );

  const loadEvalStats = useCallback(async () => {
    const [evalRes, adminRes] = await Promise.all([
      apiFetch('/api/evaluation/stats'),
      apiFetch('/api/admin/info'),
    ]);
    if (evalRes.ok) {
      setEvalStats(await evalRes.json());
    }
    if (adminRes.ok) {
      setAdminInfo(await adminRes.json());
    }
  }, []);

  useEffect(() => {
    let active = true;
    async function bootAuth() {
      if (typeof window !== 'undefined' && !oauthBootHandledRef.current) {
        const params = new URLSearchParams(window.location.search);
        const oauthCode = params.get('oauth_code');
        const googleCode = params.get('code');
        const googleState = params.get('state');
        const oauthStatus = params.get('oauth');
        const oauthErr = params.get('oauth_error');
        if (oauthCode || (googleCode && googleState)) {
          oauthBootHandledRef.current = true;
          window.history.replaceState({}, '', window.location.pathname);
          try {
            const endpoint = oauthCode
              ? '/api/auth/oauth/exchange'
              : '/api/auth/oauth/google-complete';
            const body = oauthCode
              ? { code: oauthCode }
              : { code: googleCode, state: googleState };
            const exRes = await apiFetch(endpoint, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(body),
            });
            const exData = await exRes.json();
            if (exRes.ok && exData.authenticated && exData.user) {
              if (exData.session_token) {
                setStoredSessionToken(String(exData.session_token));
              }
              if (active) {
                setUser(exData.user);
                setGoogleOAuthEnabled(true);
                setAuthLoaded(true);
                showToast(`Đăng nhập bằng Gmail (${exData.user.email}) thành công!`);
              }
              loadUrlHistory();
              return;
            }
            if (active) {
              setAuthError(exData.detail || 'Không hoàn tất được phiên đăng nhập Google.');
              setAuthMode('login');
              setAuthModalOpen(true);
            }
          } catch {
            if (active) {
              setAuthError('Lỗi kết nối khi hoàn tất đăng nhập Google.');
              setAuthMode('login');
              setAuthModalOpen(true);
            }
          }
        } else if (oauthStatus === 'success') {
          oauthBootHandledRef.current = true;
          window.history.replaceState({}, '', window.location.pathname);
          showToast('Đăng nhập bằng Gmail thành công!');
        } else if (oauthErr) {
          oauthBootHandledRef.current = true;
          window.history.replaceState({}, '', window.location.pathname);
          setAuthError(oauthErr);
          setAuthMode('login');
          setAuthModalOpen(true);
        }
      }
      if (active) {
        await refreshAuth();
        await loadUrlHistory();
      }
    }
    bootAuth();
    fetch('/api/health')
      .then((r) => r.json())
      .then((h) => {
        const f1 = h?.model_card?.test_metrics?.f1;
        if (typeof f1 === 'number') {
          setModelSubtitle(
            `Next.js + Node.js + DistilBERT (${String(h.device || 'cpu').toUpperCase()}, Test F1=${(f1 * 100).toFixed(2)}%) + URL Expansion`
          );
        }
      })
      .catch(() => { });
    return () => {
      active = false;
    };
  }, [refreshAuth, loadUrlHistory, showToast]);

  useEffect(() => {
    if (!user?.is_admin && (activeTab === 'community' || activeTab === 'eval')) {
      setActiveTab('scan');
      setCommunityItems([]);
      setEvalStats(null);
      setAdminInfo(null);
      return;
    }
    if (activeTab === 'history' && user) loadHistory();
    if (activeTab === 'community' && user?.is_admin) loadCommunity();
    if (activeTab === 'eval' && user?.is_admin) loadEvalStats();
  }, [activeTab, user, loadHistory, loadCommunity, loadEvalStats]);

  function onSelectFile(file: File) {
    setSelectedFile(file);
    setHasScannedCurrentFile(false);
    const reader = new FileReader();
    reader.onload = (ev) => setPreviewSrc(String(ev.target?.result || ''));
    reader.readAsDataURL(file);
  }

  async function optimizeQrImageForUpload(file: File): Promise<File> {
    if (typeof window === 'undefined' || !file.type.startsWith('image/')) {
      return file;
    }
    try {
      const bitmap = await createImageBitmap(file);
      const maxDim = Math.max(bitmap.width, bitmap.height);
      if (maxDim <= 1280 && file.size <= 1_200_000) {
        bitmap.close();
        return file;
      }
      const scale = maxDim > 1280 ? 1280 / maxDim : 1;
      const w = Math.max(1, Math.round(bitmap.width * scale));
      const h = Math.max(1, Math.round(bitmap.height * scale));
      const canvas = document.createElement('canvas');
      canvas.width = w;
      canvas.height = h;
      const ctx = canvas.getContext('2d');
      if (!ctx) {
        bitmap.close();
        return file;
      }
      ctx.drawImage(bitmap, 0, 0, w, h);
      bitmap.close();
      const blob = await new Promise<Blob | null>((resolve) =>
        canvas.toBlob((b) => resolve(b), 'image/jpeg', 0.9)
      );
      if (!blob || blob.size >= file.size) {
        return file;
      }
      const baseName = file.name.replace(/\.[^.]+$/, '') || 'qr_upload';
      return new File([blob], `${baseName}.jpg`, { type: 'image/jpeg' });
    } catch {
      return file;
    }
  }

  const submitScanFile = useCallback(
    async (fileToScan: File) => {
      setScanning(true);
      try {
        const preparedFile = await optimizeQrImageForUpload(fileToScan);
        const form = new FormData();
        form.append('file', preparedFile);
        const qNote = user ? initialNote.trim() : '';
        const res = await apiFetch(`/api/scan?note=${encodeURIComponent(qNote)}`, {
          method: 'POST',
          body: form,
        });
        const data = await res.json();
        if (!res.ok) {
          showToast(data.detail || 'Lỗi khi quét ảnh QR.');
          return;
        }
        setCurrentScan(data);
        setResultNote(data.user_note || '');
        setHasScannedCurrentFile(true);
        showToast('Đã giải mã QR, mở rộng URL và phân tích thành công!');
      } finally {
        setScanning(false);
      }
    },
    [initialNote, showToast, user]
  );

  async function handleScan() {
    if (!selectedFile || hasScannedCurrentFile || scanning) return;
    await submitScanFile(selectedFile);
  }

  async function handleScanUrl(e?: React.FormEvent) {
    if (e) e.preventDefault();
    const cleaned = urlInput.trim();
    if (!cleaned || scanning || scanningUrl || cleaned === lastScannedUrlValue) return;
    setScanningUrl(true);
    try {
      const res = await apiFetch('/api/scan-url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url: cleaned,
          note: user ? initialNote.trim() : '',
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.detail || 'Lỗi khi kiểm tra đường link.');
        return;
      }
      setCurrentScan(data);
      setResultNote(data.user_note || '');
      setLastScannedUrlValue(cleaned);
      loadUrlHistory();
      showToast('Đã mở rộng URL và phân tích đường link thành công!');
    } finally {
      setScanningUrl(false);
    }
  }

  const stopCamera = useCallback(() => {
    if (camStreamRef.current) {
      camStreamRef.current.getTracks().forEach((t) => t.stop());
      camStreamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
    camLoopBusyRef.current = false;
    setCameraOpen(false);
    setCameraStatus('');
  }, []);

  const startCamera = useCallback(
    async (facing: 'environment' | 'user' = cameraFacing) => {
      if (typeof navigator === 'undefined' || !navigator.mediaDevices?.getUserMedia) {
        showToast(
          'Trình duyệt không hỗ trợ Camera trực tiếp. Hãy dùng nút "Chụp ảnh bằng Camera điện thoại".'
        );
        return;
      }
      stopCamera();
      try {
        const stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: { ideal: facing }, width: { ideal: 1280 }, height: { ideal: 720 } },
          audio: false,
        });
        camStreamRef.current = stream;
        setCameraFacing(facing);
        setCameraOpen(true);
        setCameraStatus('Đưa mã QR vào khung... Đang tự động nhận diện.');
      } catch {
        showToast(
          'Không mở được camera trực tiếp (kiểm tra quyền Camera hoặc dùng nút Chụp ảnh Camera điện thoại bên dưới).'
        );
      }
    },
    [cameraFacing, showToast, stopCamera]
  );

  useEffect(() => {
    if (!cameraOpen || !videoRef.current || !camStreamRef.current) return;
    const videoEl = videoRef.current;
    videoEl.srcObject = camStreamRef.current;
    videoEl.play().catch(() => { });

    let cancelled = false;
    let detector: BarcodeDetectorLike | null = null;
    const win = window as unknown as {
      BarcodeDetector?: new (opts: { formats: string[] }) => BarcodeDetectorLike;
    };
    if (typeof win.BarcodeDetector === 'function') {
      try {
        detector = new win.BarcodeDetector({ formats: ['qr_code'] });
      } catch {
        detector = null;
      }
    }

    const captureFrameBlob = async (): Promise<Blob | null> => {
      if (!videoEl.videoWidth || !videoEl.videoHeight) return null;
      const canvas = document.createElement('canvas');
      canvas.width = videoEl.videoWidth;
      canvas.height = videoEl.videoHeight;
      const ctx = canvas.getContext('2d');
      if (!ctx) return null;
      ctx.drawImage(videoEl, 0, 0, canvas.width, canvas.height);
      return await new Promise<Blob | null>((resolve) =>
        canvas.toBlob((b) => resolve(b), 'image/jpeg', 0.92)
      );
    };

    const timer = window.setInterval(async () => {
      if (cancelled || camLoopBusyRef.current || scanning) return;
      if (videoEl.readyState < 2 || !videoEl.videoWidth) return;
      camLoopBusyRef.current = true;
      try {
        let detected = false;
        if (detector) {
          const codes = await detector.detect(videoEl);
          if (codes.length > 0) detected = true;
        }
        const blob = await captureFrameBlob();
        if (!blob || cancelled) return;

        if (!detected) {
          const fd = new FormData();
          fd.append('file', blob, 'camera_frame.jpg');
          const decRes = await fetch('/api/qr-decode', { method: 'POST', body: fd });
          if (decRes.ok) {
            const dec = await decRes.json();
            if (dec?.decoded_ok) detected = true;
          }
        }

        if (detected && !cancelled) {
          const capturedFile = new File([blob], `qr_camera_${Date.now()}.jpg`, {
            type: 'image/jpeg',
          });
          stopCamera();
          onSelectFile(capturedFile);
          showToast('Đã nhận diện mã QR từ Camera! Đang phân tích...');
          await submitScanFile(capturedFile);
        }
      } catch {
        // Ignore transient camera frame errors
      } finally {
        camLoopBusyRef.current = false;
      }
    }, detector ? 450 : 1100);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [cameraOpen, scanning, showToast, stopCamera, submitScanFile]);

  useEffect(() => {
    return () => {
      if (camStreamRef.current) {
        camStreamRef.current.getTracks().forEach((t) => t.stop());
      }
    };
  }, []);

  async function handleManualCameraSnap() {
    const videoEl = videoRef.current;
    if (!videoEl || !videoEl.videoWidth) return;
    const canvas = document.createElement('canvas');
    canvas.width = videoEl.videoWidth;
    canvas.height = videoEl.videoHeight;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    ctx.drawImage(videoEl, 0, 0, canvas.width, canvas.height);
    const blob = await new Promise<Blob | null>((resolve) =>
      canvas.toBlob((b) => resolve(b), 'image/jpeg', 0.94)
    );
    if (!blob) return;
    const file = new File([blob], `qr_snap_${Date.now()}.jpg`, { type: 'image/jpeg' });
    stopCamera();
    onSelectFile(file);
    await submitScanFile(file);
  }

  async function handleVote(isCorrect: boolean) {
    if (!currentScan) return;
    const res = await apiFetch(`/api/scans/${currentScan.scan_id}/vote`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ is_correct: isCorrect }),
    });
    if (res.ok) {
      const updated = await res.json();
      setCurrentScan(updated);
      showToast(isCorrect ? 'Đã vote: Kết quả ĐÚNG.' : 'Đã vote: Kết quả SAI.');
    }
  }

  async function handlePostComment() {
    if (!currentScan || !commentText.trim()) return;
    const res = await apiFetch(`/api/scans/${currentScan.scan_id}/comments`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ comment_text: commentText.trim() }),
    });
    if (res.ok) {
      setCommentText('');
      setCurrentScan(await res.json());
      showToast('Đã đăng bình luận.');
    }
  }

  async function handleSaveNote(scanId: string, noteVal: string) {
    const res = await apiFetch(`/api/scans/${scanId}/note`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ note: noteVal }),
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.detail || 'Không lưu được ghi chú.');
      return;
    }
    if (currentScan && currentScan.scan_id === scanId) {
      setCurrentScan(data);
      setResultNote(data.user_note || '');
    }
    showToast('Đã lưu ghi chú cá nhân!');
  }

  async function handleAuthSubmit(e: React.FormEvent) {
    e.preventDefault();
    setAuthError('');
    const endpoint = authMode === 'login' ? '/api/auth/login' : '/api/auth/register';
    const payload: Record<string, string> = {
      email: authEmail.trim(),
      password: authPass,
    };
    if (authMode === 'register') payload.display_name = authName.trim();

    const res = await apiFetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) {
      setAuthError(data.detail || 'Xác thực thất bại.');
      return;
    }
    if (data.session_token) {
      setStoredSessionToken(String(data.session_token));
    }
    if (data.user) {
      setUser(data.user);
      setAuthLoaded(true);
    }
    setAuthModalOpen(false);
    setAuthPass('');
    loadUrlHistory();
    showToast(authMode === 'login' ? 'Đăng nhập thành công!' : 'Tạo tài khoản thành công!');
  }

  function handleGoogleOAuth() {
    setAuthError('');
    if (!googleOAuthEnabled) {
      setAuthError(
        'Server chưa cấu hình GOOGLE_CLIENT_ID và GOOGLE_CLIENT_SECRET cho OAuth 2.0.'
      );
      return;
    }
    const origin = typeof window !== 'undefined' ? window.location.origin : '';
    window.location.href = `/api/auth/google?origin=${encodeURIComponent(origin)}`;
  }

  async function handleLogout() {
    await apiFetch('/api/auth/logout', { method: 'POST' });
    setStoredSessionToken(null);
    setUser(null);
    setUrlHistoryItems([]);
    setHistoryItems([]);
    setCommunityItems([]);
    setEvalStats(null);
    setAdminInfo(null);
    setActiveTab('scan');
    showToast('Đã đăng xuất.');
    loadUrlHistory();
  }

  async function handleTransferAdmin(e: React.FormEvent) {
    e.preventDefault();
    if (!transferTargetEmail.trim() || !transferPassword) return;
    setTransferring(true);
    try {
      const res = await apiFetch('/api/admin/transfer', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target_email: transferTargetEmail.trim(),
          current_password: transferPassword,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.detail || 'Chuyển giao quyền Admin thất bại.');
        return;
      }
      setTransferTargetEmail('');
      setTransferPassword('');
      setCommunityItems([]);
      setEvalStats(null);
      setAdminInfo(null);
      setActiveTab('scan');
      await refreshAuth();
      showToast(`Đã chuyển giao quyền Admin sang ${data.new_admin}.`);
    } finally {
      setTransferring(false);
    }
  }

  async function handleExportCsv() {
    const res = await apiFetch('/api/evaluation/export.csv');
    if (!res.ok) {
      showToast('Không tải được tệp CSV (kiểm tra quyền Admin).');
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'collected_qr_evaluation_dataset.csv';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function openScanDetail(scanId: string) {
    const res = await apiFetch(`/api/scans/${scanId}`);
    if (!res.ok) return;
    const scan: ScanResult = await res.json();
    setCurrentScan(scan);
    setResultNote(scan.user_note || '');
    setActiveTab('scan');
  }

  function renderScanCard(s: ScanResult, allowNoteEdit: boolean) {
    const tier = getRiskTier(s.prob_phishing, s.predicted_label);
    const isUrlScan = s.scan_type === 'url_direct' || s.decoder_stage === 'direct_url_input';
    const probStr =
      s.prob_phishing !== null ? ` (${(s.prob_phishing * 100).toFixed(1)}% Phishing)` : '';
    return (
      <div key={s.scan_id} className="history-card">
        {s.image_url ? (
          <img className="history-thumb" src={s.image_url} alt="QR" />
        ) : (
          <div className="history-thumb history-thumb-url" aria-label="Kiểm tra URL trực tiếp">
            LINK
          </div>
        )}
        <div>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 8 }}>
            <div style={{ minWidth: 0, flex: '1 1 200px' }}>
              <span
                className="badge"
                style={{ background: tier.color, color: tier.badgeTextColor }}
              >
                {tier.headline}
                {probStr}
              </span>
              <span
                className="badge badge-muted"
                style={{ marginLeft: 6, marginTop: 4 }}
              >
                {isUrlScan ? 'Đường link URL' : 'Ảnh QR'}
              </span>
              <span className="muted" style={{ display: 'inline-block', marginLeft: 6, marginTop: 4 }}>
                {new Date(s.created_at_utc).toLocaleString('vi-VN')}
              </span>
            </div>
            <button className="btn btn-sm" onClick={() => openScanDetail(s.scan_id)}>
              Xem chi tiết / Vote &amp; Bình luận
            </button>
          </div>
          <div className="mono" style={{ marginTop: 6 }}>
            <strong>URL QR:</strong> {s.initial_url || s.raw_payload || '—'}
          </div>
          <div className="mono" style={{ marginTop: 3 }}>
            <strong>
              Đích đến ({s.expansion_status}, {s.redirect_count} hop):
            </strong>{' '}
            {s.final_url || '—'}
          </div>
          <div className="muted" style={{ marginTop: 4 }}>
            Vote: Đúng {s.votes_correct} • Sai {s.votes_incorrect} • Bình luận: {s.comments.length}
          </div>
          {allowNoteEdit ? (
            <div className="input-row">
              <input
                type="text"
                value={historyNotes[s.scan_id] ?? ''}
                onChange={(e) =>
                  setHistoryNotes((prev) => ({ ...prev, [s.scan_id]: e.target.value }))
                }
                placeholder="Nhập ghi chú cá nhân cho ảnh QR này..."
              />
              <button
                className="btn btn-primary btn-sm"
                onClick={() => handleSaveNote(s.scan_id, historyNotes[s.scan_id] ?? '')}
              >
                Lưu note
              </button>
            </div>
          ) : (
            s.user_note && (
              <div className="muted" style={{ marginTop: 6 }}>
                Ghi chú: {s.user_note}
              </div>
            )
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="container">
      <header className="topbar">
        <div className="brand">
          <div className="brand-icon">QR</div>
          <div>
            <h1>Quishing Guard — Kiểm tra mã QR Lừa đảo</h1>
            <p>{modelSubtitle}</p>
          </div>
        </div>
        <div className="auth-box">
          {!authLoaded ? (
            <span className="muted">Đang kiểm tra phiên...</span>
          ) : user ? (
            <>
              {user.avatar_url && (
                <img className="user-avatar" src={user.avatar_url} alt={user.display_name} />
              )}
              <span className="badge badge-muted">{user.email}</span>
              {user.is_admin && <span className="badge badge-admin">ADMIN</span>}
              <button className="btn btn-sm" onClick={handleLogout}>
                Đăng xuất
              </button>
            </>
          ) : (
            <>
              <button
                className="btn btn-sm"
                onClick={() => {
                  setAuthMode('login');
                  setAuthModalOpen(true);
                }}
              >
                Đăng nhập
              </button>
              <button
                className="btn btn-primary btn-sm"
                onClick={() => {
                  setAuthMode('register');
                  setAuthModalOpen(true);
                }}
              >
                Tạo tài khoản
              </button>
            </>
          )}
        </div>
      </header>

      <nav className="tabs">
        <button
          className={`tab-btn ${activeTab === 'scan' ? 'active' : ''}`}
          onClick={() => setActiveTab('scan')}
        >
          1. Quét &amp; Phân tích QR
        </button>
        <button
          className={`tab-btn ${activeTab === 'history' ? 'active' : ''}`}
          onClick={() => setActiveTab('history')}
        >
          2. Lịch sử &amp; Ghi chú của tôi
        </button>
        {user?.is_admin && (
          <>
            <button
              className={`tab-btn ${activeTab === 'community' ? 'active' : ''}`}
              onClick={() => setActiveTab('community')}
            >
              3. Dữ liệu quét thu thập (Admin)
            </button>
            <button
              className={`tab-btn ${activeTab === 'eval' ? 'active' : ''}`}
              onClick={() => setActiveTab('eval')}
            >
              4. Đánh giá &amp; Chuyển giao Admin
            </button>
          </>
        )}
      </nav>

      {/* TAB 1: SCAN */}
      {activeTab === 'scan' && (
        <div className="grid-2">
          <div className="card">
            <h2 style={{ marginTop: 0, fontSize: '1.05rem' }}>Quét Camera hoặc Tải ảnh QR</h2>

            <div className="scan-actions-row">
              <button
                type="button"
                className={`btn ${cameraOpen ? 'btn-danger' : 'btn-primary'}`}
                onClick={() => (cameraOpen ? stopCamera() : startCamera(cameraFacing))}
              >
                {cameraOpen ? 'Đóng Camera trực tiếp' : 'Quét bằng Camera trực tiếp'}
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => mobileCamInputRef.current?.click()}
              >
                Chụp ảnh từ Camera điện thoại
              </button>
              <input
                ref={mobileCamInputRef}
                type="file"
                accept="image/*"
                capture="environment"
                style={{ display: 'none' }}
                onChange={(e) => {
                  if (e.target.files?.length) {
                    const f = e.target.files[0];
                    e.currentTarget.value = '';
                    onSelectFile(f);
                    submitScanFile(f);
                  }
                }}
              />
            </div>

            {cameraOpen && (
              <div className="camera-box">
                <div className="camera-viewport">
                  <video ref={videoRef} playsInline muted autoPlay />
                  <div className="camera-reticle">
                    <div className="camera-reticle-box" />
                  </div>
                </div>
                <div className="camera-controls">
                  <span className="muted" style={{ flex: '1 1 180px' }}>
                    {cameraStatus || 'Đưa mã QR vào khung...'}
                  </span>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() =>
                        startCamera(cameraFacing === 'environment' ? 'user' : 'environment')
                      }
                    >
                      Đổi Camera ({cameraFacing === 'environment' ? 'Sau' : 'Trước'})
                    </button>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={scanning}
                      onClick={handleManualCameraSnap}
                    >
                      Chụp &amp; Quét ngay
                    </button>
                  </div>
                </div>
              </div>
            )}

            <div
              className={`dropzone ${dragOver ? 'dragover' : ''}`}
              onClick={() => fileInputRef.current?.click()}
              onDragOver={(e) => {
                e.preventDefault();
                setDragOver(true);
              }}
              onDragLeave={() => setDragOver(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragOver(false);
                if (e.dataTransfer.files.length) onSelectFile(e.dataTransfer.files[0]);
              }}
            >
              <p style={{ margin: '0 0 6px', fontWeight: 600 }}>
                Kéo thả ảnh QR vào đây hoặc bấm để chọn tệp
              </p>
              <p className="muted" style={{ margin: 0 }}>
                Hỗ trợ PNG, JPG, JPEG, WEBP, BMP (tối đa 10 MB)
              </p>
              <input
                ref={fileInputRef}
                type="file"
                accept=".png,.jpg,.jpeg,.webp,.bmp,image/*"
                style={{ display: 'none' }}
                onChange={(e) => {
                  if (e.target.files?.length) {
                    const f = e.target.files[0];
                    e.currentTarget.value = '';
                    onSelectFile(f);
                  }
                }}
              />
            </div>

            {previewSrc && (
              <div className="preview-wrap">
                <img src={previewSrc} alt="QR Preview" />
                <p className="muted">
                  {selectedFile?.name} ({((selectedFile?.size || 0) / 1024).toFixed(1)} KB)
                </p>
              </div>
            )}

            {user && (
              <div style={{ marginTop: 14 }}>
                <label className="kv-label" htmlFor="initNote">
                  Ghi chú cá nhân (tùy chọn)
                </label>
                <textarea
                  id="initNote"
                  rows={2}
                  value={initialNote}
                  onChange={(e) => setInitialNote(e.target.value)}
                  placeholder="Ví dụ: QR dán tại cây ATM / gửi qua email..."
                />
              </div>
            )}

            <div style={{ marginTop: 14, display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
              <button
                className="btn btn-primary"
                disabled={!selectedFile || scanning || scanningUrl || hasScannedCurrentFile}
                onClick={handleScan}
              >
                {scanning ? 'Đang xử lý...' : 'Kiểm tra QR & Mở rộng URL'}
              </button>
              {scanning && (
                <span className="muted">
                  Đang giải mã QR, truy vết chuyển hướng HTTP và suy luận DistilBERT...
                </span>
              )}
              {!scanning && hasScannedCurrentFile && (
                <span className="muted">
                  Đã kiểm tra ảnh này. Hãy tải lên ảnh QR mới để kiểm tra tiếp.
                </span>
              )}
            </div>

            <form className="url-check-box" onSubmit={handleScanUrl}>
              <label className="kv-label" htmlFor="directUrlInput">
                Hoặc kiểm tra trực tiếp đường link giả mạo (URL)
              </label>
              <div className="input-row">
                <input
                  id="directUrlInput"
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="Dán đường link cần kiểm tra (vd: https://..., bit.ly/...)"
                />
                <button
                  type="submit"
                  className="btn btn-primary"
                  style={{ whiteSpace: 'nowrap', flexShrink: 0 }}
                  disabled={
                    !urlInput.trim() ||
                    scanning ||
                    scanningUrl ||
                    urlInput.trim() === lastScannedUrlValue
                  }
                >
                  {scanningUrl ? 'Đang kiểm tra...' : 'Kiểm tra đường link giả mạo'}
                </button>
              </div>
              {!scanningUrl && lastScannedUrlValue && urlInput.trim() === lastScannedUrlValue && (
                <p className="muted" style={{ margin: '6px 0 0' }}>
                  Đã kiểm tra link này. Hãy nhập đường link mới để kiểm tra tiếp.
                </p>
              )}
            </form>

            {urlHistoryItems.length > 0 && (
              <div className="url-history-panel">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <div className="kv-label" style={{ marginBottom: 0 }}>
                    Lịch sử kiểm tra đường link gần đây ({urlHistoryItems.length})
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={loadUrlHistory}
                  >
                    Làm mới
                  </button>
                </div>
                <div className="url-history-list">
                  {urlHistoryItems.slice(0, 6).map((item) => {
                    const t = getRiskTier(item.prob_phishing, item.predicted_label);
                    return (
                      <div key={item.scan_id} className="url-history-item">
                        <div className="url-history-meta">
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                            <span
                              className="badge"
                              style={{
                                background: t.color,
                                color: t.badgeTextColor,
                                fontSize: '0.7rem',
                                padding: '2px 7px',
                              }}
                            >
                              {item.prob_phishing !== null
                                ? `${(item.prob_phishing * 100).toFixed(1)}%`
                                : item.predicted_label}
                            </span>
                            <span className="muted" style={{ fontSize: '0.74rem' }}>
                              {new Date(item.created_at_utc).toLocaleString('vi-VN')}
                            </span>
                          </div>
                          <div className="mono" style={{ marginTop: 3, fontSize: '0.8rem' }}>
                            {item.initial_url || item.raw_payload || '—'}
                          </div>
                        </div>
                        <button
                          type="button"
                          className="btn btn-sm"
                          style={{ flexShrink: 0 }}
                          onClick={() => openScanDetail(item.scan_id)}
                        >
                          Xem
                        </button>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>

          <div className="card">
            <h2 style={{ marginTop: 0, fontSize: '1.05rem' }}>Kết quả phân tích</h2>
            {!currentScan ? (
              <div className="muted">
                Tải lên một ảnh QR ở bên trái để xem: (1) kết quả giải mã &amp; chuẩn hóa URL, (2)
                liên kết đích thực sự sau chuỗi chuyển hướng HTTP, và (3) dự đoán lừa đảo từ mô
                hình nhẹ <strong>DistilBERT</strong>.
              </div>
            ) : (() => {
              const risk = getRiskTier(currentScan.prob_phishing, currentScan.predicted_label);
              const pctPos =
                currentScan.prob_phishing !== null
                  ? Math.max(0, Math.min(100, currentScan.prob_phishing * 100))
                  : 0;
              return (
                <div>
                  <div
                    className="verdict"
                    style={{
                      background: risk.bg,
                      borderColor: risk.border,
                    }}
                  >
                    <div style={{ flex: '1 1 220px' }}>
                      <div style={{ fontSize: '1.08rem', fontWeight: 800, color: risk.textColor }}>
                        {risk.headline}{' '}
                        {currentScan.prob_phishing !== null && (
                          <span style={{ fontSize: '0.92rem', opacity: 0.9 }}>
                            ({risk.rangeLabel})
                          </span>
                        )}
                      </div>
                      <div style={{ marginTop: 4, fontSize: '0.9rem', fontWeight: 600 }}>
                        {risk.advice}
                      </div>
                      <div className="muted" style={{ marginTop: 4 }}>
                        {/* {currentScan.predicted_label_id !== null
                        ? `Nhãn mô hình: ${currentScan.predicted_label} • ${currentScan.model_name} • ${currentScan.inference_ms.toFixed(1)} ms`
                        : currentScan.expansion_error} */}
                      </div>
                    </div>
                    <span
                      className="badge"
                      style={{
                        background: risk.color,
                        color: risk.badgeTextColor,
                        fontSize: '0.84rem',
                        padding: '5px 12px',
                      }}
                    >
                      {currentScan.prob_phishing !== null
                        ? `${(currentScan.prob_phishing * 100).toFixed(1)}% Phishing`
                        : currentScan.predicted_label}
                    </span>
                  </div>

                  {currentScan.prob_phishing !== null && currentScan.prob_benign !== null && (
                    <div className="risk-scale-wrap">
                      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.85rem', marginBottom: 6, flexWrap: 'wrap', gap: 6 }}>
                        <span>Mức độ rủi ro</span>
                        <strong style={{ color: risk.textColor }}>
                          {(currentScan.prob_phishing * 100).toFixed(2)}% Phishing ({(currentScan.prob_benign * 100).toFixed(2)}% Benign)
                        </strong>
                      </div>
                      <div className="risk-gradient-track">
                        {[10, 30, 50, 70].map((mark) => (
                          <span
                            key={mark}
                            className="risk-segment-divider"
                            style={{ left: `${mark}%` }}
                          />
                        ))}
                        <div className="risk-marker" style={{ left: `${pctPos}%` }} />
                      </div>
                      <div className="risk-scale-ruler" aria-label="Thang đo 0% đến 100%">
                        <span className="risk-ruler-tick" style={{ left: '0%' }}>
                          0%
                        </span>
                        {[10, 30, 50, 70].map((mark) => (
                          <span
                            key={mark}
                            className="risk-ruler-tick"
                            style={{ left: `${mark}%`, transform: 'translateX(-50%)' }}
                          >
                            {mark}%
                          </span>
                        ))}
                        <span className="risk-ruler-tick" style={{ right: 0 }}>
                          100%
                        </span>
                      </div>
                      <div className="risk-legend-list">
                        {RISK_SEGMENTS.map((seg) => {
                          const isActive = risk.tierKey === seg.tierKey;
                          return (
                            <span
                              key={seg.tierKey}
                              className={`risk-legend-pill ${isActive ? 'active' : ''}`}
                              style={isActive ? { borderColor: seg.dotColor } : undefined}
                            >
                              <span
                                className="risk-legend-dot"
                                style={{ background: seg.dotColor }}
                              />
                              <span>
                                {seg.rangeLabel}: {seg.shortLabel}
                              </span>
                            </span>
                          );
                        })}
                      </div>
                    </div>
                  )}

                  <div className="kv-list">
                    <div className="kv-item">
                      <div className="kv-label">Đích đến thực sự của URL</div>
                      <div className="mono">
                        {currentScan.final_url ||
                          (currentScan.initial_url
                            ? `${currentScan.initial_url} (Không mở rộng được: ${currentScan.expansion_error || currentScan.expansion_status})`
                            : '—')}
                      </div>
                    </div>
                    <div className="kv-item">
                      <div className="kv-label">URL gốc giải mã từ QR &amp; Chuỗi mở rộng</div>
                      <div className="mono">{currentScan.initial_url || '—'}</div>
                      <div className="muted" style={{ marginTop: 4 }}>
                        Trạng thái: {currentScan.expansion_status} | Số hop:{' '}
                        {currentScan.redirect_count}
                        {currentScan.domain_changed &&
                          ` | ĐỔI TÊN MIỀN (${currentScan.initial_domain} -> ${currentScan.final_domain})`}
                        {currentScan.initial_prob_phishing !== null &&
                          currentScan.final_url &&
                          currentScan.final_url !== currentScan.initial_url &&
                          currentScan.prob_phishing !== null &&
                          ` | Điểm Phishing URL gốc: ${(currentScan.initial_prob_phishing * 100).toFixed(1)}% -> Đích: ${(currentScan.prob_phishing * 100).toFixed(1)}%`}
                      </div>
                    </div>
                    <div className="kv-item">
                      <div className="kv-label">Chi tiết giải mã QR</div>
                      <div className="mono" style={{ whiteSpace: 'pre-wrap' }}>
                        {`Stage: ${currentScan.decoder_stage} | Payload: ${currentScan.payload_type}${currentScan.had_pandas_wrapper ? ' | (Đã tách wrapper Kaggle)' : ''
                          }\nRaw: ${currentScan.raw_payload || '—'}`}
                      </div>
                    </div>
                  </div>

                  {currentScan.redirect_chain.length > 0 && (
                    <div style={{ marginTop: 12 }}>
                      <div className="kv-label">Chuỗi chuyển hướng HTTP (Redirect Chain)</div>
                      <div className="table-scroll">
                        <table>
                          <thead>
                            <tr>
                              <th>Hop</th>
                              <th>Method</th>
                              <th>HTTP</th>
                              <th>URL tại hop</th>
                            </tr>
                          </thead>
                          <tbody>
                            {currentScan.redirect_chain.map((h) => (
                              <tr key={h.hop}>
                                <td className="col-compact">{h.hop}</td>
                                <td className="col-compact">{h.method}</td>
                                <td className="col-compact">{h.status_code}</td>
                                <td className="mono col-url">{h.url}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}

                  <div style={{ marginTop: 16, paddingTop: 14, borderTop: '1px solid var(--border)' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
                      <strong>Đánh giá kết quả này là Đúng hay Sai?</strong>
                      <div style={{ display: 'flex', gap: 8 }}>
                        <button
                          className={`btn btn-safe btn-sm ${currentScan.my_vote === true ? 'active' : ''}`}
                          onClick={() => handleVote(true)}
                        >
                          ✓ Đúng ({currentScan.votes_correct})
                        </button>
                        <button
                          className={`btn btn-danger btn-sm ${currentScan.my_vote === false ? 'active' : ''}`}
                          onClick={() => handleVote(false)}
                        >
                          ✕ Sai ({currentScan.votes_incorrect})
                        </button>
                      </div>
                    </div>

                    <div style={{ marginTop: 12 }}>
                      <div className="kv-label">Ghi chú cá nhân cho ảnh QR này</div>
                      {!user ? (
                        <div className="muted">
                          <a
                            href="#"
                            onClick={(e) => {
                              e.preventDefault();
                              setAuthMode('login');
                              setAuthModalOpen(true);
                            }}
                          >
                            Đăng nhập
                          </a>{' '}
                          hoặc{' '}
                          <a
                            href="#"
                            onClick={(e) => {
                              e.preventDefault();
                              setAuthMode('register');
                              setAuthModalOpen(true);
                            }}
                          >
                            Tạo tài khoản
                          </a>{' '}
                          để lưu lịch sử ảnh QR kèm ghi chú riêng.
                        </div>
                      ) : (
                        <div className="input-row">
                          <input
                            type="text"
                            value={resultNote}
                            onChange={(e) => setResultNote(e.target.value)}
                            placeholder="Nhập ghi chú cá nhân cho QR này..."
                          />
                          <button
                            className="btn btn-primary btn-sm"
                            onClick={() => handleSaveNote(currentScan.scan_id, resultNote)}
                          >
                            Lưu note
                          </button>
                        </div>
                      )}
                    </div>

                    <div style={{ marginTop: 14 }}>
                      <div className="kv-label">Bình luận / Góp ý</div>
                      <div className="input-row">
                        <input
                          type="text"
                          value={commentText}
                          onChange={(e) => setCommentText(e.target.value)}
                          placeholder="Nhận xét về kết quả kiểm tra hoặc URL đích..."
                        />
                        <button className="btn btn-primary btn-sm" onClick={handlePostComment}>
                          Gửi
                        </button>
                      </div>
                      {currentScan.comments.length === 0 ? (
                        <p className="muted">Chưa có bình luận nào.</p>
                      ) : (
                        currentScan.comments.map((c) => (
                          <div key={c.id} className="comment-item">
                            <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap', fontSize: '0.8rem' }}>
                              <strong>
                                {c.author_label}{' '}
                                {c.vote_snapshot === 'correct' && (
                                  <span className="badge badge-benign">Vote: Đúng</span>
                                )}
                                {c.vote_snapshot === 'incorrect' && (
                                  <span className="badge badge-phishing">Vote: Sai</span>
                                )}
                              </strong>
                              <span className="muted">
                                {new Date(c.created_at_utc).toLocaleString('vi-VN')}
                              </span>
                            </div>
                            <div style={{ marginTop: 4 }}>{c.comment_text}</div>
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                </div>
              );
            })()}

            <div className="disclaimer-box">
              <div className="disclaimer-box-title">
                ⚠ Chú ý: Kết quả phân tích có thể xảy ra sai sót
              </div>
              <div>
                Hệ thống kết hợp giải mã QR, truy vết chuyển hướng HTTP và mô hình học máy{' '}
                <strong>DistilBERT</strong>, vì vậy kết quả chỉ mang tính hỗ trợ cảnh báo và vẫn có
                thể nhầm lẫn do các nguyên nhân sau:
              </div>
              <ul>
                <li>
                  <strong>Chất lượng ảnh hoặc điều kiện chụp QR:</strong> Ảnh mờ, rung tay, chói
                  sáng, góc chụp quá nghiêng hoặc mã QR bị che khuất có thể khiến giải mã thất bại
                  hoặc sai ký tự.{' '}
                  <em>(Ví dụ: QR dán ngoài trời bị trầy xước hoặc phản sáng kính.)</em>
                </li>
                <li>
                  <strong>Giới hạn mở rộng liên kết (URL Expansion):</strong> Máy chủ đích chặn
                  bot (<code>403/405</code>), phản hồi chậm quá giới hạn thời gian hoặc chuyển hướng
                  bằng <code>JavaScript</code> có thể khiến hệ thống chưa lấy được liên kết cuối
                  cùng.{' '}
                  <em>
                    (Ví dụ: Link rút gọn hoặc trang trung gian chỉ chuyển hướng khi mở bằng trình
                    duyệt thật.)
                  </em>
                </li>
                <li>
                  <strong>Đặc trưng URL dễ gây hiểu nhầm cho mô hình AI:</strong> Mô hình phân tích
                  dựa trên cấu trúc văn bản URL nên URL hợp pháp quá dài/nhiều tham số có thể bị
                  cảnh báo nhầm, hoặc URL lừa đảo đặt trên dịch vụ uy tín có thể có điểm rủi ro
                  thấp.{' '}
                  <em>
                    (Ví dụ: Link chiến dịch chứa nhiều mã theo dõi <code>?utm_...&amp;token=...</code>{' '}
                    hoặc biểu mẫu giả mạo lưu trên nền tảng lưu trữ đám mây phổ biến.)
                  </em>
                </li>
                <li>
                  <strong>Trang đích thay đổi nội dung theo thời gian (Cloaking):</strong> Kẻ xấu
                  có thể cấu hình máy chủ chỉ hiển thị trang lừa đảo sau một khoảng thời gian hoặc
                  chỉ trên thiết bị di động.
                </li>
              </ul>
              <div>
                Hãy luôn kiểm tra kỹ tên miền chính thức trước khi đăng nhập/nhập OTP và đóng góp
                đánh giá <strong>Đúng / Sai</strong> để giúp cải thiện mô hình.
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: HISTORY */}
      {activeTab === 'history' && (
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8, marginBottom: 12 }}>
            <h2 style={{ margin: 0, fontSize: '1.08rem' }}>Lịch sử quét QR &amp; Đường link</h2>
            {user && (
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                <div className="filter-pills">
                  {(
                    [
                      ['all', 'Tất cả'],
                      ['qr_image', 'Ảnh QR'],
                      ['url_direct', 'Đường link URL'],
                    ] as Array<[ScanFilter, string]>
                  ).map(([val, label]) => (
                    <button
                      key={val}
                      type="button"
                      className={`filter-pill ${historyFilter === val ? 'active' : ''}`}
                      onClick={() => {
                        setHistoryFilter(val);
                        loadHistory(val);
                      }}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <button
                  className="btn btn-sm"
                  style={{ whiteSpace: 'nowrap' }}
                  onClick={() => loadHistory(historyFilter)}
                >
                  Tải lại lịch sử
                </button>
              </div>
            )}
          </div>
          {!user ? (
            <div className="muted">
              Bạn chưa đăng nhập. Vui lòng{' '}
              <a
                href="#"
                onClick={(e) => {
                  e.preventDefault();
                  setAuthMode('login');
                  setAuthModalOpen(true);
                }}
              >
                Đăng nhập
              </a>{' '}
              hoặc{' '}
              <a
                href="#"
                onClick={(e) => {
                  e.preventDefault();
                  setAuthMode('register');
                  setAuthModalOpen(true);
                }}
              >
                Tạo tài khoản
              </a>{' '}
              để lưu lịch sử ảnh QR và ghi chú cá nhân.
            </div>
          ) : historyItems.length === 0 ? (
            <p className="muted">Bạn chưa có lượt quét QR nào được lưu.</p>
          ) : (
            <div className="history-grid">
              {historyItems.map((item) => renderScanCard(item, true))}
            </div>
          )}
        </div>
      )}

      {/* TAB 3: COLLECTED SCANS (ADMIN ONLY) */}
      {activeTab === 'community' && user?.is_admin && (
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8, marginBottom: 12 }}>
            <h2 style={{ margin: 0, fontSize: '1.08rem' }}>Toàn bộ lượt quét QR &amp; URL đã thu thập (Chỉ Admin)</h2>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
              <div className="filter-pills">
                {(
                  [
                    ['all', 'Tất cả'],
                    ['qr_image', 'Ảnh QR'],
                    ['url_direct', 'Đường link URL'],
                  ] as Array<[ScanFilter, string]>
                ).map(([val, label]) => (
                  <button
                    key={val}
                    type="button"
                    className={`filter-pill ${communityFilter === val ? 'active' : ''}`}
                    onClick={() => {
                      setCommunityFilter(val);
                      loadCommunity(val);
                    }}
                  >
                    {label}
                  </button>
                ))}
              </div>
              <button className="btn btn-sm" onClick={() => loadCommunity(communityFilter)}>
                Làm mới
              </button>
            </div>
          </div>
          {communityItems.length === 0 ? (
            <p className="muted">Chưa có ảnh QR nào được kiểm tra.</p>
          ) : (
            <div className="history-grid">
              {communityItems.map((item) => renderScanCard(item, false))}
            </div>
          )}
        </div>
      )}

      {/* TAB 4: EVALUATION DATASET & ADMIN TRANSFER (ADMIN ONLY) */}
      {activeTab === 'eval' && user?.is_admin && (
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 14 }}>
            <div>
              <h2 style={{ margin: 0, fontSize: '1.08rem' }}>
                Kho dữ liệu QR thu thập &amp; Thống kê đánh giá (Chỉ Admin)
              </h2>
              <p className="muted" style={{ margin: '4px 0 0' }}>
                Chỉ tài khoản Admin duy nhất (<strong>{adminInfo?.admin_email || evalStats?.admin_email || user.email}</strong>) được xem dữ liệu thu thập, đánh giá và tải CSV.
              </p>
            </div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <button className="btn btn-sm" onClick={loadEvalStats}>
                Cập nhật số liệu
              </button>
              <button type="button" className="btn btn-primary btn-sm" onClick={handleExportCsv}>
                Tải CSV dữ liệu đánh giá
              </button>
            </div>
          </div>

          {evalStats && (
            <>
              <div className="stat-grid">
                <div className="stat-box">
                  <div className="stat-lbl">Tổng ảnh QR đã thu thập</div>
                  <div className="stat-val">{evalStats.total_collected_scans}</div>
                </div>
                <div className="stat-box">
                  <div className="stat-lbl">Giải mã QR thành công</div>
                  <div className="stat-val">{evalStats.decoded_count}</div>
                </div>
                <div className="stat-box">
                  <div className="stat-lbl">Có chuyển hướng HTTP</div>
                  <div className="stat-val">{evalStats.expanded_redirect_count}</div>
                </div>
                <div className="stat-box">
                  <div className="stat-lbl">Phishing / Benign</div>
                  <div className="stat-val">
                    {evalStats.predicted_phishing_count} / {evalStats.predicted_benign_count}
                  </div>
                </div>
                <div className="stat-box">
                  <div className="stat-lbl">Mẫu có đồng thuận Vote</div>
                  <div className="stat-val">{evalStats.voted_consensus_count}</div>
                </div>
              </div>

              <div className="grid-2">
                <AdminFeedbackChart stats={evalStats} />
                <div className="kv-item">
                  <div className="kv-label">Chỉ số DistilBERT trên tập Test tách tên miền</div>
                  <div className="mono" style={{ whiteSpace: 'pre-wrap' }}>
                    {evalStats.model_card?.test_metrics
                      ? `Model: ${evalStats.model_card.model_name} (Train=${evalStats.model_card.train_samples}, Test=${evalStats.model_card.test_samples})\nAccuracy: ${(evalStats.model_card.test_metrics.accuracy * 100).toFixed(2)}% | Precision: ${(evalStats.model_card.test_metrics.precision * 100).toFixed(2)}% | Recall: ${(evalStats.model_card.test_metrics.recall * 100).toFixed(2)}% | F1: ${(evalStats.model_card.test_metrics.f1 * 100).toFixed(2)}% | ROC-AUC: ${evalStats.model_card.test_metrics.roc_auc.toFixed(4)}`
                      : 'Không tải được model card.'}
                  </div>
                </div>
              </div>

              <div style={{ marginTop: 16 }}>
                <div className="kv-label">Các mẫu người dùng vote &quot;Sai&quot;</div>
                <div className="table-scroll">
                  <table>
                    <thead>
                      <tr>
                        <th>URL ban đầu</th>
                        <th>Đích đến</th>
                        <th>Dự đoán</th>
                        <th>Xác suất Phishing</th>
                        <th>Vote (Đúng/Sai)</th>
                      </tr>
                    </thead>
                    <tbody>
                      {evalStats.disagreed_samples.length === 0 ? (
                        <tr>
                          <td colSpan={5} className="muted">
                            Chưa có mẫu nào bị vote &quot;Sai&quot;.
                          </td>
                        </tr>
                      ) : (
                        evalStats.disagreed_samples.map((x) => (
                          <tr key={x.scan_id}>
                            <td className="mono col-url">{x.initial_url || '—'}</td>
                            <td className="mono col-url">{x.final_url || '—'}</td>
                            <td className="col-compact">{x.predicted_label}</td>
                            <td className="col-compact">
                              {x.prob_phishing !== null
                                ? `${(x.prob_phishing * 100).toFixed(1)}%`
                                : '—'}
                            </td>
                            <td className="col-compact">
                              {x.votes_correct} / {x.votes_incorrect}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}

          {/* Admin Transfer Box */}
          <div style={{ marginTop: 22, paddingTop: 18, borderTop: '1px solid var(--border)' }}>
            <h3 style={{ margin: '0 0 6px', fontSize: '1rem' }}>
              Chuyển giao quyền Admin duy nhất
            </h3>
            <p className="muted" style={{ margin: '0 0 12px' }}>
              Hệ thống chỉ cho phép <strong>duy nhất 1 tài khoản Admin</strong> tại một thời điểm (mặc định: <code>huynguyen2542004@gmail.com</code>). Sau khi chuyển giao cho tài khoản đã đăng ký khác, tài khoản hiện tại sẽ trở thành người dùng thường và không còn xem được Tab dữ liệu thu thập &amp; đánh giá.
            </p>
            <form onSubmit={handleTransferAdmin} className="grid-2" style={{ gap: 12 }}>
              <div>
                <label className="kv-label" htmlFor="transferEmail">
                  Tên tài khoản / Email nhận quyền Admin mới (phải đã đăng ký)
                </label>
                <input
                  id="transferEmail"
                  type="text"
                  required
                  value={transferTargetEmail}
                  onChange={(e) => setTransferTargetEmail(e.target.value)}
                  placeholder="new_admin hoặc new_admin@gmail.com"
                />
              </div>
              <div>
                <label className="kv-label" htmlFor="transferPass">
                  {user?.has_password === false
                    ? 'Nhập lại email Admin hiện tại để xác nhận chuyển giao'
                    : 'Mật khẩu Admin hiện tại để xác nhận'}
                </label>
                <div className="input-row" style={{ marginTop: 0 }}>
                  <input
                    id="transferPass"
                    type={user?.has_password === false ? 'email' : 'password'}
                    required
                    value={transferPassword}
                    onChange={(e) => setTransferPassword(e.target.value)}
                    placeholder={
                      user?.has_password === false ? user.email : '••••••'
                    }
                  />
                  <button type="submit" className="btn btn-danger" disabled={transferring}>
                    {transferring ? 'Đang chuyển...' : 'Chuyển quyền Admin'}
                  </button>
                </div>
              </div>
            </form>

            {adminInfo && adminInfo.transfer_logs.length > 0 && (
              <div style={{ marginTop: 14 }}>
                <div className="kv-label">Lịch sử chuyển giao quyền Admin</div>
                <div className="table-scroll">
                  <table>
                    <thead>
                      <tr>
                        <th>Từ Admin</th>
                        <th>Sang Admin mới</th>
                        <th>Thời điểm</th>
                      </tr>
                    </thead>
                    <tbody>
                      {adminInfo.transfer_logs.map((lg) => (
                        <tr key={lg.id}>
                          <td className="mono">{lg.from_email}</td>
                          <td className="mono">{lg.to_email}</td>
                          <td>{new Date(lg.transferred_at_utc).toLocaleString('vi-VN')}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Auth Modal */}
      {authModalOpen && (
        <div className="modal-backdrop">
          <div className="modal">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
              <h3 style={{ margin: 0 }}>
                {authMode === 'login' ? 'Đăng nhập tài khoản' : 'Tạo tài khoản mới'}
              </h3>
              <button className="btn btn-sm" onClick={() => setAuthModalOpen(false)}>
                ✕
              </button>
            </div>
            <div style={{ display: 'flex', gap: 8, marginBottom: 14 }}>
              <button
                className={`tab-btn ${authMode === 'login' ? 'active' : ''}`}
                style={{ flex: 1 }}
                onClick={() => setAuthMode('login')}
              >
                Đăng nhập
              </button>
              <button
                className={`tab-btn ${authMode === 'register' ? 'active' : ''}`}
                style={{ flex: 1 }}
                onClick={() => setAuthMode('register')}
              >
                Tạo tài khoản
              </button>
            </div>
            <button
              type="button"
              className="btn btn-google"
              onClick={handleGoogleOAuth}
            >
              <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true">
                <path
                  fill="#4285F4"
                  d="M23.745 12.27c0-.7-.06-1.4-.19-2.07H12v4.51h6.6c-.29 1.52-1.14 2.82-2.4 3.68v3.05h3.88c2.27-2.09 3.665-5.17 3.665-9.17Z"
                />
                <path
                  fill="#34A853"
                  d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.88-3.05c-1.08.72-2.45 1.16-4.05 1.16-3.12 0-5.77-2.11-6.72-4.96H1.29v3.14C3.26 21.3 7.31 24 12 24Z"
                />
                <path
                  fill="#FBBC05"
                  d="M5.28 14.24c-.24-.72-.38-1.49-.38-2.24s.14-1.52.38-2.24V6.62H1.29C.47 8.24 0 10.06 0 12s.47 3.76 1.29 5.38l3.99-3.14Z"
                />
                <path
                  fill="#EA4335"
                  d="M12 4.75c1.77 0 3.35.61 4.6 1.8l3.42-3.42C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.7 1.29 6.62l3.99 3.14c.95-2.85 3.6-4.96 6.72-4.96Z"
                />
              </svg>
              <span>Đăng nhập bằng Gmail</span>
            </button>
            <div className="auth-divider">hoặc dùng tài khoản riêng</div>
            <form onSubmit={handleAuthSubmit} style={{ display: 'grid', gap: 10 }}>
              {authMode === 'register' && (
                <div>
                  <label className="kv-label" htmlFor="authName">
                    Tên hiển thị (tùy chọn)
                  </label>
                  <input
                    id="authName"
                    type="text"
                    value={authName}
                    onChange={(e) => setAuthName(e.target.value)}
                    placeholder="Nguyễn Văn A"
                  />
                </div>
              )}
              <div>
                <label className="kv-label" htmlFor="authEmail">
                  Tên tài khoản (không bắt buộc định dạng Email)
                </label>
                <input
                  id="authEmail"
                  type="text"
                  autoComplete="username"
                  required
                  minLength={3}
                  maxLength={64}
                  value={authEmail}
                  onChange={(e) => setAuthEmail(e.target.value)}
                  placeholder="vd: huynguyen hoặc ban@gmail.com"
                />
              </div>
              <div>
                <label className="kv-label" htmlFor="authPass">
                  Mật khẩu (tối thiểu 6 ký tự)
                </label>
                <input
                  id="authPass"
                  type="password"
                  required
                  minLength={6}
                  value={authPass}
                  onChange={(e) => setAuthPass(e.target.value)}
                  placeholder="••••••"
                />
              </div>
              {authError && <div style={{ color: 'var(--danger)', fontSize: '0.85rem' }}>{authError}</div>}
              <button type="submit" className="btn btn-primary">
                {authMode === 'login' ? 'Đăng nhập' : 'Đăng ký'}
              </button>
            </form>
          </div>
        </div>
      )}

      {toastMsg && <div className="toast">{toastMsg}</div>}
    </div>
  );
}
