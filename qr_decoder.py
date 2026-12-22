#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Multi-stage QR code image decoder and URL payload normalizer.

Aligns with:
- QsecR (Rafsanjani et al., IEEE Access 2023): image capture, preprocessing,
  localization, and raw payload decoding before URL inspection.
- Manuscript Section 3.1-3.2: QRCodeDetector baseline plus robust preprocessing
  fallbacks, HTTP(S) payload filtering, and IDNA-safe normalization consistent
  with 01_build_dataset_clean.py.
"""
from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import SplitResult, quote, urlsplit, urlunsplit

import cv2
import idna
import numpy as np
from pyzbar import pyzbar

CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
VALID_DOMAIN_LABEL_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
EXPLICIT_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):")


@dataclass(frozen=True)
class QRDecodeResult:
    """Structured audit output for a single QR image decode attempt."""

    image_path: str
    decoded_ok: bool
    raw_payload: str | None
    payload_type: str
    is_http_url: bool
    normalized_url: str | None
    decoder_stage: str
    elapsed_ms: float
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _canonical_host(host: str) -> tuple[str | None, str | None]:
    host = host.strip().rstrip(".").lower()
    if not host:
        return None, "missing_hostname"
    if CONTROL_RE.search(host) or " " in host:
        return None, "hostname_contains_control_or_space"

    try:
        ip = ipaddress.ip_address(host)
        return ip.compressed.lower(), None
    except ValueError:
        pass

    try:
        ascii_host = idna.encode(host, uts46=True).decode("ascii").lower()
    except idna.IDNAError:
        return None, "invalid_idna_hostname"

    if len(ascii_host) > 253:
        return None, "hostname_too_long"

    labels = ascii_host.split(".")
    if len(labels) < 2 and ascii_host != "localhost":
        return None, "hostname_without_public_suffix_shape"

    if any(not VALID_DOMAIN_LABEL_RE.fullmatch(label) for label in labels):
        return None, "invalid_hostname_label"

    return ascii_host, None


def classify_and_normalize_payload(
    raw_payload: str,
    allow_localhost: bool = False,
) -> tuple[str, bool, str | None, str | None]:
    """Classify QR payload type and normalize HTTP(S) URLs.

    Returns:
        (payload_type, is_http_url, normalized_url, error)
    """
    if raw_payload is None:
        return "empty", False, None, "empty_payload"

    text = str(raw_payload).strip()
    if not text:
        return "empty", False, None, "empty_payload"

    if CONTROL_RE.search(text):
        return "invalid", False, None, "raw_control_character"

    upper = text.upper()
    if upper.startswith("WIFI:"):
        return "wifi", False, None, "non_url_payload_wifi"
    if upper.startswith("BEGIN:VCARD"):
        return "vcard", False, None, "non_url_payload_vcard"
    if upper.startswith(("MATMSG:", "SMSTO:", "TEL:", "MAILTO:", "GEO:")):
        prefix = upper.split(":", 1)[0].lower()
        return prefix, False, None, f"non_url_payload_{prefix}"

    if "\\" in text or any(ch in text for ch in ['"', "<", ">"]):
        return "invalid", False, None, "illegal_raw_character"

    if text.startswith("//"):
        candidate = "http:" + text
    elif "://" in text:
        candidate = text
    else:
        scheme_match = EXPLICIT_SCHEME_RE.match(text)
        if scheme_match:
            scheme_only = scheme_match.group(1).lower()
            if scheme_only not in {"http", "https"}:
                return (
                    f"scheme_{scheme_only}",
                    False,
                    None,
                    f"unsupported_scheme_{scheme_only}",
                )
        candidate = "http://" + text

    try:
        parts = urlsplit(candidate)
    except Exception:
        return "invalid", False, None, "urlsplit_error"

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        return f"scheme_{scheme}", False, None, f"unsupported_scheme_{scheme}"

    if not parts.netloc or parts.hostname is None:
        return "text", False, None, "missing_netloc_or_hostname"

    if parts.hostname.lower() == "localhost" and not allow_localhost:
        return "http_url", False, None, "hostname_without_public_suffix_shape"

    host, err = _canonical_host(parts.hostname)
    if err:
        # Plain text without scheme that fails host validation is likely plain text.
        payload_type = "text" if "://" not in text else "invalid_url"
        return payload_type, False, None, err
    assert host is not None

    try:
        port = parts.port
    except ValueError:
        return "invalid_url", False, None, "invalid_port"

    userinfo = ""
    if "@" in parts.netloc:
        userinfo = parts.netloc.rsplit("@", 1)[0] + "@"

    host_for_netloc = f"[{host}]" if ":" in host else host
    netloc = userinfo + host_for_netloc + (f":{port}" if port is not None else "")

    path = quote(parts.path or "", safe="/%:@!$&'()*+,;=-._~%")
    query = quote(parts.query or "", safe="/?@!$&'()*+,;=:-._~%")
    fragment = quote(parts.fragment or "", safe="/?@!$&'()*+,;=:-._~%")
    normalized = urlunsplit(SplitResult(scheme, netloc, path, query, fragment))
    return "http_url", True, normalized, None


def _add_quiet_zone(img: np.ndarray, border: int = 24) -> np.ndarray:
    value = 255 if img.ndim == 2 else (255, 255, 255)
    return cv2.copyMakeBorder(
        img, border, border, border, border, cv2.BORDER_CONSTANT, value=value
    )


def _to_gray(img: np.ndarray) -> np.ndarray:
    if img.ndim == 2:
        return img
    return cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)


def _preprocess_clahe_otsu(img: np.ndarray) -> np.ndarray:
    gray = _to_gray(img)
    clahe = cv2.createCLAHE(clipLimit=2.5, tileGridSize=(8, 8))
    enhanced = clahe.apply(gray)
    _, otsu = cv2.threshold(
        enhanced, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU
    )
    return _add_quiet_zone(otsu, border=24)


def _preprocess_adaptive_thresh(img: np.ndarray) -> np.ndarray:
    gray = _to_gray(img)
    blurred = cv2.GaussianBlur(gray, (3, 3), 0)
    adaptive = cv2.adaptiveThreshold(
        blurred,
        255,
        cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
        cv2.THRESH_BINARY,
        21,
        5,
    )
    return _add_quiet_zone(adaptive, border=24)


def _resize_max_side(img: np.ndarray, max_side: int) -> np.ndarray:
    h, w = img.shape[:2]
    longest = max(h, w)
    if longest <= max_side or longest <= 0:
        return img
    ratio = max_side / float(longest)
    new_w = max(1, int(round(w * ratio)))
    new_h = max(1, int(round(h * ratio)))
    return cv2.resize(img, (new_w, new_h), interpolation=cv2.INTER_AREA)


def _preprocess_upscale_sharpen(
    img: np.ndarray, scale: int = 3, max_output_dim: int = 1600
) -> np.ndarray:
    padded = _add_quiet_zone(img, border=16)
    h, w = padded.shape[:2]
    longest = max(h, w, 1)
    effective_scale = min(float(scale), max(1.0, max_output_dim / float(longest)))
    target_w = max(1, int(round(w * effective_scale)))
    target_h = max(1, int(round(h * effective_scale)))
    interp = cv2.INTER_CUBIC if effective_scale > 1.0 else cv2.INTER_AREA
    upscaled = (
        cv2.resize(padded, (target_w, target_h), interpolation=interp)
        if (target_w != w or target_h != h)
        else padded
    )
    gray = _to_gray(upscaled)
    kernel = np.array([[0, -1, 0], [-1, 5, -1], [0, -1, 0]], dtype=np.float32)
    sharpened = cv2.filter2D(gray, -1, kernel)
    _, otsu = cv2.threshold(
        sharpened, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU
    )
    return otsu


class QRCodeDecoder:
    """Decode QR code images using OpenCV baseline or multi-stage pipeline."""

    def __init__(self, allow_localhost: bool = False) -> None:
        self.detector = cv2.QRCodeDetector()
        self.allow_localhost = allow_localhost

    def _try_opencv(self, img: np.ndarray) -> str | None:
        try:
            text, _, _ = self.detector.detectAndDecode(img)
            if text:
                return text
        except cv2.error:
            return None
        return None

    def _try_pyzbar(self, img: np.ndarray) -> str | None:
        try:
            symbols = pyzbar.decode(img, symbols=[pyzbar.ZBarSymbol.QRCODE])
            for sym in symbols:
                raw = sym.data.decode("utf-8", errors="replace")
                if raw:
                    return raw
        except Exception:
            return None
        return None

    def decode_image(
        self,
        image_path: Path | str,
        mode: str = "multistage",
    ) -> QRDecodeResult:
        """Decode a QR image file.

        Args:
            image_path: Path to image file.
            mode: 'opencv_raw' (baseline matching 10_quishing_pipeline_hardened.py)
                  or 'multistage' (OpenCV raw -> OpenCV preprocessed ->
                  OpenCV upscaled+sharpened -> pyzbar fallback).
        """
        path_obj = Path(image_path)
        t0 = time.perf_counter()

        img = cv2.imread(str(path_obj))
        if img is None:
            return QRDecodeResult(
                image_path=str(path_obj),
                decoded_ok=False,
                raw_payload=None,
                payload_type="unreadable_image",
                is_http_url=False,
                normalized_url=None,
                decoder_stage="imread_error",
                elapsed_ms=1000.0 * (time.perf_counter() - t0),
                error=f"Cannot read image: {path_obj}",
            )

        work_img = _resize_max_side(img, max_side=1400)

        if mode == "opencv_raw":
            stages: list[tuple[str, Callable[[], str | None]]] = [
                ("stage1_opencv_raw", lambda: self._try_opencv(work_img)),
            ]
        elif mode == "multistage":
            stages = [
                ("stage1_opencv_raw", lambda: self._try_opencv(work_img)),
                (
                    "stage2_opencv_clahe_otsu",
                    lambda: self._try_opencv(_preprocess_clahe_otsu(work_img)),
                ),
                (
                    "stage2b_opencv_adaptive",
                    lambda: self._try_opencv(_preprocess_adaptive_thresh(work_img)),
                ),
                (
                    "stage3_opencv_upscale_sharpen",
                    lambda: self._try_opencv(_preprocess_upscale_sharpen(work_img)),
                ),
                ("stage4_pyzbar_raw", lambda: self._try_pyzbar(_add_quiet_zone(work_img))),
                (
                    "stage4b_pyzbar_clahe_otsu",
                    lambda: self._try_pyzbar(_preprocess_clahe_otsu(work_img)),
                ),
                (
                    "stage4c_pyzbar_upscale",
                    lambda: self._try_pyzbar(_preprocess_upscale_sharpen(work_img)),
                ),
            ]
        else:
            raise ValueError(f"Unsupported decode mode: {mode}")

        raw_payload: str | None = None
        winning_stage = "failed_all_stages"
        for stage_name, fn in stages:
            candidate = fn()
            if candidate:
                raw_payload = candidate
                winning_stage = stage_name
                break

        elapsed_ms = 1000.0 * (time.perf_counter() - t0)
        if raw_payload is None:
            return QRDecodeResult(
                image_path=str(path_obj),
                decoded_ok=False,
                raw_payload=None,
                payload_type="undecodable",
                is_http_url=False,
                normalized_url=None,
                decoder_stage=winning_stage,
                elapsed_ms=elapsed_ms,
                error="No decodable QR code found",
            )

        payload_type, is_http, normalized_url, norm_err = (
            classify_and_normalize_payload(
                raw_payload, allow_localhost=self.allow_localhost
            )
        )
        return QRDecodeResult(
            image_path=str(path_obj),
            decoded_ok=True,
            raw_payload=raw_payload,
            payload_type=payload_type,
            is_http_url=is_http,
            normalized_url=normalized_url,
            decoder_stage=winning_stage,
            elapsed_ms=elapsed_ms,
            error=norm_err,
        )

