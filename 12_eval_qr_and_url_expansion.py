#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Auditable experimental evaluation for QR decoding & HTTP URL Expansion.

Implements and evaluates the two front-end stages of the Quishing defense
framework (QsecR Phase 1 + Manuscript Section 3.1-3.2):
1. Multi-stage QR Image Decoding across visual degradations
   (clean, low_res, gaussian_blur, low_contrast, rotated_perspective,
   occluded_noise) plus non-URL / invalid negative controls, comparing
   OpenCV raw baseline vs. enhanced multi-stage pipeline.
2. Controlled HTTP Redirect Chain Expansion (URL Expansion) over a real
   in-process ThreadingHTTPServer testing direct URLs, 1-hop/2-hop/4-hop
   shortener chains, HEAD->GET fallback on 405, cross-host domain shift,
   redirect loops, max-hop exceeded, timeouts, SSRF private-IP blocks, and
   malformed/unsafe redirect targets.
3. End-to-End QR Image -> Decode -> Normalize -> HTTP URL Expansion evaluation.

Also provides --inspect-image and --inspect-url modes for live scanning.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import random
import socket
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import cv2
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from qr_decoder import QRCodeDecoder, classify_and_normalize_payload
from url_expander import URLExpander


SAMPLE_URLS: list[tuple[str, str]] = [
    ("benign", "https://www.wikipedia.org/wiki/QR_code"),
    ("benign", "https://docs.python.org/3/library/urllib.parse.html"),
    ("benign", "https://scholar.google.com/scholar?q=quishing+detection"),
    ("benign", "https://github.com/scikit-learn/scikit-learn"),
    ("benign", "https://ieeeaccess.ieee.org/about-ieee-access/"),
    ("benign", "https://www.nist.gov/cyberframework"),
    ("benign", "https://owasp.org/www-community/attacks/Phishing"),
    ("benign", "https://developer.mozilla.org/en-US/docs/Web/HTTP/Redirections"),
    ("benign", "https://portal.vietcombank.com.vn/en/personal"),
    ("benign", "https://hust.edu.vn/en/admissions/"),
    ("shortened", "https://bit.ly/3xQuishDemo1"),
    ("shortened", "https://tinyurl.com/yck8demo2"),
    ("shortened", "https://rb.gy/demo3link"),
    ("shortened", "https://cutt.ly/qrverify4"),
    ("shortened", "https://is.gd/bankauth5"),
    ("phishing_style", "http://secure-login-verify.account-update.example.com/auth"),
    ("phishing_style", "https://paypa1-verification.support-center.example.net/login"),
    ("phishing_style", "http://198.51.100.42:8080/webscr/confirm?id=9912"),
    ("phishing_style", "https://münchen-bank.example.org/signin"),
    ("phishing_style", "login-update.example.org/verify/session"),
]

NON_URL_PAYLOADS: list[tuple[str, str]] = [
    ("wifi", "WIFI:T:WPA;S:CoffeeShopGuest;P:freewifi2026;;"),
    ("tel", "tel:+84901234567"),
    ("mailto", "mailto:security@example.org"),
    ("vcard", "BEGIN:VCARD\nVERSION:3.0\nFN:Nguyen Van A\nEND:VCARD"),
    ("text", "CONF-2026-TICKET-88412"),
]

DISTORTIONS = [
    "clean",
    "low_res",
    "gaussian_blur",
    "low_contrast",
    "rotated_perspective",
    "occluded_noise",
]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def render_base_qr(payload: str, module_px: int = 8, border_px: int = 24) -> np.ndarray:
    params = cv2.QRCodeEncoder_Params()
    params.correction_level = cv2.QRCodeEncoder_CORRECT_LEVEL_M
    encoder = cv2.QRCodeEncoder.create(params)
    raw = encoder.encode(payload)
    h, w = raw.shape[:2]
    scaled = cv2.resize(
        raw, (w * module_px, h * module_px), interpolation=cv2.INTER_NEAREST
    )
    bordered = cv2.copyMakeBorder(
        scaled,
        border_px,
        border_px,
        border_px,
        border_px,
        cv2.BORDER_CONSTANT,
        value=255,
    )
    return cv2.cvtColor(bordered, cv2.COLOR_GRAY2BGR)


def apply_distortion(
    img: np.ndarray,
    kind: str,
    rng: np.random.Generator,
) -> np.ndarray:
    h, w = img.shape[:2]
    if kind == "clean":
        return img.copy()

    if kind == "low_res":
        # Downscale to ~76x76 thumbnail without sharpening to mimic low-res scan
        return cv2.resize(img, (76, 76), interpolation=cv2.INTER_AREA)

    if kind == "gaussian_blur":
        return cv2.GaussianBlur(img, (5, 5), sigmaX=1.4, sigmaY=1.4)

    if kind == "low_contrast":
        f = img.astype(np.float32) * 0.28 + 145.0
        return np.clip(f, 0, 255).astype(np.uint8)

    if kind == "rotated_perspective":
        center = (w / 2.0, h / 2.0)
        rot = cv2.getRotationMatrix2D(center, angle=16.0, scale=0.86)
        rotated = cv2.warpAffine(
            img,
            rot,
            (w, h),
            borderMode=cv2.BORDER_CONSTANT,
            borderValue=(255, 255, 255),
        )
        src = np.float32([[0, 0], [w - 1, 0], [w - 1, h - 1], [0, h - 1]])
        dst = np.float32(
            [
                [w * 0.05, h * 0.02],
                [w * 0.96, h * 0.07],
                [w * 0.92, h * 0.97],
                [w * 0.03, h * 0.93],
            ]
        )
        mat = cv2.getPerspectiveTransform(src, dst)
        return cv2.warpPerspective(
            rotated,
            mat,
            (w, h),
            borderMode=cv2.BORDER_CONSTANT,
            borderValue=(255, 255, 255),
        )

    if kind == "occluded_noise":
        out = img.copy()
        noise = rng.normal(0.0, 18.0, size=out.shape).astype(np.float32)
        out = np.clip(out.astype(np.float32) + noise, 0, 255).astype(np.uint8)
        # Small center logo occlusion (~8% of image width, within M error-correction)
        patch = max(12, int(w * 0.08))
        cx, cy = w // 2, h // 2
        cv2.rectangle(
            out,
            (cx - patch // 2, cy - patch // 2),
            (cx + patch // 2, cy + patch // 2),
            (220, 220, 220),
            thickness=-1,
        )
        return out

    raise ValueError(f"Unknown distortion kind: {kind}")


def run_qr_decoding_benchmark(
    out_dir: Path,
    seed: int = 42,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Experiment 1: Compare OpenCV baseline vs. multi-stage QR decoder."""
    samples_dir = out_dir / "qr_samples"
    samples_dir.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(seed)

    decoder = QRCodeDecoder(allow_localhost=False)
    records: list[dict[str, Any]] = []

    image_specs: list[dict[str, Any]] = []
    idx = 0
    for kind in DISTORTIONS:
        for url_cat, raw_url in SAMPLE_URLS:
            idx += 1
            base = render_base_qr(raw_url)
            distorted = apply_distortion(base, kind, rng)
            fname = f"qr_{idx:03d}_{kind}_{url_cat}.png"
            fpath = samples_dir / fname
            cv2.imwrite(str(fpath), distorted)
            _, _, expected_norm, _ = classify_and_normalize_payload(raw_url)
            image_specs.append(
                {
                    "sample_id": f"qr_{idx:03d}",
                    "image_path": fpath,
                    "condition": kind,
                    "category": url_cat,
                    "expected_is_http": True,
                    "expected_raw": raw_url,
                    "expected_normalized": expected_norm,
                }
            )

    # Non-URL QR payloads (clean)
    for ntype, payload in NON_URL_PAYLOADS:
        idx += 1
        img = render_base_qr(payload)
        fpath = samples_dir / f"neg_{idx:03d}_{ntype}.png"
        cv2.imwrite(str(fpath), img)
        image_specs.append(
            {
                "sample_id": f"neg_{idx:03d}",
                "image_path": fpath,
                "condition": "non_url_payload",
                "category": ntype,
                "expected_is_http": False,
                "expected_raw": payload,
                "expected_normalized": None,
            }
        )

    # Blank / noise images with no QR code (negative controls)
    for b_idx in range(5):
        idx += 1
        blank = rng.integers(200, 255, size=(240, 240, 3), dtype=np.uint8)
        fpath = samples_dir / f"blank_{idx:03d}.png"
        cv2.imwrite(str(fpath), blank)
        image_specs.append(
            {
                "sample_id": f"blank_{idx:03d}",
                "image_path": fpath,
                "condition": "no_qr_blank",
                "category": "blank",
                "expected_is_http": False,
                "expected_raw": None,
                "expected_normalized": None,
            }
        )

    for mode in ("opencv_raw", "multistage"):
        for spec in image_specs:
            res = decoder.decode_image(spec["image_path"], mode=mode)
            if spec["expected_is_http"]:
                exact_url_match = (
                    res.decoded_ok
                    and res.is_http_url
                    and res.normalized_url == spec["expected_normalized"]
                )
            else:
                # Non-URL or blank must NOT falsely produce an HTTP URL
                exact_url_match = not res.is_http_url

            records.append(
                {
                    "mode": mode,
                    "sample_id": spec["sample_id"],
                    "condition": spec["condition"],
                    "category": spec["category"],
                    "expected_is_http": spec["expected_is_http"],
                    "decoded_ok": res.decoded_ok,
                    "is_http_url": res.is_http_url,
                    "exact_url_match": exact_url_match,
                    "decoder_stage": res.decoder_stage,
                    "payload_type": res.payload_type,
                    "elapsed_ms": res.elapsed_ms,
                    "error": res.error or "",
                }
            )

    df = pd.DataFrame(records)
    url_df = df[df["expected_is_http"]].copy()

    summary_rows: list[dict[str, Any]] = []
    for mode in ("opencv_raw", "multistage"):
        sub_m = url_df[url_df["mode"] == mode]
        for cond in DISTORTIONS:
            sub = sub_m[sub_m["condition"] == cond]
            summary_rows.append(
                {
                    "mode": mode,
                    "condition": cond,
                    "n_images": int(len(sub)),
                    "decode_rate": float(sub["decoded_ok"].mean()),
                    "exact_url_recovery_rate": float(sub["exact_url_match"].mean()),
                    "mean_ms": float(sub["elapsed_ms"].mean()),
                    "p95_ms": float(np.percentile(sub["elapsed_ms"], 95)),
                }
            )
        summary_rows.append(
            {
                "mode": mode,
                "condition": "ALL_URL_IMAGES",
                "n_images": int(len(sub_m)),
                "decode_rate": float(sub_m["decoded_ok"].mean()),
                "exact_url_recovery_rate": float(sub_m["exact_url_match"].mean()),
                "mean_ms": float(sub_m["elapsed_ms"].mean()),
                "p95_ms": float(np.percentile(sub_m["elapsed_ms"], 95)),
            }
        )
        neg_sub = df[(df["mode"] == mode) & (~df["expected_is_http"])]
        summary_rows.append(
            {
                "mode": mode,
                "condition": "NEGATIVE_CONTROLS",
                "n_images": int(len(neg_sub)),
                "decode_rate": float(neg_sub["decoded_ok"].mean()),
                "exact_url_recovery_rate": float(neg_sub["exact_url_match"].mean()),
                "mean_ms": float(neg_sub["elapsed_ms"].mean()),
                "p95_ms": float(np.percentile(neg_sub["elapsed_ms"], 95)),
            }
        )

    summary_df = pd.DataFrame(summary_rows)
    return df, summary_df


class RedirectMockHandler(BaseHTTPRequestHandler):
    """Local HTTP/1.1 handler simulating real redirect and SSRF edge cases."""

    server_port: int = 0

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_redirect(self, code: int, location: str | None) -> None:
        self.send_response(code)
        if location is not None:
            self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _send_ok(self, body: bytes = b"<html><title>Landing</title>OK</html>") -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _handle_route(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        trial = qs.get("t", ["0"])[0]

        if path == "/direct":
            self._send_ok()
        elif path == "/landing/phish-login":
            self._send_ok()
        elif path == "/short1":
            self._send_redirect(301, f"/landing/phish-login?t={trial}&src=short1")
        elif path == "/short2":
            self._send_redirect(302, f"/track2?t={trial}")
        elif path == "/track2":
            self._send_redirect(307, f"/landing/phish-login?t={trial}&src=short2")
        elif path.startswith("/chain4/"):
            hop = int(path.rsplit("/", 1)[-1])
            codes = [301, 302, 308, 303]
            if hop < 4:
                self._send_redirect(codes[hop], f"/chain4/{hop + 1}?t={trial}")
            else:
                self._send_redirect(302, f"/landing/phish-login?t={trial}&src=chain4")
        elif path == "/nohead":
            if self.command == "HEAD":
                self.send_response(405)
                self.send_header("Allow", "GET")
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self._send_redirect(302, f"/landing/phish-login?t={trial}&src=nohead")
        elif path == "/crosshost":
            self._send_redirect(
                302,
                f"http://127.0.0.1:{self.server_port}/landing/phish-login?t={trial}&src=crosshost",
            )
        elif path == "/loop-a":
            self._send_redirect(302, f"/loop-b?t={trial}")
        elif path == "/loop-b":
            self._send_redirect(302, f"/loop-a?t={trial}")
        elif path.startswith("/deep/"):
            hop = int(path.rsplit("/", 1)[-1])
            if hop < 15:
                self._send_redirect(302, f"/deep/{hop + 1}?t={trial}")
            else:
                self._send_ok()
        elif path.startswith("/chain11/"):
            hop = int(path.rsplit("/", 1)[-1])
            if hop < 11:
                self._send_redirect(302, f"/chain11/{hop + 1}?t={trial}")
            else:
                self._send_redirect(302, f"/landing/phish-login?t={trial}&src=chain11")
        elif path == "/downloads/payload.apk":
            self._send_ok()
        elif path == "/ssrf-private":
            self._send_redirect(302, "http://169.254.169.254/latest/meta-data/")
        elif path == "/missing-loc":
            self._send_redirect(302, None)
        elif path == "/bad-scheme":
            self._send_redirect(302, "javascript:alert(1)")
        elif path == "/slow":
            time.sleep(0.8)
            self._send_ok()
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def do_HEAD(self) -> None:
        self._handle_route()

    def do_GET(self) -> None:
        self._handle_route()


class LocalRedirectServer:
    """Context manager for an ephemeral local HTTP redirect test server."""

    def __init__(self) -> None:
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), RedirectMockHandler)
        self.port = int(self.httpd.server_address[1])
        RedirectMockHandler.server_port = self.port
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> "LocalRedirectServer":
        self.thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2.0)


def build_expansion_scenarios(port: int) -> list[dict[str, Any]]:
    base = f"http://127.0.0.1:{port}"
    scenarios: list[dict[str, Any]] = []

    def add_trials(
        name: str,
        path_tpl: str,
        expected_status: str,
        expected_hops: int,
        expected_final_tpl: str | None,
        use_localhost_origin: bool = False,
        trials: int = 10,
    ) -> None:
        origin = f"http://localhost:{port}" if use_localhost_origin else base
        for t in range(trials):
            scenarios.append(
                {
                    "scenario": name,
                    "trial": t,
                    "url": f"{origin}{path_tpl.format(t=t)}",
                    "expected_status": expected_status,
                    "expected_hops": expected_hops,
                    "expected_final_url": (
                        f"{base}{expected_final_tpl.format(t=t)}"
                        if expected_final_tpl is not None
                        else None
                    ),
                }
            )

    add_trials("direct_200", "/direct?t={t}", "direct", 0, "/direct?t={t}")
    add_trials(
        "shortener_1hop_301",
        "/short1?t={t}",
        "expanded",
        1,
        "/landing/phish-login?t={t}&src=short1",
    )
    add_trials(
        "shortener_2hop_302_307",
        "/short2?t={t}",
        "expanded",
        2,
        "/landing/phish-login?t={t}&src=short2",
    )
    add_trials(
        "multi_hop_5hop_chain",
        "/chain4/0?t={t}",
        "expanded",
        5,
        "/landing/phish-login?t={t}&src=chain4",
    )
    add_trials(
        "qsecr_deep_11hop_chain",
        "/chain11/0?t={t}",
        "expanded",
        11,
        "/landing/phish-login?t={t}&src=chain11",
    )
    add_trials(
        "qsecr_direct_file_ext_apk",
        "/downloads/payload.apk?t={t}",
        "direct_file_extension",
        0,
        "/downloads/payload.apk?t={t}",
        trials=5,
    )
    add_trials(
        "head_405_get_fallback",
        "/nohead?t={t}",
        "expanded",
        1,
        "/landing/phish-login?t={t}&src=nohead",
    )
    add_trials(
        "cross_host_domain_shift",
        "/crosshost?t={t}",
        "expanded",
        1,
        "/landing/phish-login?t={t}&src=crosshost",
        use_localhost_origin=True,
    )
    add_trials("redirect_loop", "/loop-a?t={t}", "loop_detected", 2, None)
    add_trials(
        "excessive_hops_gt12", "/deep/0?t={t}", "max_redirects_exceeded", 12, None
    )
    add_trials(
        "ssrf_private_ip_hop", "/ssrf-private?t={t}", "ssrf_blocked", 1, None
    )
    add_trials(
        "unsafe_missing_location",
        "/missing-loc?t={t}",
        "missing_location",
        0,
        None,
        trials=5,
    )
    add_trials(
        "unsafe_js_scheme_redirect",
        "/bad-scheme?t={t}",
        "blocked_redirect_scheme",
        0,
        None,
        trials=5,
    )
    add_trials("slow_timeout", "/slow?t={t}", "timeout", 0, None, trials=5)
    return scenarios


def run_url_expansion_benchmark(port: int) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Experiment 2: Controlled HTTP redirect expansion benchmark."""
    expander = URLExpander(
        timeout=0.35,
        max_redirects=12,
        allow_loopback_ips={"127.0.0.1", "::1"},
        allow_localhost=True,
    )
    prod_expander = URLExpander(timeout=0.35, max_redirects=12)

    scenarios = build_expansion_scenarios(port)
    rows: list[dict[str, Any]] = []

    for item in scenarios:
        res = expander.expand(item["url"])
        status_ok = res.status == item["expected_status"]
        if item["expected_final_url"] is not None:
            outcome_ok = status_ok and (res.final_url == item["expected_final_url"])
        else:
            outcome_ok = status_ok

        rows.append(
            {
                "scenario": item["scenario"],
                "trial": item["trial"],
                "initial_url": item["url"],
                "expected_status": item["expected_status"],
                "actual_status": res.status,
                "status_matched": status_ok,
                "outcome_correct": outcome_ok,
                "expected_hops": item["expected_hops"],
                "actual_hops": res.redirect_count,
                "url_changed": res.url_changed,
                "domain_changed": res.domain_changed,
                "used_get_fallback": res.used_get_fallback,
                "final_url": res.final_url or "",
                "elapsed_ms": res.elapsed_ms,
                "error": res.error or "",
            }
        )

    # Verify default production SSRF guard blocks loopback directly
    for t in range(5):
        url = f"http://127.0.0.1:{port}/short1?t={t}"
        res = prod_expander.expand(url)
        rows.append(
            {
                "scenario": "ssrf_default_loopback_guard",
                "trial": t,
                "initial_url": url,
                "expected_status": "ssrf_blocked",
                "actual_status": res.status,
                "status_matched": res.status == "ssrf_blocked",
                "outcome_correct": res.status == "ssrf_blocked",
                "expected_hops": 0,
                "actual_hops": res.redirect_count,
                "url_changed": res.url_changed,
                "domain_changed": res.domain_changed,
                "used_get_fallback": res.used_get_fallback,
                "final_url": res.final_url or "",
                "elapsed_ms": res.elapsed_ms,
                "error": res.error or "",
            }
        )

    df = pd.DataFrame(rows)
    summary = (
        df.groupby("scenario", sort=False)
        .agg(
            n_trials=("trial", "count"),
            outcome_accuracy=("outcome_correct", "mean"),
            mean_hops=("actual_hops", "mean"),
            get_fallback_rate=("used_get_fallback", "mean"),
            domain_change_rate=("domain_changed", "mean"),
            mean_ms=("elapsed_ms", "mean"),
            p95_ms=("elapsed_ms", lambda s: float(np.percentile(s, 95))),
        )
        .reset_index()
    )
    return df, summary


def run_e2e_qr_expansion_benchmark(
    out_dir: Path,
    port: int,
    seed: int = 42,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Experiment 3: End-to-End QR Image -> Decode -> Normalize -> HTTP Expand."""
    e2e_dir = out_dir / "e2e_qr_samples"
    e2e_dir.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(seed + 100)

    base = f"http://127.0.0.1:{port}"
    lhost = f"http://localhost:{port}"
    url_cases = [
        ("direct", f"{base}/direct?t=0", f"{base}/direct?t=0"),
        ("1hop_301", f"{base}/short1?t=1", f"{base}/landing/phish-login?t=1&src=short1"),
        ("2hop_302_307", f"{base}/short2?t=2", f"{base}/landing/phish-login?t=2&src=short2"),
        ("5hop_chain", f"{base}/chain4/0?t=3", f"{base}/landing/phish-login?t=3&src=chain4"),
        ("11hop_chain", f"{base}/chain11/0?t=4", f"{base}/landing/phish-login?t=4&src=chain11"),
        ("405_get_fallback", f"{base}/nohead?t=5", f"{base}/landing/phish-login?t=5&src=nohead"),
        ("cross_host", f"{lhost}/crosshost?t=6", f"{base}/landing/phish-login?t=6&src=crosshost"),
    ]
    e2e_conditions = ["clean", "low_res", "low_contrast", "rotated_perspective"]

    decoder = QRCodeDecoder(allow_localhost=True)
    expander = URLExpander(
        timeout=0.5,
        max_redirects=12,
        allow_loopback_ips={"127.0.0.1", "::1"},
        allow_localhost=True,
    )

    sample_files: list[dict[str, Any]] = []
    idx = 0
    for cond in e2e_conditions:
        for case_name, encoded_url, expected_final in url_cases:
            idx += 1
            qr_img = apply_distortion(render_base_qr(encoded_url), cond, rng)
            fpath = e2e_dir / f"e2e_{idx:03d}_{cond}_{case_name}.png"
            cv2.imwrite(str(fpath), qr_img)
            sample_files.append(
                {
                    "sample_id": f"e2e_{idx:03d}",
                    "image_path": fpath,
                    "condition": cond,
                    "case_name": case_name,
                    "encoded_url": encoded_url,
                    "expected_final_url": expected_final,
                }
            )

    rows: list[dict[str, Any]] = []
    for pipeline_name, decode_mode, do_expand in [
        ("baseline_opencv_no_expand", "opencv_raw", False),
        ("proposed_multistage_with_expand", "multistage", True),
    ]:
        for s in sample_files:
            t0 = time.perf_counter()
            d_res = decoder.decode_image(s["image_path"], mode=decode_mode)
            if not d_res.decoded_ok or not d_res.normalized_url:
                recovered_url = None
                exp_status = "decode_failed"
                hops = 0
            elif not do_expand:
                recovered_url = d_res.normalized_url
                exp_status = "skipped_expansion"
                hops = 0
            else:
                e_res = expander.expand(d_res.normalized_url)
                recovered_url = e_res.final_url
                exp_status = e_res.status
                hops = e_res.redirect_count

            total_ms = 1000.0 * (time.perf_counter() - t0)
            rows.append(
                {
                    "pipeline": pipeline_name,
                    "sample_id": s["sample_id"],
                    "condition": s["condition"],
                    "case_name": s["case_name"],
                    "decoded_ok": d_res.decoded_ok,
                    "decoder_stage": d_res.decoder_stage,
                    "expansion_status": exp_status,
                    "redirect_hops": hops,
                    "recovered_destination_ok": recovered_url == s["expected_final_url"],
                    "total_ms": total_ms,
                }
            )

    df = pd.DataFrame(rows)
    summary = (
        df.groupby(["pipeline", "condition"], sort=False)
        .agg(
            n_samples=("sample_id", "count"),
            qr_decode_rate=("decoded_ok", "mean"),
            true_destination_recovery_rate=("recovered_destination_ok", "mean"),
            mean_total_ms=("total_ms", "mean"),
        )
        .reset_index()
    )
    overall = (
        df.groupby("pipeline", sort=False)
        .agg(
            n_samples=("sample_id", "count"),
            qr_decode_rate=("decoded_ok", "mean"),
            true_destination_recovery_rate=("recovered_destination_ok", "mean"),
            mean_total_ms=("total_ms", "mean"),
        )
        .reset_index()
    )
    overall.insert(1, "condition", "OVERALL")
    summary = pd.concat([summary, overall], ignore_index=True)
    return df, summary


def make_figures(
    qr_summary: pd.DataFrame,
    e2e_summary: pd.DataFrame,
    out_dir: Path,
) -> list[str]:
    fig_paths: list[str] = []

    # Figure 1: QR Decoding Recovery Rate by Condition
    sub = qr_summary[qr_summary["condition"].isin(DISTORTIONS)].copy()
    pivot = sub.pivot(
        index="condition", columns="mode", values="exact_url_recovery_rate"
    ).loc[DISTORTIONS]

    x = np.arange(len(DISTORTIONS))
    width = 0.36
    fig, ax = plt.subplots(figsize=(9.5, 4.8))
    b1 = ax.bar(
        x - width / 2,
        pivot["opencv_raw"] * 100.0,
        width,
        label="Baseline (cv2.QRCodeDetector raw)",
        color="#7f8c8d",
    )
    b2 = ax.bar(
        x + width / 2,
        pivot["multistage"] * 100.0,
        width,
        label="Proposed (Multi-stage preprocess + pyzbar)",
        color="#1f77b4",
    )
    ax.set_ylabel("Exact URL Recovery Rate (%)")
    ax.set_title("QR Decoding Robustness Across Visual Conditions (n=20/condition)")
    ax.set_xticks(x)
    ax.set_xticklabels(
        [
            "Clean",
            "Low Res\n(76x76)",
            "Gaussian\nBlur",
            "Low\nContrast",
            "Rotated +\nPerspective",
            "Noise +\nOcclusion",
        ]
    )
    ax.set_ylim(0, 122)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="upper center", ncol=2, frameon=True)
    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                h + 1.5,
                f"{h:.0f}%",
                ha="center",
                va="bottom",
                fontsize=8.5,
            )
    fig.tight_layout()
    p1 = out_dir / "fig1_qr_decoding_by_condition.png"
    fig.savefig(p1, dpi=250)
    plt.close(fig)
    fig_paths.append(str(p1))

    # Figure 2: End-to-End True Destination URL Recovery Rate
    e2e_conds = ["clean", "low_res", "low_contrast", "rotated_perspective", "OVERALL"]
    piv2 = e2e_summary.pivot(
        index="condition",
        columns="pipeline",
        values="true_destination_recovery_rate",
    ).loc[e2e_conds]
    x2 = np.arange(len(e2e_conds))
    fig, ax = plt.subplots(figsize=(9.0, 4.6))
    b3 = ax.bar(
        x2 - width / 2,
        piv2["baseline_opencv_no_expand"] * 100.0,
        width,
        label="Baseline (OpenCV raw, no URL expansion)",
        color="#c0392b",
    )
    b4 = ax.bar(
        x2 + width / 2,
        piv2["proposed_multistage_with_expand"] * 100.0,
        width,
        label="Proposed (Multi-stage QR + HTTP Expansion)",
        color="#27ae60",
    )
    ax.set_ylabel("True Destination URL Recovery (%)")
    ax.set_title("End-to-End QR-to-Destination Recovery (Direct + Redirected URLs)")
    ax.set_xticks(x2)
    ax.set_xticklabels(
        ["Clean", "Low Res", "Low Contrast", "Rotated +\nPerspective", "OVERALL"]
    )
    ax.set_ylim(0, 122)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="upper center", ncol=2, frameon=True)
    for bars in (b3, b4):
        for bar in bars:
            h = bar.get_height()
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                h + 1.5,
                f"{h:.1f}%",
                ha="center",
                va="bottom",
                fontsize=8.5,
            )
    fig.tight_layout()
    p2 = out_dir / "fig2_e2e_destination_recovery.png"
    fig.savefig(p2, dpi=250)
    plt.close(fig)
    fig_paths.append(str(p2))

    return fig_paths


def run_all_benchmarks(out_dir: Path, seed: int) -> None:
    started_at = utc_now()
    out_dir.mkdir(parents=True, exist_ok=True)

    qr_df, qr_summary = run_qr_decoding_benchmark(out_dir, seed=seed)
    qr_df.to_csv(out_dir / "qr_decoding_results.csv", index=False)
    qr_summary.to_csv(out_dir / "qr_decoding_summary.csv", index=False)

    with LocalRedirectServer() as srv:
        exp_df, exp_summary = run_url_expansion_benchmark(srv.port)
        e2e_df, e2e_summary = run_e2e_qr_expansion_benchmark(
            out_dir, srv.port, seed=seed
        )

    exp_df.to_csv(out_dir / "url_expansion_results.csv", index=False)
    exp_summary.to_csv(out_dir / "url_expansion_summary.csv", index=False)
    e2e_df.to_csv(out_dir / "e2e_qr_expansion_results.csv", index=False)
    e2e_summary.to_csv(out_dir / "e2e_qr_expansion_summary.csv", index=False)

    figures = make_figures(qr_summary, e2e_summary, out_dir)

    stage_counts = (
        qr_df[(qr_df["mode"] == "multistage") & (qr_df["expected_is_http"])][
            "decoder_stage"
        ]
        .value_counts()
        .to_dict()
    )

    report = {
        "started_at_utc": started_at,
        "completed_at_utc": utc_now(),
        "seed": seed,
        "python": sys.version,
        "platform": platform.platform(),
        "qr_decoding_stage_counts_multistage": {
            str(k): int(v) for k, v in stage_counts.items()
        },
        "qr_decoding_summary": qr_summary.to_dict(orient="records"),
        "url_expansion_summary": exp_summary.to_dict(orient="records"),
        "e2e_summary": e2e_summary.to_dict(orient="records"),
        "figures": figures,
    }
    report_path = out_dir / "experiment_report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    success = {
        "status": "SUCCESS",
        "completed_at_utc": utc_now(),
        "report_sha256": hashlib.sha256(report_path.read_bytes()).hexdigest(),
    }
    (out_dir / "_SUCCESS.json").write_text(
        json.dumps(success, indent=2), encoding="utf-8"
    )

    print("=== EXPERIMENT 1: QR DECODING SUMMARY ===")
    print(qr_summary.to_string(index=False))
    print("\n=== MULTISTAGE DECODER STAGE BREAKDOWN (120 URL IMAGES) ===")
    print(json.dumps(report["qr_decoding_stage_counts_multistage"], indent=2))
    print("\n=== EXPERIMENT 2: HTTP URL EXPANSION SUMMARY ===")
    print(exp_summary.to_string(index=False))
    print("\n=== EXPERIMENT 3: END-TO-END QR -> DESTINATION RECOVERY ===")
    print(e2e_summary.to_string(index=False))


def inspect_single(
    image_path: Path | None,
    url: str | None,
    timeout: float,
    max_redirects: int,
) -> None:
    decoder = QRCodeDecoder(allow_localhost=False)
    expander = URLExpander(timeout=timeout, max_redirects=max_redirects)

    if image_path is not None:
        d_res = decoder.decode_image(image_path, mode="multistage")
        out: dict[str, Any] = {"qr_decode": d_res.to_dict()}
        if d_res.decoded_ok and d_res.is_http_url and d_res.normalized_url:
            out["url_expansion"] = expander.expand(d_res.normalized_url).to_dict()
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return

    if url is not None:
        e_res = expander.expand(url)
        print(json.dumps({"url_expansion": e_res.to_dict()}, indent=2, ensure_ascii=False))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="QR Decoding & HTTP URL Expansion Evaluation Suite"
    )
    parser.add_argument(
        "--run-benchmark",
        action="store_true",
        help="Run controlled QR decoding, HTTP URL expansion, and E2E benchmarks.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("artifacts/qr_expansion_eval"),
        help="Output directory for CSV, JSON, sample QR images, and plots.",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--inspect-image", type=Path, default=None)
    parser.add_argument("--inspect-url", type=str, default=None)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--max-redirects", type=int, default=12)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.inspect_image is not None or args.inspect_url is not None:
        inspect_single(
            args.inspect_image, args.inspect_url, args.timeout, args.max_redirects
        )
        return

    run_all_benchmarks(args.out_dir, seed=args.seed)


if __name__ == "__main__":
    main()
