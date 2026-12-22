#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Analyze and run QR Decoding + HTTP URL Expansion on the Kaggle
Multi-version Benign & Malicious QR Codes Dataset (700 images, versions 2-40).

Key capabilities:
1. Audits dataset structure and raw QR payload quality (detecting pandas
   Series formatting artifacts embedded during dataset generation, duplicate
   URLs across QR versions, shorteners, IP hosts, schemes).
2. Evaluates QR Decoding across all 700 images comparing:
   - Baseline: cv2.QRCodeDetector raw (10_quishing_pipeline_hardened.py)
   - Proposed: Multi-stage QRCodeDecoder (qr_decoder.py)
3. Runs controlled HTTP URL Expansion (URLExpander with SSRF guard ON,
   HEAD + bounded GET Range fallback, no JS execution) on the unique cleaned
   URLs decoded from the dataset.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import cv2
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from qr_decoder import QRCodeDecoder, classify_and_normalize_payload
from url_expander import URLExpander, extract_registered_domain, is_ip_host_url, is_shortener_domain

PANDAS_SERIES_RE = re.compile(
    r"^\s*(\d+)\s+(.+?)\s*\nName:\s*url,\s*dtype:\s*object\s*$",
    re.DOTALL,
)

VERSION_ORDER = [2, 6, 7, 10, 20, 30, 40]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def clean_kaggle_payload(raw_payload: str | None) -> tuple[str | None, bool, str | None]:
    """Strip pandas Series serialization wrapper if present in Kaggle QR payload."""
    if raw_payload is None:
        return None, False, None
    m = PANDAS_SERIES_RE.match(raw_payload)
    if m:
        row_idx = m.group(1)
        extracted = m.group(2).strip()
        return extracted, True, row_idx
    return raw_payload.strip(), False, None


def collect_dataset_files(data_root: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for p in sorted(data_root.rglob("*.png")):
        parts = p.relative_to(data_root).parts
        # Expected: version_X / benign|malicious / filename.png
        ver_str = next((x for x in parts if x.startswith("version_")), "version_0")
        ver_num = int(ver_str.split("_")[1]) if "_" in ver_str else 0
        label = "malicious" if "malicious" in parts else "benign"
        records.append(
            {
                "image_path": p,
                "rel_path": str(p.relative_to(data_root)),
                "qr_version": ver_num,
                "label": label,
            }
        )
    return records


def run_qr_decode_audit(
    files: list[dict[str, Any]],
) -> tuple[pd.DataFrame, pd.DataFrame]:
    decoder = QRCodeDecoder(allow_localhost=False)
    rows: list[dict[str, Any]] = []

    for mode in ("opencv_raw", "multistage"):
        for item in files:
            p = item["image_path"]
            img_info = cv2.imread(str(p), cv2.IMREAD_GRAYSCALE)
            h, w = img_info.shape[:2] if img_info is not None else (0, 0)

            res = decoder.decode_image(p, mode=mode)
            cleaned_url, had_pandas_wrapper, pandas_row_id = clean_kaggle_payload(
                res.raw_payload
            )
            if cleaned_url:
                _, clean_is_http, clean_norm_url, clean_err = (
                    classify_and_normalize_payload(cleaned_url, allow_localhost=False)
                )
            else:
                clean_is_http, clean_norm_url, clean_err = False, None, res.error

            reg_dom = extract_registered_domain(clean_norm_url) if clean_norm_url else ""
            rows.append(
                {
                    "mode": mode,
                    "rel_path": item["rel_path"],
                    "qr_version": item["qr_version"],
                    "label": item["label"],
                    "width": int(w),
                    "height": int(h),
                    "decoded_ok": res.decoded_ok,
                    "decoder_stage": res.decoder_stage,
                    "raw_strict_http_ok": res.is_http_url,
                    "had_pandas_wrapper": had_pandas_wrapper,
                    "pandas_row_id": pandas_row_id or "",
                    "cleaned_is_http": clean_is_http,
                    "cleaned_url": cleaned_url or "",
                    "normalized_url": clean_norm_url or "",
                    "registered_domain": reg_dom,
                    "is_shortener": is_shortener_domain(reg_dom) if reg_dom else False,
                    "is_ip_host": is_ip_host_url(clean_norm_url) if clean_norm_url else False,
                    "elapsed_ms": res.elapsed_ms,
                    "raw_error": res.error or "",
                    "clean_error": clean_err or "",
                }
            )

    df = pd.DataFrame(rows)
    summary = (
        df.groupby(["mode", "qr_version"], sort=True)
        .agg(
            n_images=("rel_path", "count"),
            decode_rate=("decoded_ok", "mean"),
            raw_strict_http_rate=("raw_strict_http_ok", "mean"),
            cleaned_http_rate=("cleaned_is_http", "mean"),
            mean_ms=("elapsed_ms", "mean"),
            p95_ms=("elapsed_ms", lambda s: float(np.percentile(s, 95))),
        )
        .reset_index()
    )
    overall = (
        df.groupby("mode", sort=False)
        .agg(
            n_images=("rel_path", "count"),
            decode_rate=("decoded_ok", "mean"),
            raw_strict_http_rate=("raw_strict_http_ok", "mean"),
            cleaned_http_rate=("cleaned_is_http", "mean"),
            mean_ms=("elapsed_ms", "mean"),
            p95_ms=("elapsed_ms", lambda s: float(np.percentile(s, 95))),
        )
        .reset_index()
    )
    overall.insert(1, "qr_version", "ALL")
    summary = pd.concat([summary, overall], ignore_index=True)
    return df, summary


def run_live_url_expansion(
    unique_urls_df: pd.DataFrame,
    timeout: float = 4.0,
    max_redirects: int = 12,
    max_workers: int = 10,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Expand unique cleaned URLs over live HTTP(S) with SSRF guard ON."""
    def expand_one(rec: dict[str, Any]) -> dict[str, Any]:
        expander = URLExpander(
            timeout=timeout,
            max_redirects=max_redirects,
            allow_loopback_ips=None,
            allow_localhost=False,
            skip_direct_file_extensions=True,
        )
        res = expander.expand(rec["normalized_url"])
        return {
            "label": rec["label"],
            "pandas_row_id": rec["pandas_row_id"],
            "initial_url": rec["normalized_url"],
            "initial_domain": res.initial_domain,
            "is_shortener": is_shortener_domain(res.initial_domain),
            "is_ip_host": res.is_ip_host,
            "file_extension": res.file_extension,
            "expansion_status": res.status,
            "redirect_count": res.redirect_count,
            "final_url": res.final_url or "",
            "final_domain": res.final_domain,
            "url_changed": res.url_changed,
            "domain_changed": res.domain_changed,
            "used_get_fallback": res.used_get_fallback,
            "meta_refresh_detected": res.meta_refresh_detected,
            "meta_refresh_target": res.meta_refresh_target or "",
            "elapsed_ms": res.elapsed_ms,
            "error": res.error or "",
            "redirect_chain_json": json.dumps(
                [
                    {
                        "hop": h.hop,
                        "status": h.status_code,
                        "method": h.method,
                        "url": h.url,
                    }
                    for h in res.redirect_chain
                ],
                ensure_ascii=False,
            ),
        }

    records = unique_urls_df.to_dict(orient="records")
    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(expand_one, r) for r in records]
        for fut in as_completed(futures):
            results.append(fut.result())

    exp_df = pd.DataFrame(results).sort_values(["label", "initial_url"]).reset_index(drop=True)
    summary = (
        exp_df.groupby(["label", "expansion_status"], sort=True)
        .agg(
            count=("initial_url", "count"),
            mean_hops=("redirect_count", "mean"),
            max_hops=("redirect_count", "max"),
            url_changed_count=("url_changed", "sum"),
            domain_changed_count=("domain_changed", "sum"),
            get_fallback_count=("used_get_fallback", "sum"),
            mean_ms=("elapsed_ms", "mean"),
        )
        .reset_index()
    )
    return exp_df, summary


def make_figures(
    qr_summary: pd.DataFrame,
    exp_df: pd.DataFrame | None,
    out_dir: Path,
) -> list[str]:
    figs: list[str] = []

    sub = qr_summary[
        qr_summary["qr_version"].astype(str).isin([str(v) for v in VERSION_ORDER])
    ].copy()
    sub["qr_version"] = sub["qr_version"].astype(int)
    piv = sub.pivot(index="qr_version", columns="mode", values="decode_rate").loc[VERSION_ORDER]

    x = np.arange(len(VERSION_ORDER))
    w = 0.36
    fig, ax = plt.subplots(figsize=(9.5, 4.7))
    b1 = ax.bar(
        x - w / 2,
        piv["opencv_raw"] * 100.0,
        w,
        label="Baseline (cv2.QRCodeDetector raw)",
        color="#c0392b",
    )
    b2 = ax.bar(
        x + w / 2,
        piv["multistage"] * 100.0,
        w,
        label="Proposed (Multi-stage QRCodeDecoder)",
        color="#1f77b4",
    )
    ax.set_ylabel("QR Decode Success Rate (%)")
    ax.set_xlabel("QR Code Version (100 images/version: 50 benign + 50 malicious)")
    ax.set_title("Kaggle Multi-Version QR Dataset: Decode Rate by QR Version (N=700)")
    ax.set_xticks(x)
    ax.set_xticklabels([f"v{v}" for v in VERSION_ORDER])
    ax.set_ylim(0, 120)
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
    p1 = out_dir / "fig_kaggle_qr_decode_by_version.png"
    fig.savefig(p1, dpi=250)
    plt.close(fig)
    figs.append(str(p1))

    if exp_df is not None and not exp_df.empty:
        piv2 = (
            exp_df.groupby(["label", "expansion_status"])
            .size()
            .unstack(fill_value=0)
        )
        ax = piv2.plot(kind="bar", stacked=True, figsize=(8.5, 4.6), colormap="tab20")
        ax.set_ylabel("Number of Unique URLs (n=50 per class)")
        ax.set_xlabel("Dataset Class")
        ax.set_title("Live HTTP URL Expansion Outcomes on Unique Kaggle QR URLs")
        ax.tick_params(axis="x", rotation=0)
        ax.grid(axis="y", linestyle="--", alpha=0.35)
        ax.legend(title="Expansion Status", bbox_to_anchor=(1.02, 1), loc="upper left")
        plt.tight_layout()
        p2 = out_dir / "fig_kaggle_url_expansion_outcomes.png"
        plt.savefig(p2, dpi=250)
        plt.close()
        figs.append(str(p2))

    return figs


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Analyze and run QR decoding + URL expansion on Kaggle Multi-version QR dataset."
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=Path("datasets/Multi-version_QR_codes_dataset"),
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("artifacts/kaggle_multiversion_eval"),
    )
    parser.add_argument(
        "--run-live-expand",
        action="store_true",
        help="Perform live HTTP URL expansion on unique decoded URLs.",
    )
    parser.add_argument(
        "--reuse-decoded",
        action="store_true",
        help="Reuse existing kaggle_qr_decode_results.csv instead of re-decoding 700 images.",
    )
    parser.add_argument("--timeout", type=float, default=4.0)
    parser.add_argument("--max-redirects", type=int, default=12)
    parser.add_argument("--max-workers", type=int, default=10)
    args = parser.parse_args()

    started = utc_now()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    files = collect_dataset_files(args.data_dir)
    if not files:
        raise FileNotFoundError(f"No PNG files found under {args.data_dir}")

    cached_csv = args.out_dir / "kaggle_qr_decode_results.csv"
    cached_sum = args.out_dir / "kaggle_qr_decode_summary.csv"
    if args.reuse_decoded and cached_csv.exists() and cached_sum.exists():
        qr_df = pd.read_csv(cached_csv)
        qr_summary = pd.read_csv(cached_sum)
    else:
        qr_df, qr_summary = run_qr_decode_audit(files)
        qr_df.to_csv(cached_csv, index=False)
        qr_summary.to_csv(cached_sum, index=False)

    ms_df = qr_df[qr_df["mode"] == "multistage"].copy()
    ms_df["is_truncated_ellipsis"] = ms_df["cleaned_url"].astype(str).str.endswith("...")
    stage_counts = ms_df["decoder_stage"].value_counts().to_dict()
    valid_ms = ms_df[ms_df["cleaned_is_http"]].copy()
    unique_urls = (
        valid_ms.drop_duplicates(subset=["label", "normalized_url"])
        [
            [
                "label",
                "pandas_row_id",
                "normalized_url",
                "registered_domain",
                "is_shortener",
                "is_ip_host",
                "is_truncated_ellipsis",
            ]
        ]
        .sort_values(["label", "normalized_url"])
        .reset_index(drop=True)
    )
    unique_urls.to_csv(args.out_dir / "kaggle_unique_decoded_urls.csv", index=False)

    exp_df: pd.DataFrame | None = None
    exp_summary: pd.DataFrame | None = None
    if args.run_live_expand and not unique_urls.empty:
        exp_df, exp_summary = run_live_url_expansion(
            unique_urls,
            timeout=args.timeout,
            max_redirects=args.max_redirects,
            max_workers=args.max_workers,
        )
        exp_df = exp_df.merge(
            unique_urls[["label", "normalized_url", "is_truncated_ellipsis"]],
            left_on=["label", "initial_url"],
            right_on=["label", "normalized_url"],
            how="left",
        ).drop(columns=["normalized_url"])
        exp_df.to_csv(args.out_dir / "kaggle_url_expansion_results.csv", index=False)
        exp_summary.to_csv(args.out_dir / "kaggle_url_expansion_summary.csv", index=False)

    figs = make_figures(qr_summary, exp_df, args.out_dir)

    report = {
        "started_at_utc": started,
        "completed_at_utc": utc_now(),
        "total_images": len(files),
        "multistage_decoded_count": int(ms_df["decoded_ok"].sum()),
        "pandas_wrapper_count_in_multistage": int(ms_df["had_pandas_wrapper"].sum()),
        "truncated_ellipsis_images_count": int(ms_df["is_truncated_ellipsis"].sum()),
        "raw_strict_http_ok_count": int(ms_df["raw_strict_http_ok"].sum()),
        "cleaned_http_ok_count": int(ms_df["cleaned_is_http"].sum()),
        "unique_cleaned_urls_total": int(len(unique_urls)),
        "unique_non_truncated_urls": int((~unique_urls["is_truncated_ellipsis"]).sum()),
        "unique_truncated_urls": int(unique_urls["is_truncated_ellipsis"].sum()),
        "unique_urls_by_label": {
            str(k): int(v) for k, v in unique_urls["label"].value_counts().to_dict().items()
        },
        "known_shorteners_in_unique_urls": int(unique_urls["is_shortener"].sum()),
        "ip_host_urls_in_unique_urls": int(unique_urls["is_ip_host"].sum()),
        "stage_breakdown_multistage": {str(k): int(v) for k, v in stage_counts.items()},
        "figures": figs,
    }
    report_path = args.out_dir / "kaggle_eval_report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    (args.out_dir / "_SUCCESS.json").write_text(
        json.dumps(
            {
                "status": "SUCCESS",
                "completed_at_utc": utc_now(),
                "report_sha256": hashlib.sha256(report_path.read_bytes()).hexdigest(),
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    print("=== KAGGLE QR DECODE SUMMARY (N=700) ===")
    print(qr_summary.to_string(index=False))
    print("\n=== MULTISTAGE DECODER STAGE BREAKDOWN ===")
    print(json.dumps(report["stage_breakdown_multistage"], indent=2))
    print("\n=== DATASET QUALITY AUDIT ===")
    print(json.dumps({
        k: report[k]
        for k in [
            "total_images",
            "multistage_decoded_count",
            "pandas_wrapper_count_in_multistage",
            "truncated_ellipsis_images_count",
            "raw_strict_http_ok_count",
            "cleaned_http_ok_count",
            "unique_cleaned_urls_total",
            "unique_non_truncated_urls",
            "unique_truncated_urls",
            "unique_urls_by_label",
            "known_shorteners_in_unique_urls",
            "ip_host_urls_in_unique_urls",
        ]
    }, indent=2))
    if exp_summary is not None:
        print("\n=== LIVE HTTP URL EXPANSION SUMMARY ===")
        print(exp_summary.to_string(index=False))


if __name__ == "__main__":
    main()

