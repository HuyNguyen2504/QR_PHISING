#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Full-corpus static audit & live HTTP URL Expansion benchmark on malicious_phish.csv.

1. Static Census (all 651,191 rows):
   - Label distribution, valid/normalized HTTP(S) URLs, unique URLs.
   - Prevalence of URL shorteners, IP-hosted URLs, and QsecR direct
     executable/multimedia file extensions across all 4 classes.
2. Live HTTP URL Expansion (URLExpander with SSRF guard ON, HEAD + bounded GET):
   - Track A: All unique normalized URL shorteners found in malicious_phish.csv.
   - Track B: Stratified random sample (n per class across benign, phishing,
     defacement, malware; random_state=42) of non-shortener URLs.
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
from urllib.parse import urlsplit

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from qr_decoder import classify_and_normalize_payload
from url_expander import (
    DIRECT_FILE_EXTENSIONS,
    KNOWN_SHORTENER_DOMAINS,
    URLExpander,
    get_url_file_extension,
    is_ip_host_url,
)

EXTENDED_SHORTENER_HOSTS = KNOWN_SHORTENER_DOMAINS | {
    "j.mp",
    "adf.ly",
    "x.co",
    "tr.im",
    "clck.ru",
    "vk.cc",
    "sh.st",
    "bit.do",
    "mcaf.ee",
    "su.pr",
    "ift.tt",
    "wp.me",
}

SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def fast_host_and_ext(raw_url: Any) -> tuple[str, str]:
    s = str(raw_url).strip()
    if not s or s.lower() in {"nan", "none", "null"}:
        return "", ""
    if s.startswith("//"):
        s = "http:" + s
    elif not SCHEME_RE.match(s):
        s = "http://" + s
    try:
        parts = urlsplit(s)
        host = (parts.hostname or "").lower()
        path = (parts.path or "").rstrip("/").lower()
        ext = ""
        if "." in path:
            seg = path.rsplit("/", 1)[-1]
            if "." in seg:
                cand = "." + seg.rsplit(".", 1)[-1]
                if cand in DIRECT_FILE_EXTENSIONS:
                    ext = cand
        return host, ext
    except Exception:
        return "", ""


def run_static_census(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Compute full 651,191-row statistics on shorteners, IP hosts, and file exts."""
    hosts: list[str] = []
    exts: list[str] = []
    is_ip_list: list[bool] = []
    for u in df["url"].tolist():
        h, e = fast_host_and_ext(u)
        hosts.append(h)
        exts.append(e)
        is_ip_list.append(is_ip_host_url(f"http://{h}") if h else False)

    work = df[["url", "type"]].copy()
    work["host"] = hosts
    work["file_ext"] = exts
    work["has_direct_file_ext"] = work["file_ext"] != ""
    work["is_shortener"] = work["host"].isin(EXTENDED_SHORTENER_HOSTS)
    work["is_ip_host"] = is_ip_list

    census_by_class = (
        work.groupby("type", sort=False)
        .agg(
            total_rows=("url", "count"),
            unique_raw_urls=("url", "nunique"),
            shortener_rows=("is_shortener", "sum"),
            ip_host_rows=("is_ip_host", "sum"),
            direct_file_ext_rows=("has_direct_file_ext", "sum"),
        )
        .reset_index()
    )
    census_by_class["shortener_pct"] = (
        100.0 * census_by_class["shortener_rows"] / census_by_class["total_rows"]
    )
    census_by_class["ip_host_pct"] = (
        100.0 * census_by_class["ip_host_rows"] / census_by_class["total_rows"]
    )
    census_by_class["direct_file_ext_pct"] = (
        100.0 * census_by_class["direct_file_ext_rows"] / census_by_class["total_rows"]
    )

    short_df = work[work["is_shortener"]].copy()
    short_dist = (
        pd.crosstab(short_df["host"], short_df["type"], margins=True)
        .reset_index()
        .sort_values("All", ascending=False)
    )
    return work, census_by_class, short_dist


def normalize_candidates(df_subset: pd.DataFrame) -> pd.DataFrame:
    rows: list[dict[str, Any]] = []
    for rec in df_subset.to_dict(orient="records"):
        _, ok, norm_url, err = classify_and_normalize_payload(
            str(rec["url"]), allow_localhost=False
        )
        if ok and norm_url:
            rows.append(
                {
                    "raw_url": str(rec["url"]),
                    "normalized_url": norm_url,
                    "label": str(rec["type"]),
                    "host": str(rec["host"]),
                    "file_ext": str(rec["file_ext"]),
                }
            )
    out = pd.DataFrame(rows)
    if not out.empty:
        out = out.drop_duplicates(subset=["label", "normalized_url"]).reset_index(
            drop=True
        )
    return out


def expand_batch(
    candidates_df: pd.DataFrame,
    timeout: float,
    max_redirects: int,
    max_workers: int,
) -> pd.DataFrame:
    def run_one(rec: dict[str, Any]) -> dict[str, Any]:
        expander = URLExpander(
            timeout=timeout,
            max_redirects=max_redirects,
            allow_loopback_ips=None,
            allow_localhost=False,
            skip_direct_file_extensions=True,
        )
        res = expander.expand(rec["normalized_url"])
        final_http_status = (
            res.redirect_chain[-1].status_code if res.redirect_chain else None
        )
        return {
            "label": rec["label"],
            "initial_url": rec["normalized_url"],
            "initial_domain": res.initial_domain,
            "initial_host": rec["host"],
            "file_extension": res.file_extension,
            "is_ip_host": res.is_ip_host,
            "expansion_status": res.status,
            "final_http_status": final_http_status if final_http_status is not None else "",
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

    records = candidates_df.to_dict(orient="records")
    results: list[dict[str, Any]] = []
    total = len(records)
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = [pool.submit(run_one, r) for r in records]
        for idx, fut in enumerate(as_completed(futs), 1):
            results.append(fut.result())
            if idx % 100 == 0 or idx == total:
                print(f"  expanded {idx}/{total} URLs...", flush=True)

    return (
        pd.DataFrame(results)
        .sort_values(["label", "expansion_status", "initial_url"])
        .reset_index(drop=True)
    )


def summarize_expansion(df: pd.DataFrame) -> pd.DataFrame:
    return (
        df.groupby(["label", "expansion_status"], sort=True)
        .agg(
            count=("initial_url", "count"),
            mean_hops=("redirect_count", "mean"),
            max_hops=("redirect_count", "max"),
            url_changed_count=("url_changed", "sum"),
            domain_changed_count=("domain_changed", "sum"),
            get_fallback_count=("used_get_fallback", "sum"),
            meta_refresh_count=("meta_refresh_detected", "sum"),
            mean_ms=("elapsed_ms", "mean"),
            p95_ms=("elapsed_ms", lambda s: float(np.percentile(s, 95))),
        )
        .reset_index()
    )


def make_figures(
    track_a: pd.DataFrame,
    track_b: pd.DataFrame,
    out_dir: Path,
) -> list[str]:
    figs: list[str] = []

    if not track_a.empty:
        piv = (
            track_a.groupby(["label", "expansion_status"])
            .size()
            .unstack(fill_value=0)
        )
        ax = piv.plot(kind="bar", stacked=True, figsize=(8.8, 4.8), colormap="tab10")
        ax.set_ylabel("Number of Unique Shortened URLs")
        ax.set_xlabel("Dataset Class")
        ax.set_title(
            f"Track A: Live URL Expansion on All Unique Shorteners in malicious_phish.csv (N={len(track_a)})"
        )
        ax.tick_params(axis="x", rotation=0)
        ax.grid(axis="y", linestyle="--", alpha=0.35)
        ax.legend(title="Expansion Status", bbox_to_anchor=(1.02, 1), loc="upper left")
        plt.tight_layout()
        p1 = out_dir / "fig1_shorteners_expansion_outcomes.png"
        plt.savefig(p1, dpi=250)
        plt.close()
        figs.append(str(p1))

    if not track_b.empty:
        order = ["benign", "phishing", "defacement", "malware"]
        piv2 = (
            track_b.groupby(["label", "expansion_status"])
            .size()
            .unstack(fill_value=0)
        )
        piv2 = piv2.reindex([c for c in order if c in piv2.index])
        ax2 = piv2.plot(kind="bar", stacked=True, figsize=(9.4, 4.8), colormap="tab10")
        ax2.set_ylabel("Number of Sampled URLs")
        ax2.set_xlabel("Dataset Class")
        ax2.set_title(
            f"Track B: Live URL Expansion on Stratified General Sample (N={len(track_b)})"
        )
        ax2.tick_params(axis="x", rotation=0)
        ax2.grid(axis="y", linestyle="--", alpha=0.35)
        ax2.legend(title="Expansion Status", bbox_to_anchor=(1.02, 1), loc="upper left")
        plt.tight_layout()
        p2 = out_dir / "fig2_general_stratified_outcomes.png"
        plt.savefig(p2, dpi=250)
        plt.close()
        figs.append(str(p2))

    return figs


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Static audit & live URL Expansion benchmark on malicious_phish.csv."
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=Path("malicious_phish.csv/malicious_phish.csv"),
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("artifacts/malicious_phish_expansion"),
    )
    parser.add_argument("--sample-per-class", type=int, default=50)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--timeout", type=float, default=2.5)
    parser.add_argument("--max-redirects", type=int, default=12)
    parser.add_argument("--max-workers", type=int, default=40)
    args = parser.parse_args()

    started = utc_now()
    args.out_dir.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(args.input, usecols=["url", "type"], low_memory=False)
    work, census_by_class, short_dist = run_static_census(df)
    census_by_class.to_csv(args.out_dir / "census_summary_by_class.csv", index=False)
    short_dist.to_csv(args.out_dir / "shortener_distribution_by_domain.csv", index=False)

    # Track A: ALL unique valid shorteners across the 651,191 rows
    short_raw = work[work["is_shortener"]].copy()
    track_a_candidates = normalize_candidates(short_raw)

    # Track B: Stratified random sample of non-shortener URLs across all 4 classes
    non_short = work[~work["is_shortener"]].copy()
    sampled_parts: list[pd.DataFrame] = []
    for cls in ("benign", "phishing", "defacement", "malware"):
        cls_df = non_short[non_short["type"] == cls]
        cls_norm = normalize_candidates(
            cls_df.sample(
                n=min(args.sample_per_class * 2, len(cls_df)),
                random_state=args.seed,
            )
        )
        sampled_parts.append(cls_norm.head(args.sample_per_class))
    track_b_candidates = pd.concat(sampled_parts, ignore_index=True)

    t0 = time.perf_counter()
    track_a_res = expand_batch(
        track_a_candidates,
        timeout=args.timeout,
        max_redirects=args.max_redirects,
        max_workers=args.max_workers,
    )
    track_a_sum = summarize_expansion(track_a_res)

    track_b_res = expand_batch(
        track_b_candidates,
        timeout=args.timeout,
        max_redirects=args.max_redirects,
        max_workers=args.max_workers,
    )
    track_b_sum = summarize_expansion(track_b_res)
    exp_elapsed_sec = time.perf_counter() - t0

    track_a_res.to_csv(
        args.out_dir / "track_a_shorteners_expansion_results.csv", index=False
    )
    track_a_sum.to_csv(
        args.out_dir / "track_a_shorteners_summary.csv", index=False
    )
    track_b_res.to_csv(
        args.out_dir / "track_b_general_stratified_results.csv", index=False
    )
    track_b_sum.to_csv(
        args.out_dir / "track_b_general_summary.csv", index=False
    )

    figs = make_figures(track_a_res, track_b_res, args.out_dir)

    report = {
        "started_at_utc": started,
        "completed_at_utc": utc_now(),
        "input_csv": str(args.input),
        "total_rows": int(len(df)),
        "seed": args.seed,
        "live_expansion_wall_sec": round(exp_elapsed_sec, 2),
        "track_a_unique_shorteners_tested": int(len(track_a_res)),
        "track_a_expanded_count": int((track_a_res["expansion_status"] == "expanded").sum()),
        "track_a_domain_changed_count": int(track_a_res["domain_changed"].sum()),
        "track_b_general_tested": int(len(track_b_res)),
        "track_b_expanded_count": int((track_b_res["expansion_status"] == "expanded").sum()),
        "track_b_domain_changed_count": int(track_b_res["domain_changed"].sum()),
        "track_b_direct_file_ext_count": int(
            (track_b_res["expansion_status"] == "direct_file_extension").sum()
        ),
        "figures": figs,
    }
    report_path = args.out_dir / "malicious_phish_expansion_report.json"
    report_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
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

    print("=== 1. FULL CORPUS STATIC CENSUS (651,191 ROWS) ===")
    print(census_by_class.to_string(index=False))
    print("\n=== 2. URL SHORTENERS IN malicious_phish.csv ===")
    print(short_dist.to_string(index=False))
    print(f"\n=== 3. TRACK A: LIVE EXPANSION ON ALL UNIQUE SHORTENERS (N={len(track_a_res)}) ===")
    print(track_a_sum.to_string(index=False))
    print(f"\n=== 4. TRACK B: LIVE EXPANSION ON GENERAL SAMPLE (N={len(track_b_res)}) ===")
    print(track_b_sum.to_string(index=False))
    print(f"\nLive expansion wall time: {exp_elapsed_sec:.2f}s")


if __name__ == "__main__":
    main()
