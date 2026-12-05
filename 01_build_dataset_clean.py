#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build an auditable benign/phishing URL dataset.

This preprocessing script intentionally does NOT create random train/validation/test
splits. Domain-aware splitting is performed later by a separate audited script.

All outputs are written directly to the requested Google Drive directory. A run is
considered complete only when artifact_manifest.json and _SUCCESS.json exist.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import platform
import re
import shlex
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from typing import Optional, Tuple
from urllib.parse import SplitResult, quote, urlsplit, urlunsplit

import idna
import pandas as pd

DEFAULT_INPUT = Path("malicious_phish.csv")
DEFAULT_OUT = Path("processed")
KEEP_LABELS = {"benign", "phishing"}
LABEL_MAP = {"benign": 0, "phishing": 1}
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
VALID_DOMAIN_LABEL_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)


@dataclass(frozen=True)
class Config:
    input_file: str
    output_dir: str
    benign_sample_size: int
    random_state: int
    conflict_policy: str = "drop_all_conflicting_canonical_urls"
    allowed_schemes: tuple[str, ...] = ("http", "https")
    random_split_created: bool = False


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--benign-sample-size", type=int, default=100_000)
    parser.add_argument("--random-state", type=int, default=42)
    return parser.parse_args()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file_obj:
        for chunk in iter(lambda: file_obj.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def stable_sample_id(canonical_url: str) -> str:
    return hashlib.sha256(canonical_url.encode("utf-8")).hexdigest()


def package_version(name: str) -> Optional[str]:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None


def ensure_clean_output_dir(output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    contents = sorted(output_dir.iterdir())
    if contents:
        preview = "\n".join(f"- {item.name}" for item in contents[:30])
        raise RuntimeError(
            "Output directory is not empty. Refusing to overwrite artifacts:\n"
            f"{output_dir}\n{preview}"
        )


def _canonical_host(host: str) -> Tuple[Optional[str], Optional[str]]:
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
    if len(labels) < 2:
        return None, "hostname_without_public_suffix_shape"

    if any(not VALID_DOMAIN_LABEL_RE.fullmatch(label) for label in labels):
        return None, "invalid_hostname_label"

    return ascii_host, None


def normalize_and_validate(
    raw: object,
) -> Tuple[Optional[str], Optional[str]]:
    if pd.isna(raw):
        return None, "null_url"

    text = str(raw).strip()
    if not text or text.lower() in {"nan", "none", "null"}:
        return None, "empty_url"

    if CONTROL_RE.search(text):
        return None, "raw_control_character"

    if "\\" in text or any(ch in text for ch in ['"', "<", ">"]):
        return None, "illegal_raw_character"

    if text.startswith("//"):
        text = "http:" + text
    elif not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", text):
        text = "http://" + text

    try:
        parts = urlsplit(text)
    except Exception:
        return None, "urlsplit_error"

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        return None, "unsupported_scheme"

    if not parts.netloc or parts.hostname is None:
        return None, "missing_netloc_or_hostname"

    host, error = _canonical_host(parts.hostname)
    if error:
        return None, error
    assert host is not None

    try:
        port = parts.port
    except ValueError:
        return None, "invalid_port"

    # Preserve userinfo, path, query, and fragment case. Canonicalize host/scheme.
    userinfo = ""
    if "@" in parts.netloc:
        userinfo = parts.netloc.rsplit("@", 1)[0] + "@"

    host_for_netloc = f"[{host}]" if ":" in host else host
    netloc = (
        userinfo
        + host_for_netloc
        + (f":{port}" if port is not None else "")
    )

    path = quote(
        parts.path or "",
        safe="/%:@!$&'()*+,;=-._~%",
    )
    query = quote(
        parts.query or "",
        safe="/?@!$&'()*+,;=:-._~%",
    )
    fragment = quote(
        parts.fragment or "",
        safe="/?@!$&'()*+,;=:-._~%",
    )

    normalized = urlunsplit(
        SplitResult(scheme, netloc, path, query, fragment)
    )
    return normalized, None


def write_csv(df: pd.DataFrame, path: Path) -> None:
    df.to_csv(path, index=False)


def main() -> None:
    args = parse_args()
    started_at = utc_now()

    input_file = args.input.expanduser().resolve()
    output_dir = args.out_dir.expanduser().resolve()
    script_file = Path(__file__).resolve()

    if not input_file.is_file():
        raise FileNotFoundError(f"Input CSV not found: {input_file}")

    if args.benign_sample_size <= 0:
        raise ValueError("--benign-sample-size must be positive")

    ensure_clean_output_dir(output_dir)

    header = pd.read_csv(input_file, nrows=0)
    missing_columns = {"url", "type"} - set(header.columns)
    if missing_columns:
        raise ValueError(
            f"Missing required columns: {sorted(missing_columns)}"
        )

    # Preserve the parsing behavior of the audited prior pipeline.
    raw = pd.read_csv(
        input_file,
        usecols=["url", "type"],
        low_memory=False,
    )

    raw_type_normalized = (
        raw["type"].astype(str).str.strip().str.lower()
    )
    raw_label_counts = {
        str(key): int(value)
        for key, value in raw_type_normalized.value_counts(
            dropna=False
        ).items()
    }

    source = raw[["url", "type"]].copy()
    source["source_row"] = source.index.astype(int)
    source["type"] = (
        source["type"].astype(str).str.strip().str.lower()
    )
    source = source[source["type"].isin(KEEP_LABELS)].copy()
    source["label"] = source["type"].map(LABEL_MAP).astype(int)

    parsed = source["url"].apply(normalize_and_validate)
    source["canonical_url"] = parsed.map(lambda item: item[0])
    source["invalid_reason"] = parsed.map(lambda item: item[1])

    invalid = source[source["canonical_url"].isna()].copy()
    valid = source[source["canonical_url"].notna()].copy()

    label_counts = valid.groupby("canonical_url")["label"].nunique()
    conflict_keys = set(label_counts[label_counts > 1].index)

    conflicts = valid[
        valid["canonical_url"].isin(conflict_keys)
    ].sort_values(
        ["canonical_url", "label", "source_row"]
    )

    valid_nonconflict = valid[
        ~valid["canonical_url"].isin(conflict_keys)
    ].copy()

    duplicate_mask = valid_nonconflict.duplicated(
        subset=["canonical_url", "label"],
        keep="first",
    )
    same_label_duplicates = valid_nonconflict[
        duplicate_mask
    ].copy()

    valid_nonconflict = valid_nonconflict[
        ~duplicate_mask
    ].copy()

    phishing = valid_nonconflict[
        valid_nonconflict["label"] == 1
    ].copy()
    benign = valid_nonconflict[
        valid_nonconflict["label"] == 0
    ].copy()

    n_benign = min(args.benign_sample_size, len(benign))
    benign_sampled = benign.sample(
        n=n_benign,
        random_state=args.random_state,
        replace=False,
    )
    benign_not_sampled = benign.drop(
        index=benign_sampled.index
    )

    final_audit = pd.concat(
        [phishing, benign_sampled],
        ignore_index=True,
    )
    final_audit = final_audit.sample(
        frac=1.0,
        random_state=args.random_state,
    ).reset_index(drop=True)

    final_audit = final_audit.rename(
        columns={
            "url": "raw_url",
            "canonical_url": "url",
        }
    )
    final_audit.insert(
        0,
        "sample_id",
        final_audit["url"].map(stable_sample_id),
    )

    final = final_audit[
        ["sample_id", "url", "label"]
    ].copy()

    duplicate_normalized_url_count = int(
        final["url"].duplicated().sum()
    )
    duplicate_sample_id_count = int(
        final["sample_id"].duplicated().sum()
    )
    null_final_count = int(final.isna().sum().sum())
    final_label_values = sorted(
        int(value) for value in final["label"].unique()
    )

    invariants = {
        "duplicate_normalized_url_count":
            duplicate_normalized_url_count,
        "duplicate_sample_id_count":
            duplicate_sample_id_count,
        "null_value_count_in_final":
            null_final_count,
        "final_label_values":
            final_label_values,
        "random_split_created":
            False,
    }

    if duplicate_normalized_url_count != 0:
        raise RuntimeError(
            "Invariant failed: duplicate normalized URLs remain"
        )
    if duplicate_sample_id_count != 0:
        raise RuntimeError(
            "Invariant failed: duplicate sample IDs remain"
        )
    if null_final_count != 0:
        raise RuntimeError(
            "Invariant failed: null values remain in final dataset"
        )
    if final_label_values != [0, 1]:
        raise RuntimeError(
            f"Invariant failed: unexpected labels {final_label_values}"
        )

    raw_label_counts_df = pd.DataFrame(
        [
            {"type": key, "rows": value}
            for key, value in raw_label_counts.items()
        ]
    ).sort_values(
        ["rows", "type"],
        ascending=[False, True],
    )

    output_frames = {
        "raw_label_counts.csv": raw_label_counts_df,
        "invalid_urls.csv": invalid,
        "conflicting_label_urls.csv": conflicts,
        "same_label_duplicate_rows.csv":
            same_label_duplicates,
        "benign_not_sampled.csv": benign_not_sampled,
        "dataset_all_audit.csv": final_audit[
            [
                "sample_id",
                "source_row",
                "raw_url",
                "url",
                "type",
                "label",
            ]
        ],
        "dataset_all.csv": final,
    }

    for filename, frame in output_frames.items():
        write_csv(frame, output_dir / filename)

    report = {
        "started_at_utc": started_at,
        "completed_at_utc": utc_now(),
        "raw_rows": int(len(raw)),
        "raw_label_counts": raw_label_counts,
        "raw_benign_phishing_rows": int(len(source)),
        "invalid_rows_removed": int(len(invalid)),
        "invalid_reason_counts": {
            str(key): int(value)
            for key, value in invalid[
                "invalid_reason"
            ].value_counts().items()
        },
        "conflicting_canonical_urls_removed": int(
            len(conflict_keys)
        ),
        "conflicting_rows_removed": int(len(conflicts)),
        "same_label_duplicate_rows_removed": int(
            len(same_label_duplicates)
        ),
        "valid_unique_benign_before_sampling": int(
            len(benign)
        ),
        "valid_unique_phishing": int(len(phishing)),
        "benign_sampled": int(len(benign_sampled)),
        "benign_not_sampled": int(len(benign_not_sampled)),
        "final_samples": int(len(final)),
        "final_benign": int((final["label"] == 0).sum()),
        "final_phishing": int(
            (final["label"] == 1).sum()
        ),
        "invariants": invariants,
        "random_split_status":
            "not_created_by_design",
        "input_file": str(input_file),
        "input_size_bytes": input_file.stat().st_size,
        "input_sha256": sha256_file(input_file),
        "script_file": str(script_file),
        "script_sha256": sha256_file(script_file),
        "command": shlex.join(sys.argv),
        "python": sys.version,
        "platform": platform.platform(),
        "packages": {
            "pandas": package_version("pandas"),
            "numpy": package_version("numpy"),
            "idna": package_version("idna"),
        },
    }

    config = Config(
        input_file=str(input_file),
        output_dir=str(output_dir),
        benign_sample_size=args.benign_sample_size,
        random_state=args.random_state,
    )

    report_path = output_dir / "preprocessing_report.json"
    report_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    config_path = output_dir / "preprocessing_config.json"
    config_path.write_text(
        json.dumps(
            asdict(config),
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    artifact_rows = []
    for artifact_path in sorted(output_dir.iterdir()):
        if not artifact_path.is_file():
            continue
        if artifact_path.name in {
            "artifact_manifest.json",
            "_SUCCESS.json",
        }:
            continue
        artifact_rows.append(
            {
                "filename": artifact_path.name,
                "size_bytes": artifact_path.stat().st_size,
                "sha256": sha256_file(artifact_path),
            }
        )

    artifact_manifest = {
        "created_at_utc": utc_now(),
        "phase": "phase2_preprocessing",
        "complete": True,
        "artifact_count": len(artifact_rows),
        "artifacts": artifact_rows,
    }

    manifest_path = output_dir / "artifact_manifest.json"
    manifest_path.write_text(
        json.dumps(
            artifact_manifest,
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    success_path = output_dir / "_SUCCESS.json"
    success_path.write_text(
        json.dumps(
            {
                "completed_at_utc": utc_now(),
                "phase": "phase2_preprocessing",
                "status": "PASS_PENDING_CHECKPOINT_AUDIT",
                "report_sha256": sha256_file(report_path),
                "manifest_sha256": sha256_file(manifest_path),
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    print(json.dumps(report, indent=2, ensure_ascii=False))
    print("\nARTIFACT MANIFEST:")
    print(
        json.dumps(
            artifact_manifest,
            indent=2,
            ensure_ascii=False,
        )
    )
    print(
        "\nPREPROCESSING SCRIPT STATUS: "
        "COMPLETE_PENDING_CHECKPOINT_AUDIT"
    )


if __name__ == "__main__":
    main()
