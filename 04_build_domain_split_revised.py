#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Create leakage-audited registered-domain/eTLD+1 splits.

Design constraints:
- Input must be the audited Phase-2 dataset with sample_id, url, and label.
- Split unit is registered_domain/eTLD+1, with PSL private suffixes enabled.
- The bundled tldextract PSL snapshot is used without network access.
- Exactly five requested seeds are supported by default.
- No random URL-level split is created.
- Output directory must be empty.
- A run is complete only when artifact_manifest.json and _SUCCESS.json exist.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shlex
import sys
from datetime import datetime, timezone
from importlib import metadata, resources
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np
import pandas as pd
import tldextract
from sklearn.model_selection import train_test_split


DEFAULT_SEEDS = "42,43,44,45,46"
AUDIT_FIELDS = ("url", "hostname", "registered_domain")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--seeds", default=DEFAULT_SEEDS)
    parser.add_argument("--train-ratio", type=float, default=0.70)
    parser.add_argument("--val-ratio", type=float, default=0.15)
    parser.add_argument("--test-ratio", type=float, default=0.15)
    parser.add_argument("--search-trials", type=int, default=50)
    return parser.parse_args()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file_obj:
        for chunk in iter(lambda: file_obj.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def package_version(name: str) -> str | None:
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
            "Output directory is not empty. Refusing to overwrite:\n"
            f"{output_dir}\n{preview}"
        )


def parse_seeds(raw: str) -> list[int]:
    seeds = [int(item.strip()) for item in raw.split(",") if item.strip()]
    if not seeds:
        raise ValueError("At least one seed is required")
    if len(seeds) != len(set(seeds)):
        raise ValueError(f"Duplicate seeds are not allowed: {seeds}")
    return seeds


def extract_hostname(url: object) -> str:
    try:
        return (urlsplit(str(url)).hostname or "").lower().rstrip(".")
    except Exception:
        return ""


def load_bundled_psl_snapshot() -> bytes:
    snapshot = resources.files("tldextract").joinpath(".tld_set_snapshot")
    return snapshot.read_bytes()


def build_domain_tables(
    df: pd.DataFrame,
    extractor: tldextract.TLDExtract,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    data = df.copy()
    data["hostname"] = data["url"].map(extract_hostname)

    missing_hostname = data["hostname"].eq("")
    if missing_hostname.any():
        examples = data.loc[
            missing_hostname,
            ["sample_id", "url", "label"],
        ].head(20)
        raise RuntimeError(
            "Validated Phase-2 data produced empty hostnames. "
            "No rows were dropped.\n"
            + examples.to_string(index=False)
        )

    unique_hosts = pd.DataFrame(
        {"hostname": sorted(data["hostname"].unique())}
    )

    def parse_host(host: str) -> pd.Series:
        result = extractor(host)
        registered_domain = (
            result.top_domain_under_public_suffix or host
        ).lower()
        return pd.Series(
            {
                "registered_domain": registered_domain,
                "public_suffix": (result.suffix or "").lower(),
                "is_private_suffix": bool(result.is_private),
            }
        )

    parsed_hosts = unique_hosts["hostname"].apply(parse_host)
    host_map = pd.concat([unique_hosts, parsed_hosts], axis=1)

    data = data.merge(
        host_map,
        how="left",
        on="hostname",
        validate="many_to_one",
    )

    if data["registered_domain"].isna().any():
        raise RuntimeError("Registered-domain mapping contains null values")

    domain_table = (
        data.groupby("registered_domain", sort=True)
        .agg(
            n_samples=("sample_id", "size"),
            n_benign=("label", lambda s: int((s == 0).sum())),
            n_phishing=("label", lambda s: int((s == 1).sum())),
            n_hostnames=("hostname", "nunique"),
            n_private_suffix_hostnames=(
                "is_private_suffix",
                lambda s: int(s.sum()),
            ),
        )
        .reset_index()
    )

    def profile(row: pd.Series) -> str:
        if row.n_phishing == 0:
            return "benign_only"
        if row.n_benign == 0:
            return "phishing_only"
        if row.n_phishing > row.n_benign:
            return "mixed_phishing_majority"
        if row.n_phishing < row.n_benign:
            return "mixed_benign_majority"
        return "mixed_tie"

    domain_table["profile"] = domain_table.apply(profile, axis=1)

    domain_table["size_bin"] = pd.qcut(
        np.log1p(domain_table["n_samples"]),
        q=5,
        duplicates="drop",
    ).astype(str)

    domain_table["stratum"] = (
        domain_table["profile"] + "|" + domain_table["size_bin"]
    )

    counts = domain_table["stratum"].value_counts()
    rare = domain_table["stratum"].map(counts) < 2
    domain_table.loc[rare, "stratum"] = domain_table.loc[
        rare, "profile"
    ]

    counts = domain_table["stratum"].value_counts()
    rare = domain_table["stratum"].map(counts) < 2
    domain_table.loc[rare, "stratum"] = np.where(
        domain_table.loc[rare, "n_phishing"]
        >= domain_table.loc[rare, "n_benign"],
        "phishing_majority",
        "benign_majority",
    )

    return data, host_map, domain_table


def score_partition(
    partition: pd.DataFrame,
    full: pd.DataFrame,
    target: float,
) -> float:
    sample_ratio = (
        partition["n_samples"].sum() / full["n_samples"].sum()
    )
    benign_ratio = (
        partition["n_benign"].sum() / full["n_benign"].sum()
    )
    phishing_ratio = (
        partition["n_phishing"].sum()
        / full["n_phishing"].sum()
    )
    domain_ratio = len(partition) / len(full)

    return float(
        abs(sample_ratio - target)
        + 0.75 * abs(benign_ratio - target)
        + 0.75 * abs(phishing_ratio - target)
        + 0.15 * abs(domain_ratio - target)
    )


def find_best_split(
    domain_table: pd.DataFrame,
    test_size: float,
    seed: int,
    trials: int,
) -> tuple[float, pd.DataFrame, pd.DataFrame, int]:
    if trials <= 0:
        raise ValueError("--search-trials must be positive")

    stratify = (
        domain_table["stratum"]
        if domain_table["stratum"].value_counts().min() >= 2
        else None
    )

    best = None
    errors: list[str] = []

    for trial in range(trials):
        random_state = seed * 1000 + trial
        try:
            left, right = train_test_split(
                domain_table,
                test_size=test_size,
                random_state=random_state,
                stratify=stratify,
            )
        except ValueError as exc:
            errors.append(
                f"random_state={random_state}: {exc}"
            )
            continue

        score = score_partition(
            right,
            domain_table,
            test_size,
        )

        if best is None or score < best[0]:
            best = (
                score,
                left.copy(),
                right.copy(),
                random_state,
            )

    if best is None:
        raise RuntimeError(
            "No valid domain split was found. "
            + " | ".join(errors[:10])
        )

    return best


def leakage_audit(
    parts: dict[str, pd.DataFrame],
    seed: int,
) -> pd.DataFrame:
    rows = []

    for left_name, right_name in (
        ("train", "val"),
        ("train", "test"),
        ("val", "test"),
    ):
        for field in AUDIT_FIELDS:
            overlap = set(parts[left_name][field]).intersection(
                parts[right_name][field]
            )
            rows.append(
                {
                    "seed": seed,
                    "left_split": left_name,
                    "right_split": right_name,
                    "field": field,
                    "overlap_count": len(overlap),
                    "passed": len(overlap) == 0,
                    "examples": "; ".join(
                        sorted(str(item) for item in overlap)[:5]
                    ),
                }
            )

    result = pd.DataFrame(rows)
    if len(result) != 9:
        raise RuntimeError(
            f"Expected 9 leakage checks for seed {seed}, "
            f"found {len(result)}"
        )
    return result


def split_report(
    parts: dict[str, pd.DataFrame],
    seed: int,
) -> pd.DataFrame:
    total = sum(len(part) for part in parts.values())
    rows = []

    for name, part in parts.items():
        benign = int((part["label"] == 0).sum())
        phishing = int((part["label"] == 1).sum())

        rows.append(
            {
                "seed": seed,
                "split": name,
                "samples": len(part),
                "sample_ratio": len(part) / total,
                "benign_0": benign,
                "phishing_1": phishing,
                "phishing_ratio": phishing / len(part),
                "unique_hostnames": part["hostname"].nunique(),
                "unique_registered_domains":
                    part["registered_domain"].nunique(),
            }
        )

    return pd.DataFrame(rows)


def assert_partition_integrity(
    original: pd.DataFrame,
    parts: dict[str, pd.DataFrame],
    domain_sets: dict[str, set[str]],
) -> None:
    combined = pd.concat(
        [parts["train"], parts["val"], parts["test"]],
        ignore_index=True,
    )

    if len(combined) != len(original):
        raise RuntimeError(
            f"Sample-count mismatch: input={len(original)}, "
            f"partitioned={len(combined)}"
        )

    if combined["sample_id"].duplicated().any():
        raise RuntimeError(
            "A sample_id appears in more than one partition"
        )

    if set(combined["sample_id"]) != set(original["sample_id"]):
        raise RuntimeError(
            "Partitioned sample IDs do not exactly match input"
        )

    all_domains = set().union(*domain_sets.values())
    if sum(len(items) for items in domain_sets.values()) != len(
        all_domains
    ):
        raise RuntimeError(
            "A registered domain appears in multiple partitions"
        )

    if all_domains != set(original["registered_domain"]):
        raise RuntimeError(
            "Domain assignment does not cover the complete dataset"
        )


def main() -> None:
    args = parse_args()
    started_at = utc_now()

    input_file = args.input.expanduser().resolve()
    output_dir = args.out_dir.expanduser().resolve()
    script_file = Path(__file__).resolve()

    if not input_file.is_file():
        raise FileNotFoundError(f"Input CSV not found: {input_file}")

    if abs(
        args.train_ratio + args.val_ratio + args.test_ratio - 1.0
    ) > 1e-9:
        raise ValueError("train/val/test ratios must sum to 1")

    if min(
        args.train_ratio,
        args.val_ratio,
        args.test_ratio,
    ) <= 0:
        raise ValueError("All split ratios must be positive")

    seeds = parse_seeds(args.seeds)
    ensure_clean_output_dir(output_dir)

    header = pd.read_csv(input_file, nrows=0)
    required_columns = {"sample_id", "url", "label"}
    missing_columns = required_columns - set(header.columns)
    if missing_columns:
        raise ValueError(
            f"Missing required columns: {sorted(missing_columns)}"
        )

    data = pd.read_csv(
        input_file,
        usecols=["sample_id", "url", "label"],
        low_memory=False,
    )

    if data.isna().any().any():
        raise RuntimeError("Input contains null values")
    if data["sample_id"].duplicated().any():
        raise RuntimeError("Input sample_id values are not unique")
    if data["url"].duplicated().any():
        raise RuntimeError("Input URL values are not unique")
    if sorted(data["label"].unique().tolist()) != [0, 1]:
        raise RuntimeError("Input labels must be exactly [0, 1]")

    psl_bytes = load_bundled_psl_snapshot()
    psl_path = output_dir / "public_suffix_list_snapshot.dat"
    psl_path.write_bytes(psl_bytes)

    extractor = tldextract.TLDExtract(
        cache_dir=None,
        suffix_list_urls=(),
        fallback_to_snapshot=True,
        include_psl_private_domains=True,
    )

    data, hostname_table, domain_table = build_domain_tables(
        data,
        extractor,
    )

    data[
        [
            "sample_id",
            "url",
            "label",
            "hostname",
            "registered_domain",
            "public_suffix",
            "is_private_suffix",
        ]
    ].to_csv(
        output_dir / "dataset_all_with_registered_domain.csv",
        index=False,
    )

    hostname_table.to_csv(
        output_dir / "hostname_registered_domain_map.csv",
        index=False,
    )

    domain_table.to_csv(
        output_dir / "registered_domain_table.csv",
        index=False,
    )

    all_summaries = []
    all_reports = []
    all_audits = []
    seed_manifest_rows = []

    for seed in seeds:
        first_score, train_domains, temp_domains, first_state = (
            find_best_split(
                domain_table,
                args.val_ratio + args.test_ratio,
                seed,
                args.search_trials,
            )
        )

        relative_test_ratio = (
            args.test_ratio / (args.val_ratio + args.test_ratio)
        )

        second_score, val_domains, test_domains, second_state = (
            find_best_split(
                temp_domains,
                relative_test_ratio,
                seed + 100,
                args.search_trials,
            )
        )

        domain_sets = {
            "train": set(train_domains["registered_domain"]),
            "val": set(val_domains["registered_domain"]),
            "test": set(test_domains["registered_domain"]),
        }

        parts = {
            split_name: data[
                data["registered_domain"].isin(domains)
            ].copy()
            for split_name, domains in domain_sets.items()
        }

        assert_partition_integrity(data, parts, domain_sets)

        audit = leakage_audit(parts, seed)
        if not audit["passed"].all():
            raise RuntimeError(
                f"Direct-overlap leakage detected for seed {seed}"
            )

        seed_dir = output_dir / f"seed_{seed}"
        seed_dir.mkdir(parents=False, exist_ok=False)

        for split_name, part in parts.items():
            part[
                ["sample_id", "url", "label"]
            ].to_csv(
                seed_dir / f"{split_name}.csv",
                index=False,
            )

            part[
                [
                    "sample_id",
                    "url",
                    "label",
                    "hostname",
                    "registered_domain",
                    "public_suffix",
                    "is_private_suffix",
                ]
            ].to_csv(
                seed_dir / f"{split_name}_with_domains.csv",
                index=False,
            )

        assignment = domain_table[
            [
                "registered_domain",
                "n_samples",
                "n_benign",
                "n_phishing",
                "n_hostnames",
                "n_private_suffix_hostnames",
                "profile",
                "size_bin",
                "stratum",
            ]
        ].copy()

        split_by_domain = {
            domain: split_name
            for split_name, domains in domain_sets.items()
            for domain in domains
        }
        assignment["split"] = assignment[
            "registered_domain"
        ].map(split_by_domain)

        if assignment["split"].isna().any():
            raise RuntimeError(
                f"Unassigned domains exist for seed {seed}"
            )

        assignment.to_csv(
            seed_dir / "domain_assignment.csv",
            index=False,
        )

        report = split_report(parts, seed)
        report.to_csv(
            seed_dir / "split_report.csv",
            index=False,
        )
        audit.to_csv(
            seed_dir / "leakage_audit.csv",
            index=False,
        )

        config = {
            "seed": seed,
            "train_ratio": args.train_ratio,
            "val_ratio": args.val_ratio,
            "test_ratio": args.test_ratio,
            "search_trials": args.search_trials,
            "first_stage_random_state": first_state,
            "second_stage_random_state": second_state,
            "first_stage_score": first_score,
            "second_stage_score": second_score,
            "split_key": "registered_domain/eTLD+1",
            "private_suffixes": True,
            "psl_source": "bundled_tldextract_snapshot",
            "psl_snapshot_filename": psl_path.name,
            "psl_snapshot_sha256": sha256_bytes(psl_bytes),
            "tldextract_version": package_version("tldextract"),
            "input_sha256": sha256_file(input_file),
            "script_sha256": sha256_file(script_file),
            "python": sys.version,
            "platform": platform.platform(),
        }
        config_path = seed_dir / "split_config.json"
        config_path.write_text(
            json.dumps(config, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

        summary = {"seed": seed}
        for row in report.itertuples(index=False):
            prefix = row.split
            summary.update(
                {
                    f"{prefix}_samples": int(row.samples),
                    f"{prefix}_sample_ratio": float(
                        row.sample_ratio
                    ),
                    f"{prefix}_phishing_ratio": float(
                        row.phishing_ratio
                    ),
                    f"{prefix}_registered_domains": int(
                        row.unique_registered_domains
                    ),
                }
            )

        summary["leakage_checks"] = len(audit)
        summary["all_leakage_checks_passed"] = bool(
            audit["passed"].all()
        )

        all_summaries.append(summary)
        all_reports.append(report)
        all_audits.append(audit)

        seed_manifest_rows.append(
            {
                "seed": seed,
                "directory": seed_dir.name,
                "samples": int(
                    sum(len(part) for part in parts.values())
                ),
                "leakage_checks": len(audit),
                "all_leakage_checks_passed": bool(
                    audit["passed"].all()
                ),
            }
        )

        print(f"\nSeed {seed}")
        print(report.to_string(index=False))
        print(
            "Leakage checks: "
            f"{len(audit)}/9 passed"
        )

    multi_seed_summary = pd.DataFrame(all_summaries)
    combined_reports = pd.concat(
        all_reports,
        ignore_index=True,
    )
    combined_audit = pd.concat(
        all_audits,
        ignore_index=True,
    )

    expected_audit_rows = len(seeds) * 3 * len(AUDIT_FIELDS)
    if len(combined_audit) != expected_audit_rows:
        raise RuntimeError(
            f"Expected {expected_audit_rows} leakage checks, "
            f"found {len(combined_audit)}"
        )

    if not combined_audit["passed"].all():
        raise RuntimeError(
            "At least one direct-overlap leakage check failed"
        )

    multi_seed_summary.to_csv(
        output_dir / "multi_seed_split_summary.csv",
        index=False,
    )
    combined_reports.to_csv(
        output_dir / "split_report_all_seeds.csv",
        index=False,
    )
    combined_audit.to_csv(
        output_dir / "leakage_audit_all_seeds.csv",
        index=False,
    )

    run_report = {
        "started_at_utc": started_at,
        "completed_at_utc": utc_now(),
        "input_file": str(input_file),
        "input_rows": len(data),
        "input_sha256": sha256_file(input_file),
        "script_file": str(script_file),
        "script_sha256": sha256_file(script_file),
        "command": shlex.join(sys.argv),
        "seeds": seeds,
        "ratios": {
            "train": args.train_ratio,
            "validation": args.val_ratio,
            "test": args.test_ratio,
        },
        "search_trials": args.search_trials,
        "unique_hostnames": int(data["hostname"].nunique()),
        "unique_registered_domains": int(
            data["registered_domain"].nunique()
        ),
        "private_suffixes": True,
        "psl_source": "bundled_tldextract_snapshot",
        "psl_snapshot_filename": psl_path.name,
        "psl_snapshot_size_bytes": len(psl_bytes),
        "psl_snapshot_sha256": sha256_bytes(psl_bytes),
        "tldextract_version": package_version("tldextract"),
        "numpy_version": package_version("numpy"),
        "pandas_version": package_version("pandas"),
        "scikit_learn_version": package_version(
            "scikit-learn"
        ),
        "python": sys.version,
        "platform": platform.platform(),
        "total_leakage_checks": int(len(combined_audit)),
        "all_leakage_checks_passed": bool(
            combined_audit["passed"].all()
        ),
        "leakage_scope": [
            "exact URL overlap",
            "hostname overlap",
            "registered-domain/eTLD+1 overlap",
        ],
        "leakage_claim_boundary": (
            "No direct overlap was detected at the audited levels. "
            "This does not rule out source bias, temporal leakage, "
            "or campaign/template similarity."
        ),
        "seed_outputs": seed_manifest_rows,
    }

    report_path = output_dir / "domain_split_report.json"
    report_path.write_text(
        json.dumps(run_report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    artifact_rows = []
    for artifact_path in sorted(output_dir.rglob("*")):
        if not artifact_path.is_file():
            continue
        if artifact_path.name in {
            "artifact_manifest.json",
            "_SUCCESS.json",
        }:
            continue
        artifact_rows.append(
            {
                "relative_path": str(
                    artifact_path.relative_to(output_dir)
                ),
                "size_bytes": artifact_path.stat().st_size,
                "sha256": sha256_file(artifact_path),
            }
        )

    manifest = {
        "created_at_utc": utc_now(),
        "phase": "phase3_domain_aware_split",
        "complete": True,
        "artifact_count": len(artifact_rows),
        "artifacts": artifact_rows,
    }

    manifest_path = output_dir / "artifact_manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    success_path = output_dir / "_SUCCESS.json"
    success_path.write_text(
        json.dumps(
            {
                "completed_at_utc": utc_now(),
                "phase": "phase3_domain_aware_split",
                "status": "PASS_PENDING_CHECKPOINT_AUDIT",
                "report_sha256": sha256_file(report_path),
                "manifest_sha256": sha256_file(manifest_path),
                "total_leakage_checks": int(
                    len(combined_audit)
                ),
                "all_leakage_checks_passed": bool(
                    combined_audit["passed"].all()
                ),
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    print("\nDOMAIN SPLIT SCRIPT STATUS: "
          "COMPLETE_PENDING_CHECKPOINT_AUDIT")
    print(
        "Registered domains:",
        run_report["unique_registered_domains"],
    )
    print(
        "Leakage checks:",
        f"{len(combined_audit)}/{expected_audit_rows} passed",
    )


if __name__ == "__main__":
    main()
