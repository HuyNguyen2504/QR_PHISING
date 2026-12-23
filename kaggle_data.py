#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Import Kaggle datasets used in the Quishing Guard project via kagglehub."""
from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

import kagglehub


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def import_phishing_tabular_dataset(
    dest_dir: Path = Path("datasets/phishing_legitimate_ml"),
    force_download: bool = False,
) -> Path:
    """Download `shashwatwork/phishing-dataset-for-machine-learning` and copy into project."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_csv = dest_dir / "Phishing_Legitimate_full.csv"
    if dest_csv.exists() and dest_csv.stat().st_size > 0 and not force_download:
        return dest_csv

    cached_path = Path(
        kagglehub.dataset_download("shashwatwork/phishing-dataset-for-machine-learning")
    )
    src_csv = cached_path / "Phishing_Legitimate_full.csv"
    if not src_csv.exists():
        csvs = list(cached_path.glob("*.csv"))
        if not csvs:
            raise FileNotFoundError(f"No CSV file found inside {cached_path}")
        src_csv = csvs[0]

    shutil.copy2(src_csv, dest_csv)

    manifest = {
        "dataset_slug": "shashwatwork/phishing-dataset-for-machine-learning",
        "kaggle_cache_path": str(cached_path),
        "project_csv_path": str(dest_csv),
        "size_bytes": dest_csv.stat().st_size,
        "sha256": sha256_file(dest_csv),
        "imported_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    (dest_dir / "dataset_manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return dest_csv


if __name__ == "__main__":
    p_qr = kagglehub.dataset_download("samahsadiq/multiversion-benign-malicious-qr-codes-dataset")
    print("Path to QR dataset files:", p_qr)
    p_tab = import_phishing_tabular_dataset()
    print("Imported phishing tabular dataset into:", p_tab.resolve())
