#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Import and train ML models on Kaggle `shashwatwork/phishing-dataset-for-machine-learning`.

Dataset schema (`Phishing_Legitimate_full.csv`, 10,000 rows x 50 cols):
- `id`: row index (1..5000 phishing, 5001..10000 legitimate) -> DROPPED to avoid ID leakage.
- 48 numeric URL + HTML/DOM webpage features.
- `CLASS_LABEL`: binary target (1 = Phishing, 0 = Legitimate; 5,000 / 5,000 balanced).

Trains and evaluates (5-Fold Stratified CV + 80/20 Stratified Holdout Test):
1. Full 48-feature models: LogisticRegression, RandomForest, ExtraTrees,
   HistGradientBoosting, and LightGBM.
2. URL-lexical-only subset (26 URL-level features, no webpage DOM fetching):
   LightGBM (URL-Only) and RandomForest (URL-Only).

Exports saved models (`models/phishing_tabular_ml/`), evaluation CSVs/JSON
(`artifacts/phishing_tabular_ml/`), and a Vietnamese DOCX training report via
`training_docx_reporter.py`.
"""
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.base import clone
from sklearn.ensemble import (
    ExtraTreesClassifier,
    HistGradientBoostingClassifier,
    RandomForestClassifier,
)
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from kaggle_data import import_phishing_tabular_dataset
import training_docx_reporter as tdr

URL_LEXICAL_FEATURES = [
    "NumDots",
    "SubdomainLevel",
    "PathLevel",
    "UrlLength",
    "NumDash",
    "NumDashInHostname",
    "AtSymbol",
    "TildeSymbol",
    "NumUnderscore",
    "NumPercent",
    "NumQueryComponents",
    "NumAmpersand",
    "NumHash",
    "NumNumericChars",
    "NoHttps",
    "RandomString",
    "IpAddress",
    "DomainInSubdomains",
    "DomainInPaths",
    "HttpsInHostname",
    "HostnameLength",
    "PathLength",
    "QueryLength",
    "DoubleSlashInPath",
    "NumSensitiveWords",
    "EmbeddedBrandName",
]


def compute_metrics(y_true: np.ndarray, y_prob: np.ndarray, thr: float = 0.5) -> dict[str, Any]:
    y_pred = (y_prob >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "specificity": float(tn / (tn + fp) if (tn + fp) > 0 else 0.0),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_true, y_prob)),
        "pr_auc": float(average_precision_score(y_true, y_prob)),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
    }


def build_models(seed: int) -> dict[str, Any]:
    return {
        "LogisticRegression": Pipeline(
            [
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(max_iter=2000, random_state=seed)),
            ]
        ),
        "RandomForest": RandomForestClassifier(
            n_estimators=300,
            random_state=seed,
            n_jobs=-1,
        ),
        "ExtraTrees": ExtraTreesClassifier(
            n_estimators=300,
            random_state=seed,
            n_jobs=-1,
        ),
        "HistGradientBoosting": HistGradientBoostingClassifier(
            max_iter=300,
            learning_rate=0.06,
            random_state=seed,
        ),
        "LightGBM": LGBMClassifier(
            n_estimators=400,
            learning_rate=0.05,
            num_leaves=31,
            subsample=0.85,
            colsample_bytree=0.85,
            random_state=seed,
            n_jobs=-1,
            verbose=-1,
        ),
    }


def export_tabular_docx(
    *,
    dataset_csv: Path,
    n_total: int,
    n_dedup: int,
    n_train: int,
    n_test: int,
    test_df: pd.DataFrame,
    cv_df: pd.DataFrame,
    fi_df: pd.DataFrame,
    best_model_name: str,
    best_cm: dict[str, int],
) -> list[Path]:
    now_iso = datetime.now(timezone.utc).isoformat()
    run_tag = tdr._utc_tag()
    reports_dir = tdr.DEFAULT_REPORTS_DIR
    reports_dir.mkdir(parents=True, exist_ok=True)
    fig_dir = reports_dir / "figures"
    fig_dir.mkdir(parents=True, exist_ok=True)

    best_row = test_df.sort_values("f1", ascending=False).iloc[0]
    tdr._append_history(
        {
            "script_tag": "18_train_phishing_tabular_kaggle",
            "saved_at_utc": now_iso,
            "model_name": f"{best_model_name} (Kaggle Phishing Tabular 48-feat)",
            "train_samples": int(n_train),
            "test_samples": int(n_test),
            "accuracy": float(best_row["accuracy"]),
            "f1": float(best_row["f1"]),
            "specificity": float(best_row["specificity"]),
            "recall": float(best_row["recall"]),
            "roc_auc": float(best_row["roc_auc"]),
        }
    )

    fig_metrics = fig_dir / f"tabular_metrics_{run_tag}.png"
    fig_cm = fig_dir / f"tabular_cm_{run_tag}.png"
    fig_fi = fig_dir / f"tabular_fi_{run_tag}.png"

    full_only = test_df[test_df["feature_set"] == "full_48"]
    series = {
        str(r["model"]): {
            "accuracy": float(r["accuracy"]),
            "precision": float(r["precision"]),
            "recall": float(r["recall"]),
            "specificity": float(r["specificity"]),
            "f1": float(r["f1"]),
            "roc_auc": float(r["roc_auc"]),
        }
        for _, r in full_only.iterrows()
    }
    tdr._plot_metrics_and_cm(fig_metrics, fig_cm, series, best_cm, None)

    top_fi = fi_df.head(15).iloc[::-1]
    fig, ax = plt.subplots(figsize=(7.8, 4.6), dpi=180)
    ax.barh(top_fi["feature"], top_fi["importance_norm"], color="#1F4E79")
    ax.set_xlabel("Tầm quan trọng chuẩn hóa (Normalized Importance)", fontsize=9)
    ax.set_title(
        f"Top 15 đặc trưng quan trọng nhất ({best_model_name})",
        fontsize=11,
        fontweight="bold",
        color="#1F4E79",
    )
    ax.grid(axis="x", linestyle="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(fig_fi, dpi=180)
    plt.close(fig)

    body: list[str] = [
        tdr._OOXML.p_text(
            "BÁO CÁO HUẤN LUYỆN TRÊN KAGGLE PHISHING DATASET (SHASHWATWORK)",
            style="Title",
        ),
        tdr._OOXML.p_text(
            f"Dataset: {dataset_csv.as_posix()} | Hoàn tất: {now_iso}",
            italic=True,
            align="center",
            size_half_pt=18,
            color="555555",
        ),
        tdr._OOXML.p_text("1. Thông tin bộ dữ liệu & Tiền xử lý chống rò rỉ", style="Heading1"),
        tdr._OOXML.p_bullet(
            "Nguồn Kaggle: ",
            f"shashwatwork/phishing-dataset-for-machine-learning ({n_total:,} dòng gốc, cân bằng 5.000 Phishing / 5.000 Legitimate).",
        ),
        tdr._OOXML.p_bullet(
            "Chống rò rỉ nhãn & Chia tập: ",
            f"Đã loại bỏ cột `id` (tránh rò rỉ nhãn theo thứ tự ID 1–5000 vs 5001–10000) và khử trùng lặp đặc trưng còn {n_dedup:,} mẫu duy nhất; chia Stratified 80/20: Train={n_train:,}, Test={n_test:,}.",
        ),
        tdr._OOXML.p_text("2. Kết quả trên tập Test (Holdout 20%)", style="Heading1"),
    ]

    test_rows = [
        [
            f"{r['model']} ({r['feature_set']})",
            tdr._fmt_num(r["accuracy"]),
            tdr._fmt_num(r["precision"]),
            tdr._fmt_num(r["recall"]),
            tdr._fmt_num(r["specificity"]),
            tdr._fmt_num(r["f1"]),
            tdr._fmt_num(r["roc_auc"]),
        ]
        for _, r in test_df.iterrows()
    ]
    body.append(
        tdr._OOXML.p_table(
            ["Mô hình", "Accuracy", "Precision", "Recall", "Specificity", "F1", "ROC-AUC"],
            test_rows,
            [2600, 1150, 1150, 1150, 1200, 1150, 1200],
            right_align_cols={1, 2, 3, 4, 5, 6},
        )
    )

    body.append(tdr._OOXML.p_text("3. Kiểm chứng chéo 5-Fold Stratified CV trên tập Train", style="Heading1"))
    cv_rows = [
        [
            f"{r['model']} ({r['feature_set']})",
            f"{tdr._fmt_num(r['cv_accuracy_mean'])} ± {tdr._fmt_num(r['cv_accuracy_std'])}",
            f"{tdr._fmt_num(r['cv_f1_mean'])} ± {tdr._fmt_num(r['cv_f1_std'])}",
            f"{tdr._fmt_num(r['cv_roc_auc_mean'])} ± {tdr._fmt_num(r['cv_roc_auc_std'])}",
        ]
        for _, r in cv_df.iterrows()
    ]
    body.append(
        tdr._OOXML.p_table(
            ["Mô hình", "CV Accuracy (Mean ± Std)", "CV F1 (Mean ± Std)", "CV ROC-AUC (Mean ± Std)"],
            cv_rows,
            [3000, 2200, 2200, 2200],
            right_align_cols={1, 2, 3},
        )
    )

    images: list[tuple[str, Path]] = []
    if fig_metrics.exists():
        images.append(("rId2", fig_metrics))
        body.append(tdr._OOXML.p_image("rId2", 1, fig_metrics, max_width_inches=6.2))
    if fig_cm.exists():
        images.append(("rId3", fig_cm))
        body.append(tdr._OOXML.p_image("rId3", 2, fig_cm, max_width_inches=4.8))
    if fig_fi.exists():
        images.append(("rId4", fig_fi))
        body.append(tdr._OOXML.p_image("rId4", 3, fig_fi, max_width_inches=6.0))

    timestamped = reports_dir / f"Bao_cao_huan_luyen_tabular_kaggle_{run_tag}.docx"
    targets = [timestamped, tdr.DEFAULT_LATEST_DOCX]
    tdr._write_docx_package(body, images, targets)
    return targets


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Import & train ML models on shashwatwork/phishing-dataset-for-machine-learning."
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--dataset-dir", type=Path, default=Path("datasets/phishing_legitimate_ml")
    )
    parser.add_argument("--models-dir", type=Path, default=Path("models/phishing_tabular_ml"))
    parser.add_argument("--artifacts-dir", type=Path, default=Path("artifacts/phishing_tabular_ml"))
    args = parser.parse_args()

    csv_path = import_phishing_tabular_dataset(args.dataset_dir)
    df = pd.read_csv(csv_path)
    n_total = len(df)
    feature_cols = [c for c in df.columns if c not in {"id", "CLASS_LABEL"}]

    # Drop exact feature+label duplicates before splitting so train/test have zero overlap
    df_dedup = df[feature_cols + ["CLASS_LABEL"]].drop_duplicates().reset_index(drop=True)
    n_dedup = len(df_dedup)

    X = df_dedup[feature_cols]
    y = df_dedup["CLASS_LABEL"].astype(int).to_numpy()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=args.seed
    )

    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=args.seed)
    models = build_models(args.seed)

    test_records: list[dict[str, Any]] = []
    cv_records: list[dict[str, Any]] = []
    fitted_full: dict[str, Any] = {}

    experiments: list[tuple[str, list[str], list[str]]] = [
        ("full_48", feature_cols, list(models.keys())),
        ("url_lexical_26", URL_LEXICAL_FEATURES, ["RandomForest", "LightGBM"]),
    ]

    for fset_name, cols, model_names in experiments:
        Xtr_sub = X_train[cols]
        Xte_sub = X_test[cols]
        for mname in model_names:
            est = clone(models[mname])
            fold_acc, fold_f1, fold_auc = [], [], []
            for tr_idx, va_idx in skf.split(Xtr_sub, y_train):
                m_cv = clone(models[mname])
                m_cv.fit(Xtr_sub.iloc[tr_idx], y_train[tr_idx])
                p_va = m_cv.predict_proba(Xtr_sub.iloc[va_idx])[:, 1]
                m_va = compute_metrics(y_train[va_idx], p_va)
                fold_acc.append(m_va["accuracy"])
                fold_f1.append(m_va["f1"])
                fold_auc.append(m_va["roc_auc"])

            t0 = time.perf_counter()
            est.fit(Xtr_sub, y_train)
            fit_ms = 1000.0 * (time.perf_counter() - t0)
            p_te = est.predict_proba(Xte_sub)[:, 1]
            m_te = compute_metrics(y_test, p_te)

            test_records.append(
                {
                    "model": mname,
                    "feature_set": fset_name,
                    "n_features": len(cols),
                    "fit_ms": round(fit_ms, 1),
                    **m_te,
                }
            )
            cv_records.append(
                {
                    "model": mname,
                    "feature_set": fset_name,
                    "cv_accuracy_mean": float(np.mean(fold_acc)),
                    "cv_accuracy_std": float(np.std(fold_acc)),
                    "cv_f1_mean": float(np.mean(fold_f1)),
                    "cv_f1_std": float(np.std(fold_f1)),
                    "cv_roc_auc_mean": float(np.mean(fold_auc)),
                    "cv_roc_auc_std": float(np.std(fold_auc)),
                }
            )
            if fset_name == "full_48":
                fitted_full[mname] = est
            elif mname == "LightGBM":
                fitted_full["LightGBM_URL_Only"] = est

    test_df = pd.DataFrame(test_records).sort_values(["feature_set", "f1"], ascending=[True, False])
    cv_df = pd.DataFrame(cv_records)

    best_full_row = (
        test_df[test_df["feature_set"] == "full_48"]
        .sort_values(["f1", "roc_auc"], ascending=False)
        .iloc[0]
    )
    best_name = str(best_full_row["model"])
    best_est = fitted_full[best_name]

    if hasattr(best_est, "feature_importances_"):
        raw_imp = np.asarray(best_est.feature_importances_, dtype=float)
    else:
        raw_imp = np.zeros(len(feature_cols), dtype=float)
    norm_imp = raw_imp / max(1e-12, float(raw_imp.sum()))
    fi_df = (
        pd.DataFrame(
            {"feature": feature_cols, "importance_raw": raw_imp, "importance_norm": norm_imp}
        )
        .sort_values("importance_norm", ascending=False)
        .reset_index(drop=True)
    )

    args.models_dir.mkdir(parents=True, exist_ok=True)
    args.artifacts_dir.mkdir(parents=True, exist_ok=True)

    joblib.dump(best_est, args.models_dir / "best_model.joblib")
    joblib.dump(fitted_full["LightGBM_URL_Only"], args.models_dir / "url_lexical_model.joblib")
    test_df.to_csv(args.artifacts_dir / "test_metrics.csv", index=False)
    cv_df.to_csv(args.artifacts_dir / "cv5_metrics.csv", index=False)
    fi_df.to_csv(args.artifacts_dir / "feature_importances.csv", index=False)

    model_card = {
        "dataset": "shashwatwork/phishing-dataset-for-machine-learning",
        "csv_path": str(csv_path),
        "raw_rows": int(n_total),
        "dedup_rows": int(n_dedup),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "best_model": best_name,
        "feature_columns": feature_cols,
        "url_lexical_columns": URL_LEXICAL_FEATURES,
        "best_test_metrics": best_full_row.to_dict(),
        "top_10_features": fi_df.head(10).to_dict(orient="records"),
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    (args.models_dir / "model_card.json").write_text(
        json.dumps(model_card, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    best_cm = {
        "tn": int(best_full_row["tn"]),
        "fp": int(best_full_row["fp"]),
        "fn": int(best_full_row["fn"]),
        "tp": int(best_full_row["tp"]),
    }
    docx_paths = export_tabular_docx(
        dataset_csv=csv_path,
        n_total=n_total,
        n_dedup=n_dedup,
        n_train=len(X_train),
        n_test=len(X_test),
        test_df=test_df,
        cv_df=cv_df,
        fi_df=fi_df,
        best_model_name=best_name,
        best_cm=best_cm,
    )

    print("\n=== DATASET IMPORT & SPLIT SUMMARY ===")
    print(f"Raw rows: {n_total} | Dedup unique rows: {n_dedup} | Train: {len(X_train)} | Test: {len(X_test)}")
    print("\n=== 5-FOLD CV METRICS (TRAIN) ===")
    print(cv_df.to_string(index=False))
    print("\n=== HOLDOUT TEST METRICS (20%) ===")
    print(test_df.to_string(index=False))
    print(f"\nBest Full Model: {best_name} -> F1={best_full_row['f1']:.4f}, ROC-AUC={best_full_row['roc_auc']:.4f}")
    print("\nTop 10 Features:")
    print(fi_df.head(10).to_string(index=False))
    for dp in docx_paths:
        print(f"Saved DOCX report: {dp.resolve()}")


if __name__ == "__main__":
    main()
