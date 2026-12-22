#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Train auditable character TF-IDF baselines on domain-aware splits.

The script uses fixed model configurations and does not tune on the test set.
For every seed/model run it immediately saves:
- test predictions;
- metrics CSV and JSON;
- confusion matrix CSV;
- fitted Pipeline joblib;
- model/run metadata and hashes.

A complete multi-seed run is marked only by _SUCCESS.json.
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import json
import os
import platform
import shlex
import sys
import time
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from typing import Any, Callable

import joblib
import numpy as np
import pandas as pd
import scipy
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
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
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC


DEFAULT_SEEDS = "42,43,44,45,46"
DEFAULT_MODELS = "LogisticRegression,LinearSVM,RandomForest"
REQUIRED_SPLIT_COLUMNS = {
    "sample_id",
    "url",
    "label",
    "hostname",
    "registered_domain",
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--split-root", type=Path, required=True)
    parser.add_argument("--results-dir", type=Path, required=True)
    parser.add_argument("--models-dir", type=Path, required=True)
    parser.add_argument("--logs-dir", type=Path, required=True)
    parser.add_argument("--seeds", default=DEFAULT_SEEDS)
    parser.add_argument("--models", default=DEFAULT_MODELS)
    parser.add_argument("--max-features", type=int, default=50_000)
    parser.add_argument("--rf-estimators", type=int, default=200)
    parser.add_argument("--rf-n-jobs", type=int, default=-1)
    return parser.parse_args()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def package_version(name: str) -> str | None:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file_obj:
        for chunk in iter(lambda: file_obj.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def ensure_empty_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    contents = sorted(path.iterdir())
    if contents:
        preview = "\n".join(f"- {item.name}" for item in contents[:30])
        raise RuntimeError(
            "Output directory is not empty. Refusing to overwrite:\n"
            f"{path}\n{preview}"
        )


def atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, path)


def atomic_write_json(path: Path, value: Any) -> None:
    atomic_write_text(
        path,
        json.dumps(value, indent=2, ensure_ascii=False),
    )


def atomic_write_csv(frame: pd.DataFrame, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    frame.to_csv(temporary, index=False)
    os.replace(temporary, path)


def atomic_joblib_dump(value: Any, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    joblib.dump(value, temporary, compress=3)
    os.replace(temporary, path)


def append_event(log_path: Path, event: dict[str, Any]) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as file_obj:
        file_obj.write(
            json.dumps(event, ensure_ascii=False) + "\n"
        )
        file_obj.flush()


def parse_int_list(raw: str) -> list[int]:
    values = [int(item.strip()) for item in raw.split(",") if item.strip()]
    if not values:
        raise ValueError("At least one seed is required")
    if len(values) != len(set(values)):
        raise ValueError(f"Duplicate seeds are not allowed: {values}")
    return values


def parse_model_list(raw: str) -> list[str]:
    values = [item.strip() for item in raw.split(",") if item.strip()]
    if not values:
        raise ValueError("At least one model is required")
    if len(values) != len(set(values)):
        raise ValueError(f"Duplicate models are not allowed: {values}")
    return values


def vectorizer_factory(max_features: int) -> TfidfVectorizer:
    return TfidfVectorizer(
        analyzer="char",
        ngram_range=(3, 5),
        min_df=2,
        max_features=max_features,
        dtype=np.float32,
        lowercase=True,
        norm="l2",
        use_idf=True,
        smooth_idf=True,
        sublinear_tf=False,
    )


def model_factories(
    rf_estimators: int,
    rf_n_jobs: int,
) -> dict[str, Callable[[int], Any]]:
    return {
        "LogisticRegression": lambda seed: LogisticRegression(
            penalty="l2",
            C=1.0,
            solver="liblinear",
            max_iter=1000,
            class_weight=None,
            random_state=seed,
        ),
        "LinearSVM": lambda seed: LinearSVC(
            penalty="l2",
            loss="squared_hinge",
            dual="auto",
            C=1.0,
            class_weight=None,
            max_iter=1000,
            random_state=seed,
        ),
        "RandomForest": lambda seed: RandomForestClassifier(
            n_estimators=rf_estimators,
            criterion="gini",
            max_depth=None,
            min_samples_split=2,
            min_samples_leaf=1,
            max_features="sqrt",
            bootstrap=True,
            class_weight=None,
            random_state=seed,
            n_jobs=rf_n_jobs,
        ),
    }


def load_split(path: Path, split_name: str) -> pd.DataFrame:
    if not path.is_file():
        raise FileNotFoundError(f"Missing {split_name} split: {path}")

    header = pd.read_csv(path, nrows=0)
    missing = REQUIRED_SPLIT_COLUMNS - set(header.columns)
    if missing:
        raise ValueError(
            f"{path} is missing columns: {sorted(missing)}"
        )

    frame = pd.read_csv(
        path,
        usecols=[
            "sample_id",
            "url",
            "label",
            "hostname",
            "registered_domain",
        ],
        low_memory=False,
    )

    if frame.isna().any().any():
        raise RuntimeError(f"{split_name} contains null values")
    if frame["sample_id"].duplicated().any():
        raise RuntimeError(
            f"{split_name} contains duplicate sample_id values"
        )
    if frame["url"].duplicated().any():
        raise RuntimeError(
            f"{split_name} contains duplicate URL values"
        )
    if not set(frame["label"].unique()).issubset({0, 1}):
        raise RuntimeError(
            f"{split_name} contains labels outside {{0, 1}}"
        )

    frame["sample_id"] = frame["sample_id"].astype(str)
    frame["url"] = frame["url"].astype(str)
    frame["hostname"] = frame["hostname"].astype(str)
    frame["registered_domain"] = (
        frame["registered_domain"].astype(str)
    )
    frame["label"] = frame["label"].astype(int)
    return frame


def validate_partition(
    train: pd.DataFrame,
    validation: pd.DataFrame,
    test: pd.DataFrame,
) -> None:
    parts = {
        "train": train,
        "validation": validation,
        "test": test,
    }

    combined = pd.concat(parts.values(), ignore_index=True)
    if combined["sample_id"].duplicated().any():
        raise RuntimeError(
            "A sample_id appears in multiple data splits"
        )

    for left, right in (
        ("train", "validation"),
        ("train", "test"),
        ("validation", "test"),
    ):
        for field in (
            "url",
            "hostname",
            "registered_domain",
        ):
            overlap_count = len(
                set(parts[left][field]).intersection(
                    parts[right][field]
                )
            )
            if overlap_count != 0:
                raise RuntimeError(
                    f"Direct overlap detected: "
                    f"{left} vs {right}, field={field}, "
                    f"count={overlap_count}"
                )


def positive_scores_and_predictions(
    classifier: Any,
    matrix: Any,
) -> tuple[np.ndarray, np.ndarray, str, float]:
    # Warm-up is excluded from the timed full-batch call.
    warmup_size = min(256, matrix.shape[0])
    if hasattr(classifier, "predict_proba"):
        classifier.predict_proba(matrix[:warmup_size])
        started = time.perf_counter()
        scores = classifier.predict_proba(matrix)[:, 1]
        elapsed = time.perf_counter() - started
        predictions = (scores >= 0.5).astype(np.int64)
        return scores, predictions, "probability", elapsed

    classifier.decision_function(matrix[:warmup_size])
    started = time.perf_counter()
    scores = classifier.decision_function(matrix)
    elapsed = time.perf_counter() - started
    predictions = (scores >= 0.0).astype(np.int64)
    return scores, predictions, "decision_function", elapsed


def compute_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    scores: np.ndarray,
) -> dict[str, Any]:
    matrix = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = [int(value) for value in matrix.ravel()]
    specificity = tn / (tn + fp) if (tn + fp) else 0.0

    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(
            precision_score(y_true, y_pred, zero_division=0)
        ),
        "recall": float(
            recall_score(y_true, y_pred, zero_division=0)
        ),
        "specificity": float(specificity),
        "f1_score": float(
            f1_score(y_true, y_pred, zero_division=0)
        ),
        "roc_auc": float(roc_auc_score(y_true, scores)),
        "average_precision": float(
            average_precision_score(y_true, scores)
        ),
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
    }


def update_cumulative_outputs(
    rows: list[dict[str, Any]],
    results_dir: Path,
) -> None:
    results = pd.DataFrame(rows).sort_values(
        ["seed", "model"]
    ).reset_index(drop=True)

    atomic_write_csv(
        results,
        results_dir / "baseline_multiseed_results.csv",
    )

    metrics = [
        "accuracy",
        "precision",
        "recall",
        "specificity",
        "f1_score",
        "roc_auc",
        "average_precision",
        "amortized_batch_ms_per_url",
    ]

    summary = (
        results.groupby("model", sort=True)[metrics]
        .agg(["mean", "std"])
        .reset_index()
    )
    summary.columns = [
        "model"
        if first == "model"
        else f"{first}_{second}"
        for first, second in summary.columns.to_flat_index()
    ]

    atomic_write_csv(
        summary,
        results_dir / "baseline_multiseed_summary.csv",
    )


def main() -> None:
    args = parse_args()
    started_at = utc_now()

    split_root = args.split_root.expanduser().resolve()
    results_dir = args.results_dir.expanduser().resolve()
    models_dir = args.models_dir.expanduser().resolve()
    logs_dir = args.logs_dir.expanduser().resolve()
    script_file = Path(__file__).resolve()

    if not split_root.is_dir():
        raise FileNotFoundError(
            f"Split root not found: {split_root}"
        )
    if args.max_features <= 0:
        raise ValueError("--max-features must be positive")
    if args.rf_estimators <= 0:
        raise ValueError("--rf-estimators must be positive")

    seeds = parse_int_list(args.seeds)
    model_names = parse_model_list(args.models)
    factories = model_factories(
        args.rf_estimators,
        args.rf_n_jobs,
    )

    unknown_models = sorted(set(model_names) - set(factories))
    if unknown_models:
        raise ValueError(f"Unknown models: {unknown_models}")

    ensure_empty_dir(results_dir)
    ensure_empty_dir(models_dir)
    ensure_empty_dir(logs_dir)

    event_log = logs_dir / "baseline_events.jsonl"

    run_config = {
        "created_at_utc": utc_now(),
        "command": shlex.join(sys.argv),
        "script_file": str(script_file),
        "script_sha256": sha256_file(script_file),
        "split_root": str(split_root),
        "seeds": seeds,
        "models": model_names,
        "tfidf": {
            "analyzer": "char",
            "ngram_range": [3, 5],
            "min_df": 2,
            "max_features": args.max_features,
            "dtype": "float32",
            "lowercase": True,
            "norm": "l2",
            "use_idf": True,
            "smooth_idf": True,
            "sublinear_tf": False,
        },
        "model_parameters": {
            name: factories[name](seeds[0]).get_params()
            for name in model_names
        },
        "validation_usage": (
            "Validation data are loaded only for partition-integrity "
            "checks. Fixed baseline configurations are not selected or "
            "tuned using test data."
        ),
        "timing_scope": (
            "Preliminary amortized full-test-batch timing. "
            "Formal repeated CPU/GPU latency benchmarking is deferred "
            "to the dedicated inference phase."
        ),
        "environment": {
            "python": sys.version,
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "numpy": np.__version__,
            "pandas": pd.__version__,
            "scipy": scipy.__version__,
            "scikit_learn": sklearn.__version__,
            "joblib": package_version("joblib"),
        },
    }

    atomic_write_json(
        results_dir / "baseline_run_config.json",
        run_config,
    )

    rows: list[dict[str, Any]] = []
    model_artifact_hashes: dict[str, str] = {}
    expected_dataset_total: int | None = None

    for seed in seeds:
        seed_started_at = utc_now()
        seed_dir = split_root / f"seed_{seed}"

        train_path = seed_dir / "train_with_domains.csv"
        validation_path = seed_dir / "val_with_domains.csv"
        test_path = seed_dir / "test_with_domains.csv"

        train = load_split(train_path, "train")
        validation = load_split(validation_path, "validation")
        test = load_split(test_path, "test")
        validate_partition(train, validation, test)

        dataset_total = len(train) + len(validation) + len(test)
        if expected_dataset_total is None:
            expected_dataset_total = dataset_total
        elif dataset_total != expected_dataset_total:
            raise RuntimeError(
                f"Dataset total differs across seeds: "
                f"expected={expected_dataset_total}, "
                f"seed={seed}, actual={dataset_total}"
            )

        split_hashes = {
            "train_sha256": sha256_file(train_path),
            "validation_sha256": sha256_file(validation_path),
            "test_sha256": sha256_file(test_path),
        }

        vectorizer = vectorizer_factory(args.max_features)

        vectorizer_started = time.perf_counter()
        train_matrix = vectorizer.fit_transform(train["url"])
        vectorizer_fit_sec = (
            time.perf_counter() - vectorizer_started
        )

        test_vectorization_started = time.perf_counter()
        test_matrix = vectorizer.transform(test["url"])
        test_vectorization_sec = (
            time.perf_counter() - test_vectorization_started
        )

        y_train = train["label"].to_numpy(dtype=np.int64)
        y_test = test["label"].to_numpy(dtype=np.int64)

        seed_rows: list[dict[str, Any]] = []

        for model_name in model_names:
            np.random.seed(seed)
            classifier = factories[model_name](seed)

            model_fit_started = time.perf_counter()
            classifier.fit(train_matrix, y_train)
            model_fit_sec = time.perf_counter() - model_fit_started

            (
                positive_scores,
                predictions,
                score_type,
                model_score_sec,
            ) = positive_scores_and_predictions(
                classifier,
                test_matrix,
            )

            metrics = compute_metrics(
                y_test,
                predictions,
                positive_scores,
            )

            pipeline = Pipeline(
                [
                    ("tfidf", vectorizer),
                    ("classifier", classifier),
                ]
            )

            model_run_dir = (
                models_dir / model_name / f"seed_{seed}"
            )
            result_run_dir = (
                results_dir / "per_run" / model_name
                / f"seed_{seed}"
            )
            model_run_dir.mkdir(parents=True, exist_ok=False)
            result_run_dir.mkdir(parents=True, exist_ok=False)

            model_path = model_run_dir / "pipeline.joblib"
            atomic_joblib_dump(pipeline, model_path)
            model_sha256 = sha256_file(model_path)
            model_artifact_hashes[str(model_path)] = model_sha256

            predictions_frame = pd.DataFrame(
                {
                    "sample_id": test["sample_id"],
                    "url": test["url"],
                    "hostname": test["hostname"],
                    "registered_domain":
                        test["registered_domain"],
                    "label_true": y_test,
                    "label_pred": predictions,
                    "positive_score": positive_scores,
                    "score_type": score_type,
                }
            )
            predictions_path = (
                result_run_dir / "test_predictions.csv"
            )
            atomic_write_csv(
                predictions_frame,
                predictions_path,
            )
            predictions_sha256 = sha256_file(predictions_path)

            total_train_sec = (
                vectorizer_fit_sec + model_fit_sec
            )
            total_batch_inference_sec = (
                test_vectorization_sec + model_score_sec
            )

            row = {
                "seed": seed,
                "model": model_name,
                "split": "registered-domain/eTLD+1",
                "train_samples": len(train),
                "validation_samples": len(validation),
                "test_samples": len(test),
                "train_benign": int((y_train == 0).sum()),
                "train_phishing": int((y_train == 1).sum()),
                "test_benign": int((y_test == 0).sum()),
                "test_phishing": int((y_test == 1).sum()),
                **metrics,
                "score_type": score_type,
                "vectorizer_fit_sec": vectorizer_fit_sec,
                "model_fit_sec": model_fit_sec,
                "total_train_sec": total_train_sec,
                "test_vectorization_sec":
                    test_vectorization_sec,
                "model_score_sec": model_score_sec,
                "total_batch_inference_sec":
                    total_batch_inference_sec,
                "amortized_batch_ms_per_url": (
                    1000.0
                    * total_batch_inference_sec
                    / len(test)
                ),
                "n_features": int(train_matrix.shape[1]),
                "model_size_bytes": model_path.stat().st_size,
                "model_sha256": model_sha256,
                "predictions_sha256": predictions_sha256,
                **split_hashes,
                "scikit_learn_version": sklearn.__version__,
                "python_version": platform.python_version(),
                "platform": platform.platform(),
            }

            confusion_frame = pd.DataFrame(
                [
                    {
                        "tn": metrics["tn"],
                        "fp": metrics["fp"],
                        "fn": metrics["fn"],
                        "tp": metrics["tp"],
                    }
                ]
            )
            atomic_write_csv(
                confusion_frame,
                result_run_dir / "confusion_matrix.csv",
            )

            metrics_json = {
                "completed_at_utc": utc_now(),
                "status": "PASS",
                "metrics": row,
                "model_artifact": {
                    "path": str(model_path),
                    "size_bytes": model_path.stat().st_size,
                    "sha256": model_sha256,
                },
                "prediction_artifact": {
                    "path": str(predictions_path),
                    "size_bytes":
                        predictions_path.stat().st_size,
                    "sha256": predictions_sha256,
                },
                "decision_rule": (
                    "positive_score >= 0.5"
                    if score_type == "probability"
                    else "positive_score >= 0.0"
                ),
            }

            atomic_write_json(
                result_run_dir / "metrics.json",
                metrics_json,
            )
            atomic_write_csv(
                pd.DataFrame([row]),
                result_run_dir / "metrics.csv",
            )

            model_metadata = {
                "completed_at_utc": utc_now(),
                "seed": seed,
                "model": model_name,
                "pipeline_steps": [
                    "TfidfVectorizer",
                    classifier.__class__.__name__,
                ],
                "tfidf_vocabulary_size": int(
                    len(vectorizer.vocabulary_)
                ),
                "classifier_parameters":
                    classifier.get_params(),
                "model_path": str(model_path),
                "model_size_bytes": model_path.stat().st_size,
                "model_sha256": model_sha256,
                "split_hashes": split_hashes,
                "environment": run_config["environment"],
            }
            atomic_write_json(
                model_run_dir / "model_metadata.json",
                model_metadata,
            )

            rows.append(row)
            seed_rows.append(row)
            update_cumulative_outputs(rows, results_dir)

            event = {
                "timestamp_utc": utc_now(),
                "event": "model_run_completed",
                "seed": seed,
                "model": model_name,
                "f1_score": row["f1_score"],
                "roc_auc": row["roc_auc"],
                "model_path": str(model_path),
                "predictions_path": str(predictions_path),
            }
            append_event(event_log, event)

            print(
                json.dumps(
                    {
                        "seed": seed,
                        "model": model_name,
                        "accuracy": row["accuracy"],
                        "precision": row["precision"],
                        "recall": row["recall"],
                        "f1_score": row["f1_score"],
                        "roc_auc": row["roc_auc"],
                        "average_precision":
                            row["average_precision"],
                        "total_train_sec":
                            row["total_train_sec"],
                        "amortized_batch_ms_per_url":
                            row[
                                "amortized_batch_ms_per_url"
                            ],
                        "artifacts_saved": True,
                    },
                    indent=2,
                )
            )

            del classifier, pipeline, positive_scores, predictions
            gc.collect()

        seed_completion = {
            "completed_at_utc": utc_now(),
            "seed": seed,
            "status": "PASS",
            "models_completed": [
                item["model"] for item in seed_rows
            ],
            "dataset_total": dataset_total,
            "train_samples": len(train),
            "validation_samples": len(validation),
            "test_samples": len(test),
            "vectorizer_fit_sec": vectorizer_fit_sec,
            "test_vectorization_sec": test_vectorization_sec,
            "split_hashes": split_hashes,
            "seed_started_at_utc": seed_started_at,
        }
        atomic_write_json(
            results_dir / f"seed_{seed}_SUCCESS.json",
            seed_completion,
        )

        append_event(
            event_log,
            {
                "timestamp_utc": utc_now(),
                "event": "seed_completed",
                "seed": seed,
                "models_completed": model_names,
            },
        )

        del (
            train,
            validation,
            test,
            train_matrix,
            test_matrix,
            vectorizer,
            y_train,
            y_test,
        )
        gc.collect()

    expected_runs = len(seeds) * len(model_names)
    if len(rows) != expected_runs:
        raise RuntimeError(
            f"Expected {expected_runs} model runs, "
            f"completed {len(rows)}"
        )

    results_frame = pd.read_csv(
        results_dir / "baseline_multiseed_results.csv"
    )
    if len(results_frame) != expected_runs:
        raise RuntimeError(
            "Cumulative result row count is incomplete"
        )

    artifact_rows = []
    for root in (results_dir, models_dir, logs_dir):
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            if path.name in {
                "artifact_manifest.json",
                "_SUCCESS.json",
            }:
                continue

            known_hash = model_artifact_hashes.get(str(path))
            artifact_rows.append(
                {
                    "relative_path": str(
                        path.relative_to(root.parent)
                    ),
                    "size_bytes": path.stat().st_size,
                    "sha256": (
                        known_hash
                        if known_hash is not None
                        else sha256_file(path)
                    ),
                }
            )

    manifest = {
        "created_at_utc": utc_now(),
        "phase": "phase4_baselines",
        "complete": True,
        "expected_runs": expected_runs,
        "completed_runs": len(rows),
        "artifacts": artifact_rows,
    }
    atomic_write_json(
        results_dir / "artifact_manifest.json",
        manifest,
    )

    success = {
        "completed_at_utc": utc_now(),
        "phase": "phase4_baselines",
        "status": "PASS",
        "started_at_utc": started_at,
        "seeds": seeds,
        "models": model_names,
        "expected_runs": expected_runs,
        "completed_runs": len(rows),
        "dataset_total_per_seed": expected_dataset_total,
        "results_file": str(
            results_dir / "baseline_multiseed_results.csv"
        ),
        "summary_file": str(
            results_dir / "baseline_multiseed_summary.csv"
        ),
        "manifest_file": str(
            results_dir / "artifact_manifest.json"
        ),
    }
    atomic_write_json(
        results_dir / "_SUCCESS.json",
        success,
    )

    print("\nBASELINE TRAINING STATUS: PASS")
    print(f"Completed runs: {len(rows)}/{expected_runs}")
    print(
        "Results:",
        results_dir / "baseline_multiseed_results.csv",
    )
    print(
        "Summary:",
        results_dir / "baseline_multiseed_summary.csv",
    )

    from training_docx_reporter import export_baselines_docx

    docx_paths = export_baselines_docx(
        results_dir / "baseline_multiseed_summary.csv",
        results_dir / "baseline_multiseed_results.csv",
    )
    for dp in docx_paths:
        print("DOCX Report:", dp.resolve())


if __name__ == "__main__":
    main()
