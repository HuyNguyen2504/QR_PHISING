#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fine-tune one Transformer model on one audited domain-aware split.

The script is shared by DistilBERT and TinyBERT. It:
- resolves and pins the Hugging Face model revision;
- uses train/validation/test files with sample and domain identifiers;
- checks direct overlap before training;
- selects the best checkpoint by validation F1;
- saves checkpoints each epoch to the trainer directory;
- saves final model, tokenizer, predictions, metrics, logs, hashes, and metadata;
- never uses the test set for model selection or threshold tuning.

Formal latency benchmarking is intentionally deferred to the dedicated
inference-benchmark phase. Trainer.predict timing is retained only as a
preliminary full-test evaluation measurement.
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import json
import os
import platform
import random
import shlex
import subprocess
import sys
import time
import traceback
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import torch
import transformers
from datasets import Dataset
from huggingface_hub import HfApi
from scipy.special import softmax
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    Trainer,
    TrainingArguments,
    set_seed,
)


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
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--model-name", required=True)
    parser.add_argument("--model-label", required=True)
    parser.add_argument("--model-revision", default="main")
    parser.add_argument("--results-dir", type=Path, required=True)
    parser.add_argument("--models-dir", type=Path, required=True)
    parser.add_argument("--trainer-dir", type=Path, required=True)
    parser.add_argument("--logs-dir", type=Path, required=True)
    parser.add_argument("--cache-dir", type=Path, default=None)

    parser.add_argument("--max-len", type=int, default=128)
    parser.add_argument("--epochs", type=float, default=3.0)
    parser.add_argument("--train-batch-size", type=int, default=16)
    parser.add_argument("--eval-batch-size", type=int, default=32)
    parser.add_argument("--learning-rate", type=float, default=2e-5)
    parser.add_argument("--weight-decay", type=float, default=0.01)
    parser.add_argument("--warmup-ratio", type=float, default=0.0)
    parser.add_argument(
        "--gradient-accumulation-steps",
        type=int,
        default=1,
    )
    parser.add_argument("--max-grad-norm", type=float, default=1.0)
    parser.add_argument("--num-workers", type=int, default=0)
    parser.add_argument("--logging-steps", type=int, default=500)
    parser.add_argument("--save-total-limit", type=int, default=2)
    parser.add_argument("--fp16", action="store_true")
    parser.add_argument("--bf16", action="store_true")
    return parser.parse_args()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def package_version(name: str) -> str | None:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None


def sha256_file(
    path: Path,
    chunk_size: int = 1024 * 1024,
) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file_obj:
        for chunk in iter(
            lambda: file_obj.read(chunk_size),
            b"",
        ):
            digest.update(chunk)
    return digest.hexdigest()


def ensure_empty_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    contents = sorted(path.iterdir())
    if contents:
        preview = "\n".join(
            f"- {item.name}" for item in contents[:30]
        )
        raise RuntimeError(
            "Output directory is not empty. "
            "Refusing to overwrite or mix runs:\n"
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


def atomic_write_csv(
    frame: pd.DataFrame,
    path: Path,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    frame.to_csv(temporary, index=False)
    os.replace(temporary, path)


def append_event(
    path: Path,
    event: dict[str, Any],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as file_obj:
        file_obj.write(
            json.dumps(event, ensure_ascii=False) + "\n"
        )
        file_obj.flush()


def seed_everything(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    set_seed(seed)

    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)

    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False
    torch.use_deterministic_algorithms(
        True,
        warn_only=True,
    )


def nvidia_smi() -> str | None:
    try:
        return subprocess.run(
            [
                "nvidia-smi",
                "--query-gpu=name,driver_version,memory.total",
                "--format=csv,noheader",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    except Exception:
        return None


def load_split(
    path: Path,
    split_name: str,
) -> pd.DataFrame:
    if not path.is_file():
        raise FileNotFoundError(
            f"Missing {split_name} split: {path}"
        )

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
        raise RuntimeError(
            f"{split_name} contains null values"
        )
    if frame["sample_id"].duplicated().any():
        raise RuntimeError(
            f"{split_name} contains duplicate sample IDs"
        )
    if frame["url"].duplicated().any():
        raise RuntimeError(
            f"{split_name} contains duplicate URLs"
        )

    labels = sorted(
        int(value)
        for value in frame["label"].unique()
    )
    if not set(labels).issubset({0, 1}):
        raise RuntimeError(
            f"{split_name} has invalid labels: {labels}"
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
) -> dict[str, Any]:
    parts = {
        "train": train,
        "validation": validation,
        "test": test,
    }

    combined = pd.concat(
        parts.values(),
        ignore_index=True,
    )

    if combined["sample_id"].duplicated().any():
        raise RuntimeError(
            "A sample ID appears in more than one split"
        )

    checks = []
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
            count = len(
                set(parts[left][field]).intersection(
                    parts[right][field]
                )
            )
            checks.append(
                {
                    "left_split": left,
                    "right_split": right,
                    "field": field,
                    "overlap_count": count,
                    "passed": count == 0,
                }
            )

    if not all(item["passed"] for item in checks):
        raise RuntimeError(
            "Direct-overlap check failed before training"
        )

    return {
        "total_samples": int(len(combined)),
        "unique_sample_ids": int(
            combined["sample_id"].nunique()
        ),
        "checks": checks,
    }


def resolve_model_revision(
    model_name: str,
    requested_revision: str,
) -> str:
    info = HfApi().model_info(
        repo_id=model_name,
        revision=requested_revision,
    )
    if not info.sha:
        raise RuntimeError(
            f"Could not resolve a commit SHA for {model_name}"
        )
    return str(info.sha)


def tokenize_frame(
    frame: pd.DataFrame,
    tokenizer: Any,
    max_length: int,
) -> tuple[Dataset, float, list[str]]:
    dataset = Dataset.from_pandas(
        frame[["url", "label"]],
        preserve_index=False,
    )

    def tokenize_batch(batch: dict[str, Any]) -> dict[str, Any]:
        return tokenizer(
            batch["url"],
            padding="max_length",
            truncation=True,
            max_length=max_length,
        )

    started = time.perf_counter()
    dataset = dataset.map(
        tokenize_batch,
        batched=True,
        batch_size=1000,
        load_from_cache_file=False,
        desc="Tokenizing URLs",
    )
    elapsed = time.perf_counter() - started

    model_inputs = [
        column
        for column in tokenizer.model_input_names
        if column in dataset.column_names
    ]
    format_columns = model_inputs + ["label"]

    dataset.set_format(
        type="torch",
        columns=format_columns,
    )
    return dataset, elapsed, model_inputs


def metric_bundle(
    labels: np.ndarray,
    predictions: np.ndarray,
    positive_probabilities: np.ndarray,
) -> dict[str, float | int]:
    matrix = confusion_matrix(
        labels,
        predictions,
        labels=[0, 1],
    )
    tn, fp, fn, tp = [
        int(value) for value in matrix.ravel()
    ]

    specificity = (
        tn / (tn + fp)
        if (tn + fp)
        else 0.0
    )

    return {
        "accuracy": float(
            accuracy_score(labels, predictions)
        ),
        "precision": float(
            precision_score(
                labels,
                predictions,
                zero_division=0,
            )
        ),
        "recall": float(
            recall_score(
                labels,
                predictions,
                zero_division=0,
            )
        ),
        "specificity": float(specificity),
        "f1_score": float(
            f1_score(
                labels,
                predictions,
                zero_division=0,
            )
        ),
        "roc_auc": float(
            roc_auc_score(
                labels,
                positive_probabilities,
            )
        ),
        "average_precision": float(
            average_precision_score(
                labels,
                positive_probabilities,
            )
        ),
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
    }


def model_directory_manifest(
    model_dir: Path,
) -> dict[str, Any]:
    files = []
    for path in sorted(model_dir.rglob("*")):
        if path.is_file():
            files.append(
                {
                    "relative_path": str(
                        path.relative_to(model_dir)
                    ),
                    "size_bytes": path.stat().st_size,
                    "sha256": sha256_file(path),
                }
            )

    return {
        "model_directory": str(model_dir),
        "file_count": len(files),
        "total_size_bytes": int(
            sum(item["size_bytes"] for item in files)
        ),
        "files": files,
    }


def run(args: argparse.Namespace) -> None:
    started_at = utc_now()

    split_root = args.split_root.expanduser().resolve()
    results_dir = args.results_dir.expanduser().resolve()
    models_dir = args.models_dir.expanduser().resolve()
    trainer_dir = args.trainer_dir.expanduser().resolve()
    logs_dir = args.logs_dir.expanduser().resolve()
    cache_dir = (
        args.cache_dir.expanduser().resolve()
        if args.cache_dir is not None
        else None
    )
    script_file = Path(__file__).resolve()

    if not split_root.is_dir():
        raise FileNotFoundError(
            f"Split root not found: {split_root}"
        )
    if args.max_len <= 0:
        raise ValueError("--max-len must be positive")
    if args.epochs <= 0:
        raise ValueError("--epochs must be positive")
    if args.train_batch_size <= 0:
        raise ValueError(
            "--train-batch-size must be positive"
        )
    if args.eval_batch_size <= 0:
        raise ValueError(
            "--eval-batch-size must be positive"
        )
    if not 0.0 <= args.warmup_ratio < 1.0:
        raise ValueError(
            "--warmup-ratio must be in [0, 1)"
        )
    if args.fp16 and args.bf16:
        raise ValueError(
            "Choose at most one of --fp16 and --bf16"
        )

    ensure_empty_dir(results_dir)
    ensure_empty_dir(models_dir)
    ensure_empty_dir(trainer_dir)
    ensure_empty_dir(logs_dir)

    event_log = logs_dir / "events.jsonl"
    running_marker = logs_dir / "_RUNNING.json"

    atomic_write_json(
        running_marker,
        {
            "started_at_utc": started_at,
            "status": "RUNNING",
            "seed": args.seed,
            "model_name": args.model_name,
            "model_label": args.model_label,
        },
    )

    seed_everything(args.seed)

    if not torch.cuda.is_available():
        raise RuntimeError(
            "CUDA is required for the planned Transformer run"
        )

    use_fp16 = bool(args.fp16)
    use_bf16 = bool(
        args.bf16
        and torch.cuda.is_bf16_supported()
    )
    if args.bf16 and not use_bf16:
        raise RuntimeError(
            "BF16 was requested but is not supported"
        )

    split_dir = split_root / f"seed_{args.seed}"
    train_path = split_dir / "train_with_domains.csv"
    validation_path = split_dir / "val_with_domains.csv"
    test_path = split_dir / "test_with_domains.csv"

    train = load_split(train_path, "train")
    validation = load_split(
        validation_path,
        "validation",
    )
    test = load_split(test_path, "test")

    partition_audit = validate_partition(
        train,
        validation,
        test,
    )
    atomic_write_json(
        logs_dir / "partition_audit.json",
        partition_audit,
    )

    resolved_revision = resolve_model_revision(
        args.model_name,
        args.model_revision,
    )

    environment = {
        "created_at_utc": utc_now(),
        "python": sys.version,
        "platform": platform.platform(),
        "torch": torch.__version__,
        "transformers": transformers.__version__,
        "datasets": package_version("datasets"),
        "accelerate": package_version("accelerate"),
        "huggingface_hub": package_version(
            "huggingface-hub"
        ),
        "tokenizers": package_version("tokenizers"),
        "safetensors": package_version("safetensors"),
        "numpy": np.__version__,
        "pandas": pd.__version__,
        "scikit_learn": package_version(
            "scikit-learn"
        ),
        "cuda_available": torch.cuda.is_available(),
        "torch_cuda_version": torch.version.cuda,
        "cudnn_version": (
            torch.backends.cudnn.version()
            if torch.backends.cudnn.is_available()
            else None
        ),
        "gpu_name": torch.cuda.get_device_name(0),
        "gpu_capability": list(
            torch.cuda.get_device_capability(0)
        ),
        "nvidia_smi": nvidia_smi(),
        "fp16": use_fp16,
        "bf16": use_bf16,
        "deterministic_algorithms_warn_only": True,
    }
    atomic_write_json(
        logs_dir / "environment.json",
        environment,
    )

    run_config = {
        "created_at_utc": utc_now(),
        "command": shlex.join(sys.argv),
        "script_file": str(script_file),
        "script_sha256": sha256_file(script_file),
        "split_root": str(split_root),
        "split_hashes": {
            "train": sha256_file(train_path),
            "validation": sha256_file(validation_path),
            "test": sha256_file(test_path),
        },
        "seed": args.seed,
        "model_name": args.model_name,
        "model_label": args.model_label,
        "requested_model_revision":
            args.model_revision,
        "resolved_model_revision":
            resolved_revision,
        "max_len": args.max_len,
        "epochs": args.epochs,
        "train_batch_size":
            args.train_batch_size,
        "eval_batch_size":
            args.eval_batch_size,
        "learning_rate": args.learning_rate,
        "weight_decay": args.weight_decay,
        "warmup_ratio": args.warmup_ratio,
        "gradient_accumulation_steps":
            args.gradient_accumulation_steps,
        "max_grad_norm": args.max_grad_norm,
        "num_workers": args.num_workers,
        "logging_steps": args.logging_steps,
        "save_total_limit":
            args.save_total_limit,
        "fp16": use_fp16,
        "bf16": use_bf16,
        "best_model_selection": {
            "dataset": "validation",
            "metric": "f1",
            "greater_is_better": True,
            "evaluation_strategy": "epoch",
            "save_strategy": "epoch",
        },
        "test_usage": (
            "The test split is evaluated once after training. "
            "It is not used for model selection, "
            "threshold tuning, or hyperparameter tuning."
        ),
        "timing_scope": (
            "Trainer.predict elapsed time is a preliminary "
            "full-test evaluation measurement, not formal "
            "single-sample or end-to-end latency."
        ),
    }
    atomic_write_json(
        logs_dir / "run_config.json",
        run_config,
    )

    append_event(
        event_log,
        {
            "timestamp_utc": utc_now(),
            "event": "model_revision_resolved",
            "model_name": args.model_name,
            "resolved_revision": resolved_revision,
        },
    )

    tokenizer_started = time.perf_counter()
    tokenizer = AutoTokenizer.from_pretrained(
        args.model_name,
        revision=resolved_revision,
        cache_dir=(
            str(cache_dir)
            if cache_dir is not None
            else None
        ),
        use_fast=True,
        trust_remote_code=False,
    )
    tokenizer_load_sec = (
        time.perf_counter() - tokenizer_started
    )

    tokenized = {}
    tokenization_times = {}
    model_input_names = None

    for split_name, frame in (
        ("train", train),
        ("validation", validation),
        ("test", test),
    ):
        (
            tokenized_dataset,
            elapsed,
            current_model_inputs,
        ) = tokenize_frame(
            frame,
            tokenizer,
            args.max_len,
        )
        tokenized[split_name] = tokenized_dataset
        tokenization_times[split_name] = elapsed

        if model_input_names is None:
            model_input_names = current_model_inputs
        elif model_input_names != current_model_inputs:
            raise RuntimeError(
                "Tokenizer model inputs differ across splits"
            )

    atomic_write_json(
        logs_dir / "tokenization_report.json",
        {
            "tokenizer_load_sec": tokenizer_load_sec,
            "tokenizer_class":
                tokenizer.__class__.__name__,
            "is_fast": bool(tokenizer.is_fast),
            "model_input_names":
                model_input_names,
            "max_length": args.max_len,
            "padding": "max_length",
            "truncation": True,
            "times_sec": tokenization_times,
            "sample_counts": {
                "train": len(train),
                "validation": len(validation),
                "test": len(test),
            },
        },
    )

    model_load_started = time.perf_counter()
    model, loading_info = (
        AutoModelForSequenceClassification.from_pretrained(
            args.model_name,
            revision=resolved_revision,
            cache_dir=(
                str(cache_dir)
                if cache_dir is not None
                else None
            ),
            num_labels=2,
            trust_remote_code=False,
            output_loading_info=True,
        )
    )
    model_load_sec = (
        time.perf_counter() - model_load_started
    )

    total_parameters = int(
        sum(parameter.numel() for parameter in model.parameters())
    )
    trainable_parameters = int(
        sum(
            parameter.numel()
            for parameter in model.parameters()
            if parameter.requires_grad
        )
    )

    atomic_write_json(
        logs_dir / "model_loading_info.json",
        {
            "model_load_sec": model_load_sec,
            "model_class": model.__class__.__name__,
            "total_parameters": total_parameters,
            "trainable_parameters": trainable_parameters,
            "missing_keys": loading_info.get(
                "missing_keys",
                [],
            ),
            "unexpected_keys": loading_info.get(
                "unexpected_keys",
                [],
            ),
            "mismatched_keys": loading_info.get(
                "mismatched_keys",
                [],
            ),
            "error_msgs": loading_info.get(
                "error_msgs",
                [],
            ),
        },
    )

    # Integrated preflight: one no-gradient forward pass before training.
    preflight_batch = {
        name: tokenized["train"][0][name].unsqueeze(0)
        for name in model_input_names
    }
    model.eval()
    with torch.no_grad():
        preflight_output = model(**preflight_batch)
    if tuple(preflight_output.logits.shape) != (1, 2):
        raise RuntimeError(
            "Unexpected preflight logits shape: "
            f"{tuple(preflight_output.logits.shape)}"
        )
    del preflight_batch, preflight_output
    gc.collect()

    training_kwargs = dict(
        output_dir=str(trainer_dir),
        learning_rate=args.learning_rate,
        per_device_train_batch_size=
            args.train_batch_size,
        per_device_eval_batch_size=
            args.eval_batch_size,
        num_train_epochs=args.epochs,
        weight_decay=args.weight_decay,
        warmup_ratio=args.warmup_ratio,
        gradient_accumulation_steps=
            args.gradient_accumulation_steps,
        max_grad_norm=args.max_grad_norm,
        lr_scheduler_type="linear",
        optim="adamw_torch",
        save_strategy="epoch",
        logging_strategy="steps",
        logging_steps=args.logging_steps,
        load_best_model_at_end=True,
        metric_for_best_model="f1",
        greater_is_better=True,
        save_total_limit=args.save_total_limit,
        save_safetensors=True,
        report_to="none",
        fp16=use_fp16,
        bf16=use_bf16,
        dataloader_num_workers=args.num_workers,
        seed=args.seed,
        data_seed=args.seed,
        full_determinism=True,
        tf32=False,
        remove_unused_columns=True,
    )

    try:
        training_arguments = TrainingArguments(
            eval_strategy="epoch",
            **training_kwargs,
        )
    except TypeError:
        training_arguments = TrainingArguments(
            evaluation_strategy="epoch",
            **training_kwargs,
        )

    def compute_metrics(
        evaluation_prediction: Any,
    ) -> dict[str, float]:
        logits = evaluation_prediction.predictions
        labels = evaluation_prediction.label_ids
        probabilities = softmax(
            logits,
            axis=1,
        )[:, 1]
        predictions = np.argmax(
            logits,
            axis=1,
        )
        metrics = metric_bundle(
            labels,
            predictions,
            probabilities,
        )
        return {
            "accuracy": metrics["accuracy"],
            "precision": metrics["precision"],
            "recall": metrics["recall"],
            "specificity": metrics["specificity"],
            "f1": metrics["f1_score"],
            "roc_auc": metrics["roc_auc"],
            "average_precision":
                metrics["average_precision"],
        }

    try:
        trainer = Trainer(
            model=model,
            args=training_arguments,
            train_dataset=tokenized["train"],
            eval_dataset=tokenized["validation"],
            processing_class=tokenizer,
            compute_metrics=compute_metrics,
        )
    except TypeError:
        trainer = Trainer(
            model=model,
            args=training_arguments,
            train_dataset=tokenized["train"],
            eval_dataset=tokenized["validation"],
            tokenizer=tokenizer,
            compute_metrics=compute_metrics,
        )

    append_event(
        event_log,
        {
            "timestamp_utc": utc_now(),
            "event": "training_started",
        },
    )

    torch.cuda.reset_peak_memory_stats()
    training_started = time.perf_counter()
    train_output = trainer.train()
    model_train_sec = time.perf_counter() - training_started
    torch.cuda.synchronize()

    append_event(
        event_log,
        {
            "timestamp_utc": utc_now(),
            "event": "training_completed",
            "model_train_sec": model_train_sec,
            "best_checkpoint":
                trainer.state.best_model_checkpoint,
            "best_metric": trainer.state.best_metric,
        },
    )

    atomic_write_json(
        logs_dir / "trainer_log_history.json",
        trainer.state.log_history,
    )
    atomic_write_json(
        logs_dir / "trainer_state_summary.json",
        {
            "best_model_checkpoint":
                trainer.state.best_model_checkpoint,
            "best_metric": trainer.state.best_metric,
            "global_step": trainer.state.global_step,
            "epoch": trainer.state.epoch,
            "train_output_metrics":
                train_output.metrics,
        },
    )

    validation_metrics = trainer.evaluate(
        tokenized["validation"],
        metric_key_prefix="validation_best",
    )
    atomic_write_json(
        results_dir / "validation_best_metrics.json",
        validation_metrics,
    )

    torch.cuda.synchronize()
    test_started = time.perf_counter()
    prediction_output = trainer.predict(
        tokenized["test"],
        metric_key_prefix="test",
    )
    torch.cuda.synchronize()
    test_trainer_predict_sec = (
        time.perf_counter() - test_started
    )

    logits = np.asarray(
        prediction_output.predictions,
        dtype=np.float32,
    )
    labels = test["label"].to_numpy(
        dtype=np.int64,
    )
    probabilities = softmax(
        logits,
        axis=1,
    )[:, 1]
    predictions = np.argmax(
        logits,
        axis=1,
    ).astype(np.int64)

    if len(predictions) != len(test):
        raise RuntimeError(
            "Prediction count does not match test size"
        )
    if not np.isfinite(probabilities).all():
        raise RuntimeError(
            "Non-finite probabilities were produced"
        )
    if not (
        (probabilities >= 0.0)
        & (probabilities <= 1.0)
    ).all():
        raise RuntimeError(
            "Probabilities fall outside [0, 1]"
        )

    test_metrics = metric_bundle(
        labels,
        predictions,
        probabilities,
    )

    predictions_frame = pd.DataFrame(
        {
            "sample_id": test["sample_id"],
            "url": test["url"],
            "hostname": test["hostname"],
            "registered_domain":
                test["registered_domain"],
            "label_true": labels,
            "label_pred": predictions,
            "prob_phishing": probabilities,
            "logit_benign": logits[:, 0],
            "logit_phishing": logits[:, 1],
        }
    )
    predictions_path = (
        results_dir / "test_predictions.csv"
    )
    atomic_write_csv(
        predictions_frame,
        predictions_path,
    )

    confusion_path = (
        results_dir / "confusion_matrix.csv"
    )
    atomic_write_csv(
        pd.DataFrame(
            [
                {
                    "tn": test_metrics["tn"],
                    "fp": test_metrics["fp"],
                    "fn": test_metrics["fn"],
                    "tp": test_metrics["tp"],
                }
            ]
        ),
        confusion_path,
    )

    trainer.save_model(str(models_dir))
    tokenizer.save_pretrained(str(models_dir))

    model_manifest = model_directory_manifest(
        models_dir
    )
    atomic_write_json(
        models_dir / "model_manifest.json",
        model_manifest,
    )

    result_row = {
        "seed": args.seed,
        "model": args.model_label,
        "base_model": args.model_name,
        "requested_revision":
            args.model_revision,
        "resolved_revision":
            resolved_revision,
        "train_samples": len(train),
        "validation_samples": len(validation),
        "test_samples": len(test),
        **test_metrics,
        "max_len": args.max_len,
        "epochs": args.epochs,
        "train_batch_size":
            args.train_batch_size,
        "eval_batch_size":
            args.eval_batch_size,
        "learning_rate": args.learning_rate,
        "weight_decay": args.weight_decay,
        "warmup_ratio": args.warmup_ratio,
        "gradient_accumulation_steps":
            args.gradient_accumulation_steps,
        "max_grad_norm": args.max_grad_norm,
        "tokenizer_load_sec":
            tokenizer_load_sec,
        "train_tokenization_sec":
            tokenization_times["train"],
        "validation_tokenization_sec":
            tokenization_times["validation"],
        "test_tokenization_sec":
            tokenization_times["test"],
        "model_load_sec": model_load_sec,
        "model_train_sec": model_train_sec,
        "test_trainer_predict_sec":
            test_trainer_predict_sec,
        "amortized_trainer_predict_ms_per_url": (
            1000.0
            * test_trainer_predict_sec
            / len(test)
        ),
        "parameter_count": total_parameters,
        "trainable_parameter_count":
            trainable_parameters,
        "saved_model_size_bytes":
            model_manifest["total_size_bytes"],
        "best_checkpoint":
            trainer.state.best_model_checkpoint,
        "best_validation_f1":
            trainer.state.best_metric,
        "device": "cuda",
        "gpu_name":
            torch.cuda.get_device_name(0),
        "fp16": use_fp16,
        "bf16": use_bf16,
        "peak_gpu_memory_allocated_bytes": int(
            torch.cuda.max_memory_allocated()
        ),
        "peak_gpu_memory_reserved_bytes": int(
            torch.cuda.max_memory_reserved()
        ),
        "torch_version": torch.__version__,
        "transformers_version":
            transformers.__version__,
        "python_version":
            platform.python_version(),
        "platform": platform.platform(),
    }

    atomic_write_csv(
        pd.DataFrame([result_row]),
        results_dir / "results.csv",
    )
    atomic_write_json(
        results_dir / "results.json",
        result_row,
    )

    result_manifest = {
        "created_at_utc": utc_now(),
        "phase": "transformer_single_run",
        "status": "PASS",
        "result_files": [],
    }

    for root in (
        results_dir,
        models_dir,
        logs_dir,
    ):
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            if path.name in {
                "_RUNNING.json",
                "_SUCCESS.json",
                "_FAILED.json",
                "artifact_manifest.json",
            }:
                continue
            result_manifest["result_files"].append(
                {
                    "path": str(path),
                    "size_bytes": path.stat().st_size,
                    "sha256": sha256_file(path),
                }
            )

    atomic_write_json(
        results_dir / "artifact_manifest.json",
        result_manifest,
    )

    success = {
        "completed_at_utc": utc_now(),
        "phase": "transformer_single_run",
        "status": "PASS",
        "seed": args.seed,
        "model": args.model_label,
        "base_model": args.model_name,
        "resolved_revision":
            resolved_revision,
        "best_checkpoint":
            trainer.state.best_model_checkpoint,
        "best_validation_f1":
            trainer.state.best_metric,
        "test_predictions": str(predictions_path),
        "test_predictions_sha256":
            sha256_file(predictions_path),
        "results_csv": str(
            results_dir / "results.csv"
        ),
        "results_json": str(
            results_dir / "results.json"
        ),
        "model_dir": str(models_dir),
        "model_manifest": str(
            models_dir / "model_manifest.json"
        ),
        "trainer_dir": str(trainer_dir),
        "logs_dir": str(logs_dir),
        "old_transformer_results_used": False,
    }
    atomic_write_json(
        results_dir / "_SUCCESS.json",
        success,
    )

    if running_marker.exists():
        running_marker.unlink()

    append_event(
        event_log,
        {
            "timestamp_utc": utc_now(),
            "event": "run_completed",
            "status": "PASS",
        },
    )

    print(
        json.dumps(
            result_row,
            indent=2,
            ensure_ascii=False,
        )
    )
    print("\nTRANSFORMER RUN STATUS: PASS")
    print("Results:", results_dir / "results.csv")
    print("Predictions:", predictions_path)
    print("Model:", models_dir)
    print("Trainer checkpoints:", trainer_dir)

    from training_docx_reporter import export_transformer_docx

    docx_paths = export_transformer_docx(result_row)
    for dp in docx_paths:
        print("DOCX Report:", dp.resolve())


def main() -> None:
    args = parse_args()
    try:
        run(args)
    except Exception as exc:
        try:
            logs_dir = args.logs_dir.expanduser().resolve()
            logs_dir.mkdir(parents=True, exist_ok=True)
            atomic_write_json(
                logs_dir / "_FAILED.json",
                {
                    "failed_at_utc": utc_now(),
                    "status": "FAIL",
                    "exception_type":
                        exc.__class__.__name__,
                    "exception": str(exc),
                    "traceback": traceback.format_exc(),
                },
            )
        except Exception:
            pass
        raise


if __name__ == "__main__":
    main()
