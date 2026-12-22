#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fine-tune lightweight DistilBERT on the audited domain-aware Quishing split
with scheme+www debiasing for deployment in the Quishing Web Scanner.

Why scheme+www debiasing?
- In malicious_phish.csv (data/splits_domain/seed_42/train.csv), 99.4% of benign
  URLs lack HTTPS (0.6% https://) and 96.8% lack www. (3.2% www.), whereas
  phishing URLs have 8.3% https:// and 39.3% www. (~12-14x higher).
- Stripping the spurious `https?://(www.)?` prefix before tokenization prevents
  DistilBERT from falsely flagging modern benign `https://www.*` URLs as phishing.

Reuses:
- 01_build_dataset_clean.py (data/cleaned/dataset_all.csv)
- 04_build_domain_split_revised.py (data/splits_domain/seed_42/*.csv)
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

# Avoid shadowing HuggingFace `datasets` package with the local `./datasets` folder.
_THIS_DIR = Path(__file__).resolve().parent
sys.path = [p for p in sys.path if Path(p or ".").resolve() != _THIS_DIR]

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from scipy.optimize import minimize_scalar
from scipy.special import expit, softmax
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    log_loss,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import FeatureUnion, Pipeline
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    DataCollatorWithPadding,
    Trainer,
    TrainingArguments,
    set_seed,
)

SCHEME_WWW_RE = re.compile(r"^https?://(?:www\.)?", re.IGNORECASE)


def canonicalize_for_model(url: str) -> str:
    return SCHEME_WWW_RE.sub("", str(url).strip().lower())


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def ensure_cleaned_and_split(
    raw_csv: Path,
    cleaned_dir: Path,
    splits_dir: Path,
    seed: int = 42,
) -> Path:
    dataset_all = cleaned_dir / "dataset_all.csv"
    if not (cleaned_dir / "_SUCCESS.json").exists() or not dataset_all.exists():
        print("[1/3] Running 01_build_dataset_clean.py...", flush=True)
        subprocess.run(
            [
                sys.executable,
                "01_build_dataset_clean.py",
                "--input",
                str(raw_csv),
                "--out-dir",
                str(cleaned_dir),
                "--benign-sample-size",
                "100000",
                "--random-state",
                str(seed),
            ],
            check=True,
        )

    seed_dir = splits_dir / f"seed_{seed}"
    if not (splits_dir / "_SUCCESS.json").exists() or not (seed_dir / "test.csv").exists():
        print("[2/3] Running 04_build_domain_split_revised.py...", flush=True)
        subprocess.run(
            [
                sys.executable,
                "04_build_domain_split_revised.py",
                "--input",
                str(dataset_all),
                "--out-dir",
                str(splits_dir),
                "--seeds",
                str(seed),
            ],
            check=True,
        )
    return seed_dir


def host_hits_domains(url: str, domain_set: set[str]) -> bool:
    host = (urlsplit(str(url)).hostname or "").lower()
    if not host:
        return True
    parts = host.split(".")
    for i in range(len(parts)):
        if ".".join(parts[i:]) in domain_set:
            return True
    return False


def load_disjoint_extra_benign(
    cleaned_dir: Path,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame,
    train_urls_stripped: set[str],
) -> pd.DataFrame:
    extra_path = cleaned_dir / "benign_not_sampled.csv"
    if not extra_path.exists():
        return pd.DataFrame(columns=["url", "label", "s"])
    vt_doms = set(val_df["registered_domain"].astype(str).str.lower()).union(
        set(test_df["registered_domain"].astype(str).str.lower())
    )
    be = pd.read_csv(extra_path)
    be["url"] = be["canonical_url"].fillna(be["url"])
    be = be[~be["url"].map(lambda u: host_hits_domains(u, vt_doms))].copy()
    be["s"] = be["url"].map(canonicalize_for_model)
    be = be[~be["s"].isin(train_urls_stripped)].copy()
    be["label"] = 0
    return be[["url", "label", "s"]].reset_index(drop=True)


def sample_length_matched(
    df_with_s: pd.DataFrame,
    max_rows: int,
    seed: int,
    benign_to_phish_ratio: float = 1.0,
) -> pd.DataFrame:
    """Sample benign and phishing with matched length-bin proportions to prevent length shortcuts."""
    work = df_with_s.copy()
    work["len_bin"] = pd.cut(work["s"].str.len(), bins=[0, 25, 35, 50, 80, 100000], labels=False)
    p_all = work[work["label"] == 1]
    b_all = work[work["label"] == 0]
    if max_rows <= 0:
        # Full pool mode (used for TF-IDF): match each bin up to ratio * phishing count
        parts = []
        for b_id in sorted(work["len_bin"].dropna().unique()):
            sub1 = p_all[p_all["len_bin"] == b_id]
            sub0 = b_all[b_all["len_bin"] == b_id]
            n0 = min(len(sub0), int(round(len(sub1) * benign_to_phish_ratio)))
            if n0 > 0:
                parts.append(sub0.sample(n=n0, random_state=seed))
            if len(sub1) > 0:
                parts.append(sub1)
        return pd.concat(parts, ignore_index=True).sample(frac=1.0, random_state=seed).reset_index(drop=True)

    target_p = int(round(max_rows / (1.0 + benign_to_phish_ratio)))
    target_b = max_rows - target_p
    bin_counts = p_all["len_bin"].value_counts().sort_index()
    bin_fracs = bin_counts / max(1, bin_counts.sum())
    parts = []
    for b_id, frac in bin_fracs.items():
        sub1 = p_all[p_all["len_bin"] == b_id]
        sub0 = b_all[b_all["len_bin"] == b_id]
        want1 = min(len(sub1), max(1, int(round(target_p * frac))))
        want0 = min(len(sub0), max(1, int(round(target_b * frac))))
        if want0 > 0:
            parts.append(sub0.sample(n=want0, random_state=seed))
        if want1 > 0:
            parts.append(sub1.sample(n=want1, random_state=seed))
    return pd.concat(parts, ignore_index=True).sample(frac=1.0, random_state=seed).reset_index(drop=True)


def apply_truncation_augmentation(
    urls: list[str],
    prob: float,
    seed: int,
) -> list[str]:
    """Randomly simulate QR pandas 36-48 char '...' truncation equally across classes."""
    if prob <= 0:
        return urls
    rng = np.random.default_rng(seed)
    out: list[str] = []
    for u in urls:
        if len(u) > 42 and rng.random() < prob:
            cut = int(rng.integers(32, 49))
            out.append(u[:cut] + "...")
        else:
            out.append(u)
    return out


def stratified_cap(df: pd.DataFrame, max_rows: int, seed: int) -> pd.DataFrame:
    if max_rows <= 0 or len(df) <= max_rows:
        return df.reset_index(drop=True)
    half = max_rows // 2
    b = df[df["label"] == 0]
    p = df[df["label"] == 1]
    b_take = min(len(b), half)
    p_take = min(len(p), max_rows - b_take)
    sampled = pd.concat(
        [
            b.sample(n=b_take, random_state=seed),
            p.sample(n=p_take, random_state=seed),
        ],
        ignore_index=True,
    ).sample(frac=1.0, random_state=seed)
    return sampled.reset_index(drop=True)


def compute_metrics_arrays(logits: np.ndarray, labels: np.ndarray) -> dict[str, float]:
    preds = np.argmax(logits, axis=1)
    probs = softmax(logits, axis=1)[:, 1]
    tn, fp, fn, tp = confusion_matrix(labels, preds, labels=[0, 1]).ravel()
    spec = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    return {
        "accuracy": float(accuracy_score(labels, preds)),
        "precision": float(precision_score(labels, preds, zero_division=0)),
        "recall": float(recall_score(labels, preds, zero_division=0)),
        "specificity": float(spec),
        "f1": float(f1_score(labels, preds, zero_division=0)),
        "roc_auc": float(roc_auc_score(labels, probs)),
        "average_precision": float(average_precision_score(labels, probs)),
    }


def extract_top_block_inputs(
    model: AutoModelForSequenceClassification,
    tokenizer: AutoTokenizer,
    urls: list[str],
    labels: list[int],
    max_len: int,
    unfreeze_from_layer: int = 4,
    batch_size: int = 64,
    seed: int = 42,
) -> list[tuple[torch.Tensor, torch.Tensor, torch.Tensor]]:
    """Run frozen embeddings + layers 0..(unfreeze_from_layer-1) with length-bucketed dynamic padding."""
    model.eval()
    rng = np.random.default_rng(seed)
    # Sort by length + small jitter so minibatches have near-minimal padding without strict static grouping
    order = np.argsort([len(u) + float(rng.uniform(-4.0, 4.0)) for u in urls])
    cached_batches: list[tuple[torch.Tensor, torch.Tensor, torch.Tensor]] = []
    with torch.no_grad():
        for i in range(0, len(order), batch_size):
            idx = order[i : i + batch_size]
            batch_urls = [urls[int(j)] for j in idx]
            batch_y = torch.tensor([int(labels[int(j)]) for j in idx], dtype=torch.long)
            enc = tokenizer(
                batch_urls,
                truncation=True,
                padding=True,
                max_length=max_len,
                return_tensors="pt",
            )
            out = model.distilbert(**enc, output_hidden_states=True)
            h_in = out.hidden_states[unfreeze_from_layer].detach().cpu().clone()
            mask = (enc["attention_mask"][:, None, None, :] == 1).cpu().clone()
            cached_batches.append((h_in, mask, batch_y))
    return cached_batches


def forward_top_blocks(
    model: AutoModelForSequenceClassification,
    h: torch.Tensor,
    ext_mask: torch.Tensor,
    unfreeze_from_layer: int = 4,
) -> torch.Tensor:
    for layer_idx in range(unfreeze_from_layer, len(model.distilbert.transformer.layer)):
        h = model.distilbert.transformer.layer[layer_idx](h, attention_mask=ext_mask)
    pooled = torch.relu(model.pre_classifier(h[:, 0]))
    pooled = model.dropout(pooled)
    return model.classifier(pooled)


def train_fast_cpu_top_block(
    model: AutoModelForSequenceClassification,
    tokenizer: AutoTokenizer,
    train_urls: list[str],
    train_labels: list[int],
    val_urls: list[str],
    val_labels: list[int],
    max_len: int,
    epochs: int,
    lr: float,
    unfreeze_from_layer: int = 4,
    seed: int = 42,
) -> None:
    torch.set_num_threads(min(8, os.cpu_count() or 4))
    print(
        f"  Caching DistilBERT layers 0..{unfreeze_from_layer-1} with dynamic padding "
        f"(threads={torch.get_num_threads()})...",
        flush=True,
    )
    t_c = time.perf_counter()
    tr_batches = extract_top_block_inputs(
        model, tokenizer, train_urls, train_labels, max_len, unfreeze_from_layer, batch_size=64, seed=seed
    )
    va_batches = extract_top_block_inputs(
        model, tokenizer, val_urls, val_labels, max_len, unfreeze_from_layer, batch_size=64, seed=seed + 1
    )
    print(f"  Cached {len(train_urls)} train + {len(val_urls)} val in {time.perf_counter() - t_c:.1f}s", flush=True)

    for p in model.distilbert.embeddings.parameters():
        p.requires_grad = False
    for layer in model.distilbert.transformer.layer[:unfreeze_from_layer]:
        for p in layer.parameters():
            p.requires_grad = False

    trainable = [p for p in model.parameters() if p.requires_grad]
    optimizer = torch.optim.AdamW(trainable, lr=lr, weight_decay=0.02)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(
        optimizer, T_max=max(1, epochs * len(tr_batches))
    )
    loss_fn = nn.CrossEntropyLoss(label_smoothing=0.05)

    best_score = -1.0
    best_state: dict[str, torch.Tensor] | None = None
    rng = np.random.default_rng(seed)

    for ep in range(1, epochs + 1):
        t_ep = time.perf_counter()
        model.train()
        batch_order = rng.permutation(len(tr_batches))
        ep_loss = 0.0
        for b_idx in batch_order:
            h_b, m_b, y_b = tr_batches[int(b_idx)]
            optimizer.zero_grad()
            logits = forward_top_blocks(model, h_b, m_b, unfreeze_from_layer)
            loss = loss_fn(logits, y_b)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(trainable, 1.0)
            optimizer.step()
            scheduler.step()
            ep_loss += float(loss.item())

        model.eval()
        val_logits_list: list[np.ndarray] = []
        val_y_list: list[np.ndarray] = []
        with torch.inference_mode():
            for h_b, m_b, y_b in va_batches:
                val_logits_list.append(
                    forward_top_blocks(model, h_b, m_b, unfreeze_from_layer).numpy()
                )
                val_y_list.append(y_b.numpy())
        val_logits = np.vstack(val_logits_list)
        va_y = np.concatenate(val_y_list)
        val_m = compute_metrics_arrays(val_logits, va_y)
        bal_acc = 0.5 * (val_m["specificity"] + val_m["recall"])
        print(
            f"  Epoch {ep}/{epochs} ({time.perf_counter()-t_ep:.1f}s) | loss={ep_loss/max(1,len(tr_batches)):.4f} | "
            f"val_acc={val_m['accuracy']:.4f} | val_spec={val_m['specificity']:.4f} | val_f1={val_m['f1']:.4f} | val_auc={val_m['roc_auc']:.4f}",
            flush=True,
        )
        score = 0.5 * val_m["f1"] + 0.5 * bal_acc
        if score > best_score:
            best_score = score
            best_state = copy.deepcopy(model.state_dict())

    if best_state is not None:
        model.load_state_dict(best_state)


def predict_batched(
    model: AutoModelForSequenceClassification,
    tokenizer: AutoTokenizer,
    urls: list[str],
    max_len: int,
    batch_size: int = 64,
) -> np.ndarray:
    model.eval()
    device = next(model.parameters()).device
    logits_all: list[np.ndarray] = []
    with torch.inference_mode():
        for i in range(0, len(urls), batch_size):
            enc = tokenizer(
                urls[i : i + batch_size],
                truncation=True,
                padding=True,
                max_length=max_len,
                return_tensors="pt",
            )
            enc = {k: v.to(device) for k, v in enc.items()}
            logits_all.append(model(**enc).logits.cpu().numpy())
    return np.vstack(logits_all)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Fine-tune DistilBERT with scheme+www debiasing for Web Scanner."
    )
    parser.add_argument(
        "--raw-csv", type=Path, default=Path("malicious_phish.csv/malicious_phish.csv")
    )
    parser.add_argument("--cleaned-dir", type=Path, default=Path("data/cleaned"))
    parser.add_argument("--splits-dir", type=Path, default=Path("data/splits_domain"))
    parser.add_argument(
        "--output-dir", type=Path, default=Path("models/distilbert_quishing")
    )
    parser.add_argument(
        "--trainer-dir", type=Path, default=Path("artifacts/distilbert_trainer")
    )
    parser.add_argument("--model-name", type=str, default="distilbert-base-uncased")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--max-len", type=int, default=72)
    parser.add_argument("--epochs", type=int, default=6)
    parser.add_argument("--max-train-samples", type=int, default=15000)
    parser.add_argument("--max-val-samples", type=int, default=1500)
    parser.add_argument("--max-test-samples", type=int, default=1500)
    parser.add_argument("--benign-ratio", type=float, default=2.0)
    parser.add_argument("--tfidf-benign-ratio", type=float, default=2.2)
    parser.add_argument("--lr", type=float, default=8e-5)
    parser.add_argument("--unfreeze-from-layer", type=int, default=5)
    parser.add_argument("--trunc-aug-prob", type=float, default=0.15)
    parser.add_argument("--full-finetune", action="store_true")
    args = parser.parse_args()

    set_seed(args.seed)
    seed_dir = ensure_cleaned_and_split(
        args.raw_csv, args.cleaned_dir, args.splits_dir, seed=args.seed
    )

    train_full = pd.read_csv(seed_dir / "train_with_domains.csv")
    val_full = pd.read_csv(seed_dir / "val_with_domains.csv")
    test_full = pd.read_csv(seed_dir / "test_with_domains.csv")

    assert len(set(train_full["registered_domain"]) & set(val_full["registered_domain"])) == 0
    assert len(set(train_full["registered_domain"]) & set(test_full["registered_domain"])) == 0
    assert len(set(val_full["registered_domain"]) & set(test_full["registered_domain"])) == 0

    train_full["s"] = train_full["url"].map(canonicalize_for_model)
    val_full["s"] = val_full["url"].map(canonicalize_for_model)
    test_full["s"] = test_full["url"].map(canonicalize_for_model)

    extra_benign_df = load_disjoint_extra_benign(
        args.cleaned_dir, val_full, test_full, set(train_full["s"])
    )
    train_pool = pd.concat(
        [train_full[["url", "label", "s"]], extra_benign_df], ignore_index=True
    )

    # Length-matched benign-majority sampling prevents both short-URL shortcut & neutral-domain FP bias
    train_df = sample_length_matched(
        train_pool, args.max_train_samples, args.seed, benign_to_phish_ratio=args.benign_ratio
    )
    val_df = sample_length_matched(
        val_full[["url", "label", "s"]], args.max_val_samples, args.seed + 1, benign_to_phish_ratio=1.0
    )
    test_df = stratified_cap(test_full, args.max_test_samples, args.seed + 2)

    train_urls = apply_truncation_augmentation(
        train_df["s"].tolist(), args.trunc_aug_prob, args.seed + 10
    )
    val_urls = val_df["s"].tolist()
    test_urls = test_df["s"].tolist()
    train_labels = train_df["label"].astype(int).tolist()
    val_labels = val_df["label"].astype(int).tolist()
    test_labels = np.array(test_df["label"].astype(int).tolist(), dtype=int)

    print(
        f"[3/3] Training {args.model_name} (scheme+www+length debiased, extra_benign={len(extra_benign_df)}) | "
        f"train={len(train_df)}, val={len(val_df)}, test={len(test_df)} | cuda={torch.cuda.is_available()}",
        flush=True,
    )

    try:
        tokenizer = AutoTokenizer.from_pretrained(args.model_name, local_files_only=True)
        model = AutoModelForSequenceClassification.from_pretrained(
            args.model_name,
            num_labels=2,
            id2label={0: "BENIGN", 1: "PHISHING"},
            label2id={"BENIGN": 0, "PHISHING": 1},
            local_files_only=True,
        )
    except Exception:
        tokenizer = AutoTokenizer.from_pretrained(args.model_name)
        model = AutoModelForSequenceClassification.from_pretrained(
            args.model_name,
            num_labels=2,
            id2label={0: "BENIGN", 1: "PHISHING"},
            label2id={"BENIGN": 0, "PHISHING": 1},
        )

    use_cuda = torch.cuda.is_available()
    t0 = time.perf_counter()

    if args.full_finetune or use_cuda:
        class URLTorchDataset(torch.utils.data.Dataset):
            def __init__(self, urls: list[str], labels: list[int]) -> None:
                enc = tokenizer(urls, truncation=True, padding=False, max_length=args.max_len)
                self.input_ids = enc["input_ids"]
                self.attention_mask = enc["attention_mask"]
                self.labels = [int(x) for x in labels]

            def __len__(self) -> int:
                return len(self.labels)

            def __getitem__(self, idx: int) -> dict[str, Any]:
                return {
                    "input_ids": self.input_ids[idx],
                    "attention_mask": self.attention_mask[idx],
                    "labels": self.labels[idx],
                }

        batch_size = 16 if use_cuda else 32
        steps_per_epoch = max(1, len(train_df) // batch_size)
        train_args = TrainingArguments(
            output_dir=str(args.trainer_dir),
            num_train_epochs=float(args.epochs),
            per_device_train_batch_size=batch_size,
            per_device_eval_batch_size=64,
            learning_rate=2e-5,
            weight_decay=0.01,
            warmup_steps=max(1, int(0.1 * steps_per_epoch * args.epochs)),
            fp16=bool(use_cuda),
            eval_strategy="epoch",
            save_strategy="epoch",
            load_best_model_at_end=True,
            metric_for_best_model="f1",
            greater_is_better=True,
            save_total_limit=1,
            report_to="none",
            seed=args.seed,
        )
        trainer = Trainer(
            model=model,
            args=train_args,
            train_dataset=URLTorchDataset(train_urls, train_labels),
            eval_dataset=URLTorchDataset(val_urls, val_labels),
            data_collator=DataCollatorWithPadding(tokenizer),
            compute_metrics=lambda ep: compute_metrics_arrays(ep[0], ep[1]),
        )
        trainer.train()
    else:
        train_fast_cpu_top_block(
            model=model,
            tokenizer=tokenizer,
            train_urls=train_urls,
            train_labels=train_labels,
            val_urls=val_urls,
            val_labels=val_labels,
            max_len=args.max_len,
            epochs=args.epochs,
            lr=args.lr,
            unfreeze_from_layer=args.unfreeze_from_layer,
            seed=args.seed,
        )

    train_sec = time.perf_counter() - t0

    # Fit length-matched benign-majority TF-IDF calibrator (no artificial class_weight inflation)
    print("  Fitting length-matched benign-majority TF-IDF calibrator...", flush=True)
    tfidf_pool = sample_length_matched(
        train_pool, max_rows=0, seed=args.seed, benign_to_phish_ratio=args.tfidf_benign_ratio
    )
    tfidf_pipe = Pipeline([
        (
            "features",
            FeatureUnion([
                ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3, max_features=100000, sublinear_tf=True)),
                ("word", TfidfVectorizer(analyzer="word", token_pattern=r"[a-z0-9\-]+", ngram_range=(1, 2), min_df=3, max_features=50000, sublinear_tf=True)),
            ]),
        ),
        ("clf", LogisticRegression(max_iter=400, C=1.0, n_jobs=-1)),
    ])
    tfidf_pipe.fit(tfidf_pool["s"].tolist(), tfidf_pool["label"].to_numpy())

    val_db_logits = predict_batched(model, tokenizer, val_urls, args.max_len, batch_size=64)
    val_y_arr = np.array(val_labels, dtype=int)
    val_db_diff = val_db_logits[:, 1] - val_db_logits[:, 0]
    temp_res = minimize_scalar(
        lambda t: log_loss(val_y_arr, expit(val_db_diff / t)),
        bounds=(0.5, 5.0),
        method="bounded",
    )
    db_temp = round(float(temp_res.x), 3)
    val_db_probs = softmax(val_db_logits / db_temp, axis=1)[:, 1]
    val_tf_probs = tfidf_pipe.predict_proba(val_urls)[:, 1]
    best_cfg = {"weight": 0.50, "threshold": 0.48, "val_score": -1.0}
    for w in [0.40, 0.50, 0.60, 0.70]:
        blend_v = (1.0 - w) * val_db_probs + w * val_tf_probs
        for thr in [0.42, 0.45, 0.48, 0.50, 0.52]:
            pred_v = (blend_v >= thr).astype(int)
            spec_v = float(((pred_v == 0) & (val_y_arr == 0)).sum() / max(1, (val_y_arr == 0).sum()))
            rec_v = float(((pred_v == 1) & (val_y_arr == 1)).sum() / max(1, (val_y_arr == 1).sum()))
            f1_v = float(f1_score(val_y_arr, pred_v, zero_division=0))
            if rec_v < 0.82:
                continue
            # Prioritize high F1 and high benign specificity
            score_v = 0.60 * f1_v + 0.40 * spec_v
            if score_v > best_cfg["val_score"]:
                best_cfg = {"weight": float(w), "threshold": float(thr), "val_score": float(score_v)}

    cal_w = best_cfg["weight"]
    dec_thr = best_cfg["threshold"]
    print(f"  Calibrated on val: T={db_temp:.3f}, calibrator_weight={cal_w:.2f}, decision_threshold={dec_thr:.2f}", flush=True)

    test_logits = predict_batched(model, tokenizer, test_urls, args.max_len, batch_size=64)
    test_metrics_db = compute_metrics_arrays(test_logits, test_labels)
    test_db_probs = softmax(test_logits / db_temp, axis=1)[:, 1]
    test_tf_probs = tfidf_pipe.predict_proba(test_urls)[:, 1]
    test_blend_probs = (1.0 - cal_w) * test_db_probs + cal_w * test_tf_probs
    preds = (test_blend_probs >= dec_thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(test_labels, preds, labels=[0, 1]).ravel()
    test_metrics = {
        "accuracy": float(accuracy_score(test_labels, preds)),
        "precision": float(precision_score(test_labels, preds, zero_division=0)),
        "recall": float(recall_score(test_labels, preds, zero_division=0)),
        "specificity": float(tn / (tn + fp) if (tn + fp) > 0 else 0.0),
        "f1": float(f1_score(test_labels, preds, zero_division=0)),
        "roc_auc": float(roc_auc_score(test_labels, test_blend_probs)),
        "average_precision": float(average_precision_score(test_labels, test_blend_probs)),
        "standalone_distilbert": test_metrics_db,
    }

    args.output_dir.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(str(args.output_dir))
    tokenizer.save_pretrained(str(args.output_dir))
    joblib.dump(tfidf_pipe, args.output_dir / "tfidf_calibrator.joblib")

    card = {
        "model_name": args.model_name,
        "saved_at_utc": utc_now(),
        "seed": args.seed,
        "max_len": args.max_len,
        "epochs": args.epochs,
        "unfreeze_from_layer": args.unfreeze_from_layer,
        "scheme_www_stripped": True,
        "length_matched_sampling": True,
        "truncation_augmentation_prob": args.trunc_aug_prob,
        "decision_threshold": dec_thr,
        "distilbert_temperature": db_temp,
        "calibrator_weight": cal_w,
        "calibrator_file": "tfidf_calibrator.joblib",
        "train_samples": int(len(train_df)),
        "val_samples": int(len(val_df)),
        "test_samples": int(len(test_df)),
        "domain_disjoint_verified": True,
        "cuda_used": bool(use_cuda),
        "device_name": torch.cuda.get_device_name(0) if use_cuda else "cpu",
        "training_seconds": round(train_sec, 2),
        "test_metrics": test_metrics,
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
    }
    (args.output_dir / "model_card.json").write_text(
        json.dumps(card, indent=2), encoding="utf-8"
    )
    print("\n=== TEST METRICS (DOMAIN-DISJOINT) ===", flush=True)
    print(json.dumps(card, indent=2), flush=True)

    kag_summary: dict[str, Any] | None = None
    kag_path = Path("artifacts/kaggle_multiversion_eval/kaggle_unique_decoded_urls.csv")
    if kag_path.exists():
        kag = pd.read_csv(kag_path)
        print("\n=== EXTERNAL CHECK ON KAGGLE MULTIVERSION QR URLS ===", flush=True)
        kag_all_urls = [canonicalize_for_model(u) for u in kag["normalized_url"].tolist()]
        kag_all_y = (kag["label"] != "benign").astype(int).to_numpy()
        kag_db = softmax(predict_batched(model, tokenizer, kag_all_urls, args.max_len, batch_size=64) / db_temp, axis=1)[:, 1]
        kag_tf = tfidf_pipe.predict_proba(kag_all_urls)[:, 1]
        kag_hy = (1.0 - cal_w) * kag_db + cal_w * kag_tf
        kag_pred = (kag_hy >= dec_thr).astype(int)
        b_mask = kag_all_y == 0
        m_mask = kag_all_y == 1
        b_ok = int((kag_pred[b_mask] == 0).sum())
        m_ok = int((kag_pred[m_mask] == 1).sum())
        samples: list[dict[str, Any]] = []
        for idx in list(np.where(b_mask)[0][:6]) + list(np.where(m_mask)[0][:6]):
            samples.append(
                {
                    "true_label": str(kag["label"].iloc[idx]),
                    "pred_label": "PHISHING" if kag_pred[idx] == 1 else "BENIGN",
                    "p_hybrid": float(kag_hy[idx]),
                    "p_db": float(kag_db[idx]),
                    "url": str(kag["normalized_url"].iloc[idx]),
                }
            )
        kag_summary = {
            "benign_total": int(b_mask.sum()),
            "benign_correct": b_ok,
            "benign_acc": float(b_ok / max(1, b_mask.sum())),
            "malicious_total": int(m_mask.sum()),
            "malicious_correct": m_ok,
            "malicious_acc": float(m_ok / max(1, m_mask.sum())),
            "roc_auc": float(roc_auc_score(kag_all_y, kag_hy)),
            "sample_predictions": samples,
        }
        print(
            f"Kaggle benign (n={int(b_mask.sum())}): Hybrid BENIGN={b_ok}, PHISHING={int(b_mask.sum())-b_ok} | "
            f"Standalone DB BENIGN={int((kag_db[b_mask] < 0.5).sum())}"
        )
        print(
            f"Kaggle malicious (n={int(m_mask.sum())}): Hybrid PHISHING={m_ok}, BENIGN={int(m_mask.sum())-m_ok} | "
            f"Standalone DB PHISHING={int((kag_db[m_mask] >= 0.5).sum())}"
        )
        for s in samples[:8]:
            print(f"  {s['true_label']:9s} -> {s['pred_label']:8s} | hybrid={s['p_hybrid']:.3f} (db={s['p_db']:.3f}) | {s['url']}")

    sys.path.append(str(_THIS_DIR))
    from training_docx_reporter import export_distilbert_web_docx

    docx_paths = export_distilbert_web_docx(card, kag_summary)
    print("\n=== DOCX TRAINING REPORT SAVED ===", flush=True)
    for dp in docx_paths:
        print(f"  DOCX: {dp.resolve()}", flush=True)


if __name__ == "__main__":
    main()
