#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Automatic DOCX training report generator for all Quishing training scripts.

Reuses OOXML building blocks from `13_export_report_docx.py` to generate a
clean Vietnamese Word (.docx) report with metrics tables, embedded matplotlib
figures, Kaggle QR external check results (when available), and cumulative run
history whenever any training script completes.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd


def _load_ooxml_module() -> Any:
    mod_path = Path(__file__).resolve().parent / "13_export_report_docx.py"
    spec = importlib.util.spec_from_file_location("export_report_docx", mod_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load OOXML helpers from {mod_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_OOXML = _load_ooxml_module()

DEFAULT_REPORTS_DIR = Path("reports/training")
DEFAULT_LATEST_DOCX = Path("Bao_cao_huan_luyen_mo_hinh.docx")
HISTORY_JSONL = DEFAULT_REPORTS_DIR / "training_history.jsonl"


def _utc_tag() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


def _fmt_num(val: Any, digits: int = 4) -> str:
    if val is None or (isinstance(val, float) and np.isnan(val)):
        return "N/A"
    try:
        return f"{float(val):.{digits}f}"
    except (TypeError, ValueError):
        return str(val)


def _fmt_pct(val: Any, digits: int = 2) -> str:
    if val is None or (isinstance(val, float) and np.isnan(val)):
        return "N/A"
    try:
        return f"{100.0 * float(val):.{digits}f}%"
    except (TypeError, ValueError):
        return str(val)


def _append_history(entry: dict[str, Any], history_path: Path = HISTORY_JSONL) -> list[dict[str, Any]]:
    history_path.parent.mkdir(parents=True, exist_ok=True)
    existing: list[dict[str, Any]] = []
    if history_path.exists():
        for line in history_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                existing.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    dedup_key = (entry.get("script_tag"), entry.get("saved_at_utc"))
    if not any((r.get("script_tag"), r.get("saved_at_utc")) == dedup_key for r in existing):
        with history_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        existing.append(entry)
    return existing


def _write_docx_package(
    body_xml_parts: list[str],
    images: list[tuple[str, Path]],
    output_paths: list[Path],
) -> None:
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        "<w:body>"
        + "".join(body_xml_parts)
        + '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/>'
        '<w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134" w:header="708" w:footer="708" w:gutter="0"/>'
        "</w:sectPr></w:body></w:document>"
    )

    rels = [
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
    ]
    for rid, img_path in images:
        if img_path.exists():
            rels.append(
                f'<Relationship Id="{rid}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/{img_path.name}"/>'
            )

    doc_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        + "".join(rels)
        + "</Relationships>"
    )

    for out_path in output_paths:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("[Content_Types].xml", _OOXML.CONTENT_TYPES_XML)
            zf.writestr("_rels/.rels", _OOXML.ROOT_RELS_XML)
            zf.writestr("word/styles.xml", _OOXML.STYLES_XML)
            zf.writestr("word/document.xml", doc_xml)
            zf.writestr("word/_rels/document.xml.rels", doc_rels_xml)
            for _, img_path in images:
                if img_path.exists():
                    zf.write(img_path, f"word/media/{img_path.name}")


def _plot_metrics_and_cm(
    fig_metrics_path: Path,
    fig_cm_path: Path | None,
    series_dict: dict[str, dict[str, float]],
    cm: dict[str, int] | None,
    kaggle_summary: dict[str, Any] | None = None,
) -> None:
    metric_keys = [
        ("accuracy", "Accuracy"),
        ("precision", "Precision"),
        ("recall", "Recall"),
        ("specificity", "Specificity"),
        ("f1", "F1-Score"),
        ("roc_auc", "ROC-AUC"),
    ]
    names = list(series_dict.keys())
    x = np.arange(len(metric_keys))
    width = min(0.36, 0.72 / max(1, len(names)))

    fig, ax = plt.subplots(figsize=(8.2, 4.2), dpi=180)
    colors = ["#1F4E79", "#2E8B57", "#D97706", "#7C3AED"]
    for idx, label in enumerate(names):
        vals = [float(series_dict[label].get(k, 0.0) or 0.0) for k, _ in metric_keys]
        offset = (idx - (len(names) - 1) / 2.0) * width
        bars = ax.bar(x + offset, vals, width=width * 0.92, label=label, color=colors[idx % len(colors)])
        for bar, v in zip(bars, vals):
            ax.text(
                bar.get_x() + bar.get_width() / 2.0,
                v + 0.012,
                f"{v:.3f}",
                ha="center",
                va="bottom",
                fontsize=7.5,
            )
    ax.set_xticks(x)
    ax.set_xticklabels([lbl for _, lbl in metric_keys], fontsize=9)
    ax.set_ylim(0.0, 1.08)
    ax.set_ylabel("Giá trị chỉ số", fontsize=9)
    ax.set_title("Kết quả đánh giá trên tập Test tách biệt tên miền", fontsize=11, fontweight="bold", color="#1F4E79")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(frameon=True, fontsize=8.5, loc="lower right")
    fig.tight_layout()
    fig_metrics_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(fig_metrics_path, dpi=180)
    plt.close(fig)

    if fig_cm_path is None or (not cm and not (kaggle_summary and kaggle_summary.get("benign_total"))):
        return

    # Plot Confusion Matrix + optional Kaggle QR comparison
    n_panels = 2 if (kaggle_summary and kaggle_summary.get("benign_total")) else 1
    fig, axes = plt.subplots(1, n_panels, figsize=(4.5 * n_panels, 3.8), dpi=180)
    if n_panels == 1:
        axes = [axes]

    if cm:
        mat = np.array([[cm.get("tn", 0), cm.get("fp", 0)], [cm.get("fn", 0), cm.get("tp", 0)]])
        ax0 = axes[0]
        ax0.imshow(mat, cmap="Blues")
        ax0.set_xticks([0, 1])
        ax0.set_yticks([0, 1])
        ax0.set_xticklabels(["Dự đoán: BENIGN", "Dự đoán: PHISHING"], fontsize=8.5)
        ax0.set_yticklabels(["Thực tế: BENIGN", "Thực tế: PHISHING"], fontsize=8.5)
        thresh = mat.max() / 2.0 if mat.max() > 0 else 0.5
        for i in range(2):
            for j in range(2):
                ax0.text(
                    j,
                    i,
                    f"{mat[i, j]}",
                    ha="center",
                    va="center",
                    fontsize=11,
                    fontweight="bold",
                    color="white" if mat[i, j] > thresh else "#1A1A1A",
                )
        ax0.set_title("Confusion Matrix (Test Set)", fontsize=10, fontweight="bold", color="#1F4E79")

    if n_panels == 2 and kaggle_summary:
        ax1 = axes[1]
        b_ok = int(kaggle_summary.get("benign_correct", 0))
        b_tot = max(1, int(kaggle_summary.get("benign_total", 1)))
        m_ok = int(kaggle_summary.get("malicious_correct", 0))
        m_tot = max(1, int(kaggle_summary.get("malicious_total", 1)))
        cats = [f"Benign QR\n({b_ok}/{b_tot})", f"Malicious QR\n({m_ok}/{m_tot})"]
        accs = [b_ok / b_tot, m_ok / m_tot]
        bars = ax1.bar(cats, accs, color=["#2E8B57", "#1F4E79"], width=0.5)
        for bar, v in zip(bars, accs):
            ax1.text(bar.get_x() + bar.get_width() / 2.0, v + 0.02, f"{v*100:.1f}%", ha="center", fontsize=9, fontweight="bold")
        ax1.set_ylim(0.0, 1.12)
        ax1.set_ylabel("Độ chính xác nhận diện đúng", fontsize=9)
        ax1.set_title("Kiểm chứng ngoài Kaggle Multi-version QR", fontsize=10, fontweight="bold", color="#1F4E79")
        ax1.grid(axis="y", linestyle="--", alpha=0.35)

    fig.tight_layout()
    fig.savefig(fig_cm_path, dpi=180)
    plt.close(fig)


def export_distilbert_web_docx(
    card: dict[str, Any],
    kaggle_summary: dict[str, Any] | None = None,
    reports_dir: Path = DEFAULT_REPORTS_DIR,
    latest_docx: Path = DEFAULT_LATEST_DOCX,
) -> list[Path]:
    """Generate timestamped + latest DOCX reports for `16_train_distilbert_web.py`."""
    saved_at = str(card.get("saved_at_utc") or datetime.now(timezone.utc).isoformat())
    tm = card.get("test_metrics", {})
    db_tm = tm.get("standalone_distilbert") or tm
    cm = card.get("confusion_matrix") or {}

    history_entry = {
        "script_tag": "distilbert_web",
        "saved_at_utc": saved_at,
        "model_name": card.get("model_name", "distilbert-base-uncased"),
        "train_samples": card.get("train_samples"),
        "test_samples": card.get("test_samples"),
        "accuracy": tm.get("accuracy"),
        "f1": tm.get("f1"),
        "specificity": tm.get("specificity"),
        "recall": tm.get("recall"),
        "roc_auc": tm.get("roc_auc"),
        "kaggle_benign_acc": kaggle_summary.get("benign_acc") if kaggle_summary else None,
        "kaggle_malicious_acc": kaggle_summary.get("malicious_acc") if kaggle_summary else None,
        "kaggle_roc_auc": kaggle_summary.get("roc_auc") if kaggle_summary else None,
    }
    history_rows = _append_history(history_entry, reports_dir / "training_history.jsonl")

    run_tag = _utc_tag()
    fig_metrics = reports_dir / "figures" / f"metrics_{run_tag}.png"
    fig_cm = reports_dir / "figures" / f"cm_{run_tag}.png"

    series: dict[str, dict[str, float]] = {}
    if tm.get("standalone_distilbert"):
        series["Hybrid (DistilBERT + TF-IDF)"] = tm
        series["Standalone DistilBERT"] = db_tm
    else:
        series["DistilBERT"] = tm
    _plot_metrics_and_cm(fig_metrics, fig_cm, series, cm, kaggle_summary)

    body: list[str] = []
    body.append(_OOXML.p_text("BÁO CÁO KẾT QUẢ HUẤN LUYỆN MÔ HÌNH PHÁT HIỆN QUISHING", style="Title"))
    body.append(
        _OOXML.p_text(
            f"Mô hình: {card.get('model_name')} | Thời điểm lưu: {saved_at} | Thời gian train: {_fmt_num(card.get('training_seconds'), 1)}s | Thiết bị: {card.get('device_name', 'cpu')}",
            italic=True,
            align="center",
            size_half_pt=18,
            color="555555",
        )
    )

    # 1. Cau hinh huan luyen
    body.append(_OOXML.p_text("1. Cấu hình huấn luyện và tiền xử lý dữ liệu", style="Heading1"))
    cfg_rows = [
        ["Mô hình nền tảng", str(card.get("model_name", ""))],
        ["Seed / Max token length / Epochs", f"{card.get('seed')} / {card.get('max_len')} / {card.get('epochs')}"],
        ["Số tầng mở khóa (unfreeze_from_layer)", str(card.get("unfreeze_from_layer", "5 (layer cuối)"))],
        ["Chuẩn hóa bỏ scheme+www", str(card.get("scheme_www_stripped", True))],
        ["Cân bằng mẫu theo độ dài URL (length_matched)", str(card.get("length_matched_sampling", False))],
        ["Tăng cường mô phỏng cắt ngắn '...'", _fmt_pct(card.get("truncation_augmentation_prob", 0.0), 1)],
        ["Số mẫu Train / Val / Test", f"{card.get('train_samples')} / {card.get('val_samples')} / {card.get('test_samples')}"],
        ["Tách biệt tên miền (domain-disjoint)", str(card.get("domain_disjoint_verified", True))],
        ["Nhiệt độ DistilBERT (T) / Trọng số TF-IDF / Ngưỡng", f"{card.get('distilbert_temperature', 1.0)} / {card.get('calibrator_weight', 0.0)} / {card.get('decision_threshold', 0.5)}"],
    ]
    body.append(_OOXML.p_table(["Tham số", "Giá trị"], cfg_rows, [4200, 5400]))

    # 2. Ket qua tap Test
    body.append(_OOXML.p_text("2. Kết quả đánh giá trên tập Test tách biệt tên miền", style="Heading1"))
    eval_rows = []
    if tm.get("standalone_distilbert"):
        eval_rows.append([
            "Hybrid (DistilBERT + TF-IDF Calibrator)",
            _fmt_num(tm.get("accuracy")),
            _fmt_num(tm.get("precision")),
            _fmt_num(tm.get("recall")),
            _fmt_num(tm.get("specificity")),
            _fmt_num(tm.get("f1")),
            _fmt_num(tm.get("roc_auc")),
        ])
    eval_rows.append([
        "Standalone DistilBERT",
        _fmt_num(db_tm.get("accuracy")),
        _fmt_num(db_tm.get("precision")),
        _fmt_num(db_tm.get("recall")),
        _fmt_num(db_tm.get("specificity")),
        _fmt_num(db_tm.get("f1")),
        _fmt_num(db_tm.get("roc_auc")),
    ])
    body.append(
        _OOXML.p_table(
            ["Phiên bản mô hình", "Accuracy", "Precision", "Recall", "Specificity", "F1", "ROC-AUC"],
            eval_rows,
            [3000, 1100, 1100, 1100, 1100, 1100, 1100],
            right_align_cols={1, 2, 3, 4, 5, 6},
        )
    )
    if cm:
        body.append(
            _OOXML.p_text(
                f"Ma trận nhầm lẫn trên tập Test (n={card.get('test_samples')}): TN={cm.get('tn')}, FP={cm.get('fp')}, FN={cm.get('fn')}, TP={cm.get('tp')}.",
                italic=True,
                size_half_pt=20,
            )
        )

    images: list[tuple[str, Path]] = []
    if fig_metrics.exists():
        images.append(("rId2", fig_metrics))
        body.append(_OOXML.p_image("rId2", 1, fig_metrics, max_width_inches=6.1))
    if fig_cm.exists():
        images.append(("rId3", fig_cm))
        body.append(_OOXML.p_image("rId3", 2, fig_cm, max_width_inches=6.1))

    # 3. Ket qua Kaggle QR
    if kaggle_summary:
        body.append(_OOXML.p_text("3. Kiểm chứng trên tập ảnh QR thực tế Kaggle Multi-version", style="Heading1"))
        k_rows = [
            [
                "Benign QR",
                str(kaggle_summary.get("benign_total", 0)),
                str(kaggle_summary.get("benign_correct", 0)),
                str(int(kaggle_summary.get("benign_total", 0)) - int(kaggle_summary.get("benign_correct", 0))),
                _fmt_pct(kaggle_summary.get("benign_acc")),
            ],
            [
                "Malicious QR",
                str(kaggle_summary.get("malicious_total", 0)),
                str(kaggle_summary.get("malicious_correct", 0)),
                str(int(kaggle_summary.get("malicious_total", 0)) - int(kaggle_summary.get("malicious_correct", 0))),
                _fmt_pct(kaggle_summary.get("malicious_acc")),
            ],
        ]
        body.append(
            _OOXML.p_table(
                ["Nhóm nhãn", "Tổng URL", "Dự đoán đúng", "Dự đoán sai", "Độ chính xác"],
                k_rows,
                [2400, 1800, 1800, 1800, 1800],
                right_align_cols={1, 2, 3, 4},
            )
        )
        if kaggle_summary.get("roc_auc") is not None:
            body.append(
                _OOXML.p_text(
                    f"ROC-AUC tổng thể trên 87 URL QR duy nhất của Kaggle: {_fmt_num(kaggle_summary.get('roc_auc'))}.",
                    bold=True,
                )
            )
        samples = kaggle_summary.get("sample_predictions") or []
        if samples:
            body.append(_OOXML.p_text("Một số URL mẫu kiểm chứng trên Kaggle:", style="Heading2"))
            s_rows = [
                [
                    str(s.get("true_label", "")),
                    str(s.get("pred_label", "")),
                    _fmt_num(s.get("p_hybrid"), 3),
                    _fmt_num(s.get("p_db"), 3),
                    str(s.get("url", ""))[:62],
                ]
                for s in samples[:12]
            ]
            body.append(_OOXML.p_table(["Nhãn gốc", "Dự đoán", "P(Hybrid)", "P(DB)", "URL"], s_rows, [1200, 1300, 1100, 1000, 5000], {2, 3}))

    # 4. Lich su huan luyen
    body.append(_OOXML.p_text("4. Lịch sử các lần huấn luyện đã ghi nhận", style="Heading1"))
    hist_tail = history_rows[-10:]
    h_rows = [
        [
            str(r.get("saved_at_utc", ""))[:19].replace("T", " "),
            str(r.get("script_tag", "")),
            str(r.get("train_samples", "")),
            _fmt_num(r.get("accuracy")),
            _fmt_num(r.get("f1")),
            _fmt_num(r.get("roc_auc")),
            _fmt_pct(r.get("kaggle_benign_acc"), 1) if r.get("kaggle_benign_acc") is not None else "-",
            _fmt_pct(r.get("kaggle_malicious_acc"), 1) if r.get("kaggle_malicious_acc") is not None else "-",
        ]
        for r in hist_tail
    ]
    body.append(
        _OOXML.p_table(
            ["Thời điểm (UTC)", "Loại train", "Train N", "Test Acc", "Test F1", "Test AUC", "Kag Ben", "Kag Mal"],
            h_rows,
            [1850, 1350, 900, 1050, 1050, 1100, 1150, 1150],
            right_align_cols={2, 3, 4, 5, 6, 7},
        )
    )

    timestamped_docx = reports_dir / f"Bao_cao_huan_luyen_distilbert_web_{run_tag}.docx"
    targets = [timestamped_docx, latest_docx]
    _write_docx_package(body, images, targets)
    return targets


def export_baselines_docx(
    summary_csv: Path,
    results_csv: Path,
    reports_dir: Path = DEFAULT_REPORTS_DIR,
    latest_docx: Path = DEFAULT_LATEST_DOCX,
) -> list[Path]:
    """Generate DOCX report when `05_train_baselines_revised.py` finishes."""
    sum_df = pd.read_csv(summary_csv)
    res_df = pd.read_csv(results_csv)
    now_iso = datetime.now(timezone.utc).isoformat()
    run_tag = _utc_tag()

    fig_metrics = reports_dir / "figures" / f"baselines_metrics_{run_tag}.png"
    series: dict[str, dict[str, float]] = {}
    for _, r in sum_df.iterrows():
        mname = str(r.get("model", "Model"))
        series[mname] = {
            "accuracy": float(r.get("accuracy_mean", 0.0)),
            "precision": float(r.get("precision_mean", 0.0)),
            "recall": float(r.get("recall_mean", 0.0)),
            "specificity": float(r.get("specificity_mean", 0.0)),
            "f1": float(r.get("f1_mean", 0.0)),
            "roc_auc": float(r.get("roc_auc_mean", 0.0)),
        }
    _plot_metrics_and_cm(fig_metrics, None, series, None, None)

    for _, r in sum_df.iterrows():
        _append_history(
            {
                "script_tag": f"baseline_{r.get('model')}",
                "saved_at_utc": now_iso,
                "model_name": str(r.get("model")),
                "train_samples": int(res_df[res_df["model"] == r.get("model")]["train_samples"].iloc[0]) if "train_samples" in res_df.columns else None,
                "test_samples": int(res_df[res_df["model"] == r.get("model")]["test_samples"].iloc[0]) if "test_samples" in res_df.columns else None,
                "accuracy": r.get("accuracy_mean"),
                "f1": r.get("f1_mean"),
                "specificity": r.get("specificity_mean"),
                "recall": r.get("recall_mean"),
                "roc_auc": r.get("roc_auc_mean"),
            },
            reports_dir / "training_history.jsonl",
        )

    body: list[str] = [
        _OOXML.p_text("BÁO CÁO KẾT QUẢ HUẤN LUYỆN CÁC MÔ HÌNH BASELINE (TF-IDF)", style="Title"),
        _OOXML.p_text(f"Thời điểm hoàn tất: {now_iso} | Tổng số lượt chạy: {len(res_df)}", italic=True, align="center", size_half_pt=18, color="555555"),
        _OOXML.p_text("1. Bảng tổng hợp đa seed (Mean ± Std)", style="Heading1"),
    ]
    rows = [
        [
            str(r["model"]),
            f"{_fmt_num(r.get('accuracy_mean'))} ± {_fmt_num(r.get('accuracy_std'))}",
            f"{_fmt_num(r.get('precision_mean'))} ± {_fmt_num(r.get('precision_std'))}",
            f"{_fmt_num(r.get('recall_mean'))} ± {_fmt_num(r.get('recall_std'))}",
            f"{_fmt_num(r.get('f1_mean'))} ± {_fmt_num(r.get('f1_std'))}",
            f"{_fmt_num(r.get('roc_auc_mean'))} ± {_fmt_num(r.get('roc_auc_std'))}",
        ]
        for _, r in sum_df.iterrows()
    ]
    body.append(_OOXML.p_table(["Mô hình", "Accuracy", "Precision", "Recall", "F1-Score", "ROC-AUC"], rows, [2100, 1500, 1500, 1500, 1500, 1500]))
    images: list[tuple[str, Path]] = []
    if fig_metrics.exists():
        images.append(("rId2", fig_metrics))
        body.append(_OOXML.p_image("rId2", 1, fig_metrics, max_width_inches=6.1))

    timestamped = reports_dir / f"Bao_cao_huan_luyen_baselines_{run_tag}.docx"
    targets = [timestamped, latest_docx]
    _write_docx_package(body, images, targets)
    return targets


def export_transformer_docx(
    result_row: dict[str, Any],
    reports_dir: Path = DEFAULT_REPORTS_DIR,
    latest_docx: Path = DEFAULT_LATEST_DOCX,
) -> list[Path]:
    """Generate DOCX report when `06_train_transformer_revised.py` finishes."""
    now_iso = str(result_row.get("completed_at_utc") or datetime.now(timezone.utc).isoformat())
    run_tag = _utc_tag()
    m_name = str(result_row.get("model", "Transformer"))
    metrics = {
        "accuracy": result_row.get("accuracy", 0.0),
        "precision": result_row.get("precision", 0.0),
        "recall": result_row.get("recall", 0.0),
        "specificity": result_row.get("specificity", 0.0),
        "f1": result_row.get("f1", 0.0),
        "roc_auc": result_row.get("roc_auc", 0.0),
    }
    cm = {
        "tn": int(result_row.get("tn", 0) or 0),
        "fp": int(result_row.get("fp", 0) or 0),
        "fn": int(result_row.get("fn", 0) or 0),
        "tp": int(result_row.get("tp", 0) or 0),
    }
    _append_history(
        {
            "script_tag": f"transformer_{m_name}",
            "saved_at_utc": now_iso,
            "model_name": result_row.get("base_model", m_name),
            "train_samples": result_row.get("train_samples"),
            "test_samples": result_row.get("test_samples"),
            **metrics,
        },
        reports_dir / "training_history.jsonl",
    )

    fig_metrics = reports_dir / "figures" / f"tr_metrics_{run_tag}.png"
    fig_cm = reports_dir / "figures" / f"tr_cm_{run_tag}.png"
    _plot_metrics_and_cm(fig_metrics, fig_cm, {m_name: metrics}, cm, None)

    body = [
        _OOXML.p_text(f"BÁO CÁO KẾT QUẢ HUẤN LUYỆN TRANSFORMER: {m_name}", style="Title"),
        _OOXML.p_text(f"Seed: {result_row.get('seed')} | Base: {result_row.get('base_model')} | Hoàn tất: {now_iso}", italic=True, align="center", size_half_pt=18, color="555555"),
        _OOXML.p_text("1. Chỉ số trên tập Test tách biệt tên miền", style="Heading1"),
        _OOXML.p_table(
            ["Mô hình", "Accuracy", "Precision", "Recall", "Specificity", "F1", "ROC-AUC"],
            [[m_name, *(_fmt_num(metrics[k]) for k in ("accuracy", "precision", "recall", "specificity", "f1", "roc_auc"))]],
            [2400, 1200, 1200, 1200, 1200, 1200, 1200],
            right_align_cols={1, 2, 3, 4, 5, 6},
        ),
    ]
    images: list[tuple[str, Path]] = []
    if fig_metrics.exists():
        images.append(("rId2", fig_metrics))
        body.append(_OOXML.p_image("rId2", 1, fig_metrics, max_width_inches=6.1))
    if fig_cm.exists():
        images.append(("rId3", fig_cm))
        body.append(_OOXML.p_image("rId3", 2, fig_cm, max_width_inches=5.0))

    timestamped = reports_dir / f"Bao_cao_huan_luyen_{m_name.lower()}_{run_tag}.docx"
    targets = [timestamped, latest_docx]
    _write_docx_package(body, images, targets)
    return targets


def _evaluate_saved_distilbert_dir(model_dir: Path, splits_dir: Path = Path("data/splits_domain/seed_42")) -> tuple[dict[str, Any], dict[str, Any]]:
    """Evaluate a saved `models/distilbert_quishing` folder and sync exact card metrics + Kaggle summary."""
    import joblib
    import torch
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
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    card_path = model_dir / "model_card.json"
    card = json.loads(card_path.read_text(encoding="utf-8"))
    tok = AutoTokenizer.from_pretrained(model_dir, local_files_only=True)
    mod = AutoModelForSequenceClassification.from_pretrained(model_dir, local_files_only=True)
    mod.eval()
    cal_path = model_dir / str(card.get("calibrator_file", "tfidf_calibrator.joblib"))
    cal = joblib.load(cal_path) if cal_path.exists() else None

    scheme_strip = bool(card.get("scheme_www_stripped", True))
    max_len = int(card.get("max_len", 72))
    temp = float(card.get("distilbert_temperature", 1.0))
    cal_w = float(card.get("calibrator_weight", 0.0)) if cal is not None else 0.0
    thr = float(card.get("decision_threshold", 0.5))

    def strip_url(u: str) -> str:
        s = str(u).strip().lower()
        return re.sub(r"^https?://(?:www\.)?", "", s) if scheme_strip else s

    def predict_probs(urls: list[str]) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        db_list: list[np.ndarray] = []
        with torch.inference_mode():
            for i in range(0, len(urls), 64):
                enc = tok(urls[i : i + 64], truncation=True, padding=True, max_length=max_len, return_tensors="pt")
                lg = mod(**enc).logits.numpy() / max(1e-3, temp)
                db_list.append(softmax(lg, axis=1)[:, 1])
        p_db = np.concatenate(db_list)
        if cal is not None and cal_w > 0:
            p_tf = cal.predict_proba(urls)[:, 1]
            p_hy = (1.0 - cal_w) * p_db + cal_w * p_tf
        else:
            p_hy = p_db
        return p_hy, p_db, (p_hy >= thr).astype(int)

    # Evaluate on exact stratified Test1500 used in 16_train_distilbert_web.py
    test_full = pd.read_csv(splits_dir / "test_with_domains.csv")
    seed = int(card.get("seed", 42))
    n_test = int(card.get("test_samples", 1500))
    half = n_test // 2
    b_t = test_full[test_full["label"] == 0].sample(n=min((test_full["label"] == 0).sum(), half), random_state=seed + 2)
    p_t = test_full[test_full["label"] == 1].sample(n=min((test_full["label"] == 1).sum(), n_test - len(b_t)), random_state=seed + 2)
    test_df = pd.concat([b_t, p_t], ignore_index=True).sample(frac=1.0, random_state=seed + 2)
    test_urls = [strip_url(u) for u in test_df["url"].tolist()]
    test_y = test_df["label"].astype(int).to_numpy()
    t_hy, t_db, t_pred = predict_probs(test_urls)
    db_pred = (t_db >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(test_y, t_pred, labels=[0, 1]).ravel()
    tn_d, fp_d, _, _ = confusion_matrix(test_y, db_pred, labels=[0, 1]).ravel()

    card["test_metrics"] = {
        "accuracy": float(accuracy_score(test_y, t_pred)),
        "precision": float(precision_score(test_y, t_pred, zero_division=0)),
        "recall": float(recall_score(test_y, t_pred, zero_division=0)),
        "specificity": float(tn / (tn + fp) if (tn + fp) > 0 else 0.0),
        "f1": float(f1_score(test_y, t_pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(test_y, t_hy)),
        "average_precision": float(average_precision_score(test_y, t_hy)),
        "standalone_distilbert": {
            "accuracy": float(accuracy_score(test_y, db_pred)),
            "precision": float(precision_score(test_y, db_pred, zero_division=0)),
            "recall": float(recall_score(test_y, db_pred, zero_division=0)),
            "specificity": float(tn_d / (tn_d + fp_d) if (tn_d + fp_d) > 0 else 0.0),
            "f1": float(f1_score(test_y, db_pred, zero_division=0)),
            "roc_auc": float(roc_auc_score(test_y, t_db)),
            "average_precision": float(average_precision_score(test_y, t_db)),
        },
    }
    card["confusion_matrix"] = {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}
    card_path.write_text(json.dumps(card, indent=2), encoding="utf-8")

    kag_summary: dict[str, Any] = {}
    kag_path = Path("artifacts/kaggle_multiversion_eval/kaggle_unique_decoded_urls.csv")
    if kag_path.exists():
        kag = pd.read_csv(kag_path)
        k_urls = [strip_url(u) for u in kag["normalized_url"].tolist()]
        k_y = (kag["label"] != "benign").astype(int).to_numpy()
        k_hy, k_db, k_pred = predict_probs(k_urls)
        b_mask = k_y == 0
        m_mask = k_y == 1
        b_ok = int((k_pred[b_mask] == 0).sum())
        m_ok = int((k_pred[m_mask] == 1).sum())
        samples = []
        for idx in list(np.where(b_mask)[0][:6]) + list(np.where(m_mask)[0][:6]):
            samples.append({
                "true_label": str(kag["label"].iloc[idx]),
                "pred_label": "PHISHING" if k_pred[idx] == 1 else "BENIGN",
                "p_hybrid": float(k_hy[idx]),
                "p_db": float(k_db[idx]),
                "url": str(kag["normalized_url"].iloc[idx]),
            })
        kag_summary = {
            "benign_total": int(b_mask.sum()),
            "benign_correct": b_ok,
            "benign_acc": float(b_ok / max(1, b_mask.sum())),
            "malicious_total": int(m_mask.sum()),
            "malicious_correct": m_ok,
            "malicious_acc": float(m_ok / max(1, m_mask.sum())),
            "roc_auc": float(roc_auc_score(k_y, k_hy)),
            "sample_predictions": samples,
        }
    return card, kag_summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate DOCX report from saved training outputs.")
    parser.add_argument("--from-model-dir", type=Path, default=Path("models/distilbert_quishing"))
    parser.add_argument("--splits-dir", type=Path, default=Path("data/splits_domain/seed_42"))
    args = parser.parse_args()

    card, kag_summary = _evaluate_saved_distilbert_dir(args.from_model_dir, args.splits_dir)
    paths = export_distilbert_web_docx(card, kag_summary)
    for p in paths:
        print(f"Generated training DOCX: {p.resolve()} ({p.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
