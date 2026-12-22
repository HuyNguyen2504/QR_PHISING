#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate a formal university-template DOCX report for the Quishing ML project.

Follows the 4-chapter academic structure (Cover, Rubric, TOC, Lists of Acronyms/
Figures/Tables, Acknowledgements, Preface, Chapters 1-4, Conclusion, References),
with deep emphasis on Machine Learning methodology, mathematics, actual code
snippets, comparative benchmarks, debiasing retraining, and embedded figures.
"""
from __future__ import annotations

import argparse
import html
import json
import zipfile
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
import numpy as np
from PIL import Image


ROOT = Path(__file__).resolve().parent
FIG_DIR = ROOT / "artifacts" / "thesis_report_figs"

CONTENT_TYPES_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-officedocument.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="png" ContentType="image/png"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
  <Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>
</Types>
"""

ROOT_RELS_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>
"""

FOOTER_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:p>
    <w:pPr><w:jc w:val="center"/></w:pPr>
    <w:r><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/><w:sz w:val="20"/><w:color w:val="555555"/></w:rPr><w:fldSimple w:instr="PAGE"/></w:r>
  </w:p>
</w:ftr>
"""

STYLES_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:docDefaults>
    <w:rPrDefault>
      <w:rPr>
        <w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:cs="Times New Roman"/>
        <w:sz w:val="26"/>
        <w:szCs w:val="26"/>
        <w:color w:val="111111"/>
      </w:rPr>
    </w:rPrDefault>
    <w:pPrDefault>
      <w:pPr>
        <w:spacing w:after="120" w:line="312" w:lineRule="auto"/>
      </w:pPr>
    </w:pPrDefault>
  </w:docDefaults>
  <w:style w:type="paragraph" w:default="1" w:styleId="Normal">
    <w:name w:val="Normal"/>
  </w:style>
  <w:style w:type="paragraph" w:styleId="ChapterTitle">
    <w:name w:val="heading 1"/>
    <w:basedOn w:val="Normal"/>
    <w:pPr><w:keepNext/><w:spacing w:before="160" w:after="180"/><w:jc w:val="center"/></w:pPr>
    <w:rPr><w:b/><w:sz w:val="32"/><w:szCs w:val="32"/><w:color w:val="1F4E79"/></w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Heading2">
    <w:name w:val="heading 2"/>
    <w:basedOn w:val="Normal"/>
    <w:pPr><w:keepNext/><w:spacing w:before="180" w:after="80"/></w:pPr>
    <w:rPr><w:b/><w:sz w:val="28"/><w:szCs w:val="28"/><w:color w:val="1F4E79"/></w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Heading3">
    <w:name w:val="heading 3"/>
    <w:basedOn w:val="Normal"/>
    <w:pPr><w:keepNext/><w:spacing w:before="140" w:after="60"/></w:pPr>
    <w:rPr><w:b/><w:sz w:val="26"/><w:szCs w:val="26"/><w:color w:val="2E6B9E"/></w:rPr>
  </w:style>
</w:styles>
"""


def _esc(text: str) -> str:
    return html.escape(str(text), quote=False)


def p_text(
    text: str,
    style: str | None = None,
    bold: bool = False,
    italic: bool = False,
    align: str | None = "both",
    size_half_pt: int | None = None,
    color: str | None = None,
    first_line: int = 0,
    space_before: int | None = None,
    space_after: int | None = None,
) -> str:
    ppr_parts: list[str] = []
    if style:
        ppr_parts.append(f'<w:pStyle w:val="{_esc(style)}"/>')
    if align:
        ppr_parts.append(f'<w:jc w:val="{_esc(align)}"/>')
    if first_line:
        ppr_parts.append(f'<w:ind w:firstLine="{first_line}"/>')
    if space_before is not None or space_after is not None:
        sb = f' w:before="{space_before}"' if space_before is not None else ""
        sa = f' w:after="{space_after}"' if space_after is not None else ""
        ppr_parts.append(f'<w:spacing{sb}{sa} w:line="312" w:lineRule="auto"/>')
    ppr = f"<w:pPr>{''.join(ppr_parts)}</w:pPr>" if ppr_parts else ""

    rpr_parts: list[str] = []
    if bold:
        rpr_parts.append("<w:b/>")
    if italic:
        rpr_parts.append("<w:i/>")
    if size_half_pt:
        rpr_parts.append(f'<w:sz w:val="{size_half_pt}"/><w:szCs w:val="{size_half_pt}"/>')
    if color:
        rpr_parts.append(f'<w:color w:val="{_esc(color)}"/>')
    rpr = f"<w:rPr>{''.join(rpr_parts)}</w:rPr>" if rpr_parts else ""
    return f'<w:p>{ppr}<w:r>{rpr}<w:t xml:space="preserve">{_esc(text)}</w:t></w:r></w:p>'


def p_bullet(lead_bold: str, body: str, level: int = 0) -> str:
    left = 360 + level * 360
    bullet_char = "• " if level == 0 else "- "
    return (
        f'<w:p><w:pPr><w:jc w:val="both"/><w:ind w:left="{left}" w:hanging="180"/><w:spacing w:after="80" w:line="300" w:lineRule="auto"/></w:pPr>'
        f'<w:r><w:t xml:space="preserve">{bullet_char}</w:t></w:r>'
        f'<w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">{_esc(lead_bold)}</w:t></w:r>'
        f'<w:r><w:t xml:space="preserve">{_esc(body)}</w:t></w:r></w:p>'
    )


def p_formula(expr: str) -> str:
    return p_text(
        expr,
        italic=True,
        bold=True,
        align="center",
        size_half_pt=24,
        color="1F4E79",
        space_before=80,
        space_after=100,
    )


def p_code_box(title: str, code_lines: list[str]) -> str:
    rows_xml = []
    header = (
        '<w:tr><w:tc><w:tcPr><w:tcW w:w="9600" w:type="dxa"/>'
        '<w:shd w:val="clear" w:color="auto" w:fill="E9EEF5"/>'
        '<w:tcMar><w:top w:w="60" w:type="dxa"/><w:bottom w:w="60" w:type="dxa"/><w:left w:w="120" w:type="dxa"/><w:right w:w="120" w:type="dxa"/></w:tcMar>'
        '</w:tcPr>'
        f'<w:p><w:pPr><w:spacing w:before="0" w:after="0"/></w:pPr><w:r><w:rPr><w:b/><w:sz w:val="20"/><w:color w:val="1F4E79"/></w:rPr><w:t xml:space="preserve">{_esc(title)}</w:t></w:r></w:p>'
        '</w:tc></w:tr>'
    )
    rows_xml.append(header)
    code_paras = []
    for ln in code_lines:
        code_paras.append(
            '<w:p><w:pPr><w:spacing w:before="0" w:after="20" w:line="240" w:lineRule="auto"/></w:pPr>'
            '<w:r><w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:cs="Consolas"/><w:sz w:val="17"/><w:szCs w:val="17"/><w:color w:val="1E293B"/></w:rPr>'
            f'<w:t xml:space="preserve">{_esc(ln)}</w:t></w:r></w:p>'
        )
    rows_xml.append(
        '<w:tr><w:tc><w:tcPr><w:tcW w:w="9600" w:type="dxa"/>'
        '<w:shd w:val="clear" w:color="auto" w:fill="F8FAFC"/>'
        '<w:tcMar><w:top w:w="80" w:type="dxa"/><w:bottom w:w="80" w:type="dxa"/><w:left w:w="120" w:type="dxa"/><w:right w:w="120" w:type="dxa"/></w:tcMar>'
        '</w:tcPr>'
        + "".join(code_paras)
        + '</w:tc></w:tr>'
    )
    return (
        "<w:tbl><w:tblPr>"
        '<w:tblW w:w="9600" w:type="dxa"/>'
        '<w:tblBorders>'
        '<w:top w:val="single" w:sz="6" w:space="0" w:color="CBD5E1"/>'
        '<w:bottom w:val="single" w:sz="6" w:space="0" w:color="CBD5E1"/>'
        '<w:left w:val="single" w:sz="16" w:space="0" w:color="1F4E79"/>'
        '<w:right w:val="single" w:sz="6" w:space="0" w:color="CBD5E1"/>'
        '</w:tblBorders><w:tblLayout w:type="fixed"/>'
        '</w:tblPr><w:tblGrid><w:gridCol w:w="9600"/></w:tblGrid>'
        + "".join(rows_xml)
        + "</w:tbl>"
    )


def p_table(
    headers: list[str],
    rows: list[list[str]],
    col_widths_dxa: list[int],
    right_align_cols: set[int] | None = None,
    center_align_cols: set[int] | None = None,
    plain_border: bool = False,
) -> str:
    right_cols = right_align_cols or set()
    center_cols = center_align_cols or set()
    total_w = sum(col_widths_dxa)
    grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in col_widths_dxa)

    def make_cell(text: str, width: int, is_header: bool, is_alt: bool, col_idx: int) -> str:
        fill = "1F4E79" if is_header else ("FFFFFF" if plain_border else ("F4F7FB" if is_alt else "FFFFFF"))
        jc = "center" if (is_header or col_idx in center_cols) else ("right" if col_idx in right_cols else "left")
        if plain_border and is_header:
            fill = "FFFFFF"
            rpr = '<w:rPr><w:b/><w:sz w:val="22"/><w:szCs w:val="22"/><w:color w:val="111111"/></w:rPr>'
        elif is_header:
            rpr = '<w:rPr><w:b/><w:sz w:val="21"/><w:szCs w:val="21"/><w:color w:val="FFFFFF"/></w:rPr>'
        else:
            rpr = '<w:rPr><w:sz w:val="21"/><w:szCs w:val="21"/></w:rPr>'
        lines = str(text).split("\n")
        p_xml = "".join(
            f'<w:p><w:pPr><w:spacing w:before="0" w:after="20" w:line="264" w:lineRule="auto"/><w:jc w:val="{jc}"/></w:pPr>'
            f'<w:r>{rpr}<w:t xml:space="preserve">{_esc(ln)}</w:t></w:r></w:p>'
            for ln in lines
        )
        return (
            f'<w:tc><w:tcPr><w:tcW w:w="{width}" w:type="dxa"/>'
            f'<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>'
            '<w:tcMar><w:top w:w="70" w:type="dxa"/><w:bottom w:w="70" w:type="dxa"/>'
            '<w:left w:w="90" w:type="dxa"/><w:right w:w="90" w:type="dxa"/></w:tcMar>'
            '<w:vAlign w:val="center"/></w:tcPr>'
            + p_xml
            + "</w:tc>"
        )

    header_row = "<w:tr><w:trPr><w:tblHeader/></w:trPr>" + "".join(
        make_cell(h, col_widths_dxa[i], True, False, i) for i, h in enumerate(headers)
    ) + "</w:tr>"
    body_rows = [
        "<w:tr>" + "".join(make_cell(str(val), col_widths_dxa[i], False, r_idx % 2 == 1, i) for i, val in enumerate(row)) + "</w:tr>"
        for r_idx, row in enumerate(rows)
    ]
    border_color = "333333" if plain_border else "B8C4D4"
    return (
        "<w:tbl><w:tblPr>"
        f'<w:tblW w:w="{total_w}" w:type="dxa"/>'
        '<w:tblBorders>'
        f'<w:top w:val="single" w:sz="6" w:space="0" w:color="{border_color}"/>'
        f'<w:bottom w:val="single" w:sz="6" w:space="0" w:color="{"333333" if plain_border else "1F4E79"}"/>'
        f'<w:left w:val="single" w:sz="4" w:space="0" w:color="{border_color}"/>'
        f'<w:right w:val="single" w:sz="4" w:space="0" w:color="{border_color}"/>'
        f'<w:insideH w:val="single" w:sz="4" w:space="0" w:color="{border_color}"/>'
        f'<w:insideV w:val="single" w:sz="4" w:space="0" w:color="{border_color}"/>'
        '</w:tblBorders><w:tblLayout w:type="fixed"/>'
        f"</w:tblPr><w:tblGrid>{grid}</w:tblGrid>"
        + header_row
        + "".join(body_rows)
        + "</w:tbl>"
    )


def p_page_break() -> str:
    return '<w:p><w:r><w:br w:type="page"/></w:r></w:p>'


def p_section_break_after_cover() -> str:
    return (
        '<w:p><w:pPr><w:sectPr>'
        '<w:pgSz w:w="11906" w:h="16838"/>'
        '<w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1417" w:header="708" w:footer="708" w:gutter="0"/>'
        '<w:pgBorders w:offsetFrom="page">'
        '<w:top w:val="single" w:sz="24" w:space="24" w:color="111111"/>'
        '<w:left w:val="single" w:sz="24" w:space="24" w:color="111111"/>'
        '<w:bottom w:val="single" w:sz="24" w:space="24" w:color="111111"/>'
        '<w:right w:val="single" w:sz="24" w:space="24" w:color="111111"/>'
        '</w:pgBorders>'
        '</w:sectPr></w:pPr></w:p>'
    )


def p_image(rid: str, doc_id: int, img_path: Path, max_width_inches: float = 6.0) -> str:
    with Image.open(img_path) as im:
        w_px, h_px = im.size
    emu_w = int(max_width_inches * 914400)
    emu_h = int(emu_w * (h_px / w_px))
    name = _esc(img_path.name)
    return (
        '<w:p><w:pPr><w:jc w:val="center"/><w:spacing w:before="100" w:after="60"/></w:pPr>'
        '<w:r><w:drawing>'
        '<wp:inline xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" '
        'distT="0" distB="0" distL="0" distR="0">'
        f'<wp:extent cx="{emu_w}" cy="{emu_h}"/>'
        '<wp:effectExtent l="0" t="0" r="0" b="0"/>'
        f'<wp:docPr id="{doc_id}" name="{name}"/>'
        '<wp:cNvGraphicFramePr><a:graphicFrameLocks xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" noChangeAspect="1"/></wp:cNvGraphicFramePr>'
        '<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
        '<a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        '<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        f'<pic:nvPicPr><pic:cNvPr id="{doc_id}" name="{name}"/><pic:cNvPicPr/></pic:nvPicPr>'
        '<pic:blipFill>'
        f'<a:blip r:embed="{rid}" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/>'
        '<a:stretch><a:fillRect/></a:stretch>'
        '</pic:blipFill>'
        f'<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{emu_w}" cy="{emu_h}"/></a:xfrm>'
        '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>'
        '</pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>'
    )


def p_caption(text: str) -> str:
    return p_text(text, italic=True, align="center", size_half_pt=22, color="333333", space_before=40, space_after=140)


def generate_figures() -> dict[str, Path]:
    """Generate 6 high-resolution authentic matplotlib diagrams from verified project metrics."""
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    figs: dict[str, Path] = {}

    # 1. Architecture & Processing Pipeline diagram
    p1 = FIG_DIR / "fig1_quishing_architecture.png"
    fig, ax = plt.subplots(figsize=(10.5, 4.4), dpi=200)
    ax.set_xlim(0, 10.5)
    ax.set_ylim(0, 4.4)
    ax.axis("off")
    boxes = [
        (0.2, 2.3, 1.85, 1.5, "#E0F2FE", "#0369A1", "1. Đầu vào QR\n(Next.js 15)\nUpload PNG/JPG\nWebcam / Kéo thả"),
        (2.3, 2.3, 1.95, 1.5, "#EEF2FF", "#1F4E79", "2. Giải mã đa tầng\n(qr_decoder.py)\nOpenCV Raw -> CLAHE\n-> 3x Upscale -> pyzbar"),
        (4.5, 2.3, 2.0, 1.5, "#ECFDF5", "#047857", "3. Mở rộng URL\n(url_expander.py)\nChống SSRF / Lọc file\nHEAD + GET (<=12 hop)"),
        (6.75, 2.3, 1.95, 1.5, "#FFF7ED", "#C2410C", "4. Chuẩn hóa URL\nBỏ scheme + www\nIDNA UTS-46\nMax 72 tokens"),
        (8.95, 2.3, 1.35, 1.5, "#FEF2F2", "#B91C1C", "5. Phân loại\nDistilBERT (T=1.209)\n+ TF-IDF (w=0.5)\nNgưỡng >= 0.55"),
    ]
    for x, y, w, h, fc, ec, txt in boxes:
        patch = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.06,rounding_size=0.12", facecolor=fc, edgecolor=ec, linewidth=1.8)
        ax.add_patch(patch)
        ax.text(x + w / 2, y + h / 2, txt, ha="center", va="center", fontsize=8.3, fontweight="bold", color="#111827")
    for x_start, x_end in [(2.07, 2.28), (4.27, 4.48), (6.52, 6.73), (8.72, 8.93)]:
        ax.annotate("", xy=(x_end, 3.05), xytext=(x_start, 3.05), arrowprops=dict(arrowstyle="->", lw=2.0, color="#1F4E79"))

    bot_boxes = [
        (0.8, 0.35, 2.7, 1.25, "#F8FAFC", "#475569", "Tầng Backend (Node.js Express :4000)\nXác thực Email/Session • Lưu lịch sử\nVote Đúng/Sai & Comment người dùng"),
        (3.9, 0.35, 2.8, 1.25, "#F8FAFC", "#475569", "Kho thu thập dữ liệu (SQLite + JSONL)\nLưu ảnh QR + Redirect Chain + Phản hồi\nPhục vụ kiểm thử & tái huấn luyện"),
        (7.1, 0.35, 2.9, 1.25, "#F8FAFC", "#475569", "Dịch vụ ML (FastAPI/Uvicorn :8001)\nQuishingAnalyzer (CPU Inference)\nTự động xuất báo cáo .docx sau train"),
    ]
    for x, y, w, h, fc, ec, txt in bot_boxes:
        patch = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.05,rounding_size=0.10", facecolor=fc, edgecolor=ec, linewidth=1.4)
        ax.add_patch(patch)
        ax.text(x + w / 2, y + h / 2, txt, ha="center", va="center", fontsize=8.2, color="#1E293B")
    ax.annotate("", xy=(5.3, 1.63), xytext=(9.6, 2.26), arrowprops=dict(arrowstyle="<->", lw=1.5, ls="--", color="#64748B"))
    ax.annotate("", xy=(8.55, 1.63), xytext=(9.6, 2.26), arrowprops=dict(arrowstyle="<->", lw=1.5, ls="--", color="#64748B"))
    ax.annotate("", xy=(2.15, 2.26), xytext=(2.15, 1.63), arrowprops=dict(arrowstyle="<->", lw=1.5, ls="--", color="#64748B"))
    ax.set_title("Kiến trúc tổng thể hệ thống Quishing Guard (QR Decoding + URL Expansion + DistilBERT Hybrid)", fontsize=11, fontweight="bold", color="#1F4E79", pad=8)
    fig.tight_layout()
    fig.savefig(p1, dpi=200)
    plt.close(fig)
    figs["arch"] = p1

    # 2. Dataset distribution & Length Bias diagnosis
    p2 = FIG_DIR / "fig2_dataset_and_length_bias.png"
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.2, 4.1), dpi=200)
    classes = ["Benign\n(428.103)", "Defacement\n(96.457)", "Phishing\n(94.111)", "Malware\n(32.520)"]
    counts = [428103, 96457, 94111, 32520]
    bars = ax1.bar(classes, counts, color=["#2E8B57", "#D97706", "#DC2626", "#7C3AED"], width=0.55)
    for b, c in zip(bars, counts):
        ax1.text(b.get_x() + b.get_width() / 2, c + 8000, f"{c:,}", ha="center", fontsize=8.5, fontweight="bold")
    ax1.set_ylim(0, 485000)
    ax1.set_title("Phân bố 4 lớp gốc malicious_phish.csv (651.191 URL)", fontsize=10, fontweight="bold", color="#1F4E79")
    ax1.set_ylabel("Số lượng URL")
    ax1.grid(axis="y", ls="--", alpha=0.35)

    bins_lbl = ["<=25", "25-35", "35-50", "50-80", ">80"]
    b_pool = [48640, 61462, 73560, 77895, 59302]
    p_pool = [20519, 18567, 12280, 6667, 5244]
    xb = np.arange(len(bins_lbl))
    ax2.bar(xb - 0.18, b_pool, width=0.35, label="Benign Pool (gồm extra)", color="#2E8B57")
    ax2.bar(xb + 0.18, p_pool, width=0.35, label="Phishing Train Pool", color="#DC2626")
    ax2.set_xticks(xb)
    ax2.set_xticklabels(bins_lbl)
    ax2.set_xlabel("Khoảng độ dài URL sau bỏ scheme+www (ký tự)")
    ax2.set_ylabel("Số lượng URL khả dụng")
    ax2.set_title("Phân bố theo độ dài để lấy mẫu cân bằng (Length-Matched)", fontsize=10, fontweight="bold", color="#1F4E79")
    ax2.legend(fontsize=8)
    ax2.grid(axis="y", ls="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(p2, dpi=200)
    plt.close(fig)
    figs["data_bias"] = p2

    # 3. Five ML Models Comparison (5-seed Domain-Disjoint Protocol from ICCIT Manuscript)
    p3 = FIG_DIR / "fig3_5models_benchmark.png"
    models = ["DistilBERT", "TinyBERT", "Logistic Reg.", "Linear SVM", "Random Forest"]
    metrics = {
        "Accuracy": [0.9418, 0.9363, 0.9173, 0.9154, 0.9067],
        "Precision": [0.9420, 0.9424, 0.9289, 0.9207, 0.9409],
        "Recall": [0.9344, 0.9212, 0.8931, 0.8986, 0.8557],
        "F1-Score": [0.9381, 0.9316, 0.9106, 0.9093, 0.8961],
        "ROC-AUC": [0.9874, 0.9845, 0.9703, 0.9707, 0.9671],
    }
    x = np.arange(len(models))
    w = 0.15
    fig, ax = plt.subplots(figsize=(10.2, 4.3), dpi=200)
    palette = ["#1F4E79", "#2E8B57", "#D97706", "#DC2626", "#7C3AED"]
    for i, (mname, vals) in enumerate(metrics.items()):
        offset = (i - 2.0) * w
        bars = ax.bar(x + offset, vals, width=w * 0.92, label=mname, color=palette[i])
        for bar, v in zip(bars, vals):
            ax.text(bar.get_x() + bar.get_width() / 2, v + 0.004, f"{v:.3f}", ha="center", va="bottom", fontsize=6.5, rotation=90)
    ax.set_xticks(x)
    ax.set_xticklabels(models, fontsize=9.5, fontweight="bold")
    ax.set_ylim(0.80, 1.04)
    ax.set_ylabel("Giá trị trung bình trên 5 seed (42–46)")
    ax.set_title("So sánh hiệu năng 5 mô hình học máy trên giao thức tách biệt tên miền", fontsize=11, fontweight="bold", color="#1F4E79")
    ax.legend(ncol=5, loc="lower center", bbox_to_anchor=(0.5, 0.01), fontsize=8.5, frameon=True)
    ax.grid(axis="y", ls="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(p3, dpi=200)
    plt.close(fig)
    figs["five_models"] = p3

    # 4. Size vs F1 and Latency Tradeoff across 5 models
    p4 = FIG_DIR / "fig4_size_latency_tradeoff.png"
    sizes_mib = [256.33, 55.66, 0.80, 0.80, 73.93]
    lat_ms = [1.458, 1.262, 0.084, 0.084, 0.254]
    f1s = [0.9381, 0.9316, 0.9106, 0.9093, 0.8961]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.2, 4.0), dpi=200)
    cols = ["#1F4E79", "#2E8B57", "#D97706", "#7C3AED", "#DC2626"]
    for i, m in enumerate(models):
        ax1.scatter(sizes_mib[i], f1s[i], s=140, color=cols[i], zorder=3)
        if "Linear" in m:
            off1 = (8, -16)
        elif "Logistic" in m:
            off1 = (8, 5)
        elif "DistilBERT" in m:
            off1 = (-52, -22)
        else:
            off1 = (8, 3)
        ax1.annotate(f"{m}\n({sizes_mib[i]:.2f} MiB)", (sizes_mib[i], f1s[i]), xytext=off1, textcoords="offset points", fontsize=8)
        ax2.scatter(lat_ms[i], f1s[i], s=140, color=cols[i], zorder=3)
        if "Linear" in m:
            off2 = (8, -16)
        elif "Logistic" in m:
            off2 = (8, 5)
        elif "DistilBERT" in m:
            off2 = (-28, 10)
        elif "TinyBERT" in m:
            off2 = (-28, -24)
        else:
            off2 = (8, 3)
        ax2.annotate(f"{m}\n({lat_ms[i]:.3f} ms)", (lat_ms[i], f1s[i]), xytext=off2, textcoords="offset points", fontsize=8)
    ax1.set_xlim(-18, 315)
    ax1.set_ylim(0.888, 0.948)
    ax1.set_xlabel("Kích thước mô hình lưu trữ (MiB)")
    ax1.set_ylabel("F1-Score trung bình")
    ax1.set_title("Đánh đổi Kích thước Artifact vs F1-Score", fontsize=10, fontweight="bold", color="#1F4E79")
    ax1.grid(True, ls="--", alpha=0.35)

    ax2.set_xlim(-0.08, 1.75)
    ax2.set_ylim(0.888, 0.948)
    ax2.set_xlabel("Độ trễ dự đoán trung bình (ms / URL)")
    ax2.set_ylabel("F1-Score trung bình")
    ax2.set_title("Đánh đổi Tốc độ suy luận vs F1-Score", fontsize=10, fontweight="bold", color="#1F4E79")
    ax2.grid(True, ls="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(p4, dpi=200)
    plt.close(fig)
    figs["tradeoff"] = p4

    # 5. Debiasing Retraining Before vs After (Standalone old -> Debiased DB -> Hybrid T=1.209)
    p5 = FIG_DIR / "fig5_debias_before_after.png"
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.2, 4.1), dpi=200)
    stages = ["DistilBERT cũ\n(4k mẫu, lệch độ dài)", "DistilBERT mới\n(10k cân bằng độ dài)", "Hybrid mới\n(DB T=1.209 + TF-IDF)"]
    t_acc = [0.8633, 0.8853, 0.8853]
    t_f1 = [0.8705, 0.8871, 0.8849]
    t_auc = [0.9392, 0.9496, 0.9563]
    xs = np.arange(len(stages))
    ax1.bar(xs - 0.22, t_acc, width=0.22, label="Accuracy", color="#1F4E79")
    ax1.bar(xs, t_f1, width=0.22, label="F1-Score", color="#2E8B57")
    ax1.bar(xs + 0.22, t_auc, width=0.22, label="ROC-AUC", color="#D97706")
    for idx, (a, f, u) in enumerate(zip(t_acc, t_f1, t_auc)):
        ax1.text(idx - 0.22, a + 0.004, f"{a:.3f}", ha="center", fontsize=7.5)
        ax1.text(idx, f + 0.004, f"{f:.3f}", ha="center", fontsize=7.5)
        ax1.text(idx + 0.22, u + 0.004, f"{u:.3f}", ha="center", fontsize=7.5)
    ax1.set_xticks(xs)
    ax1.set_xticklabels(stages, fontsize=8.5)
    ax1.set_ylim(0.80, 0.99)
    ax1.set_title("Hiệu năng trên Test1500 (Tách biệt tên miền)", fontsize=10, fontweight="bold", color="#1F4E79")
    ax1.legend(fontsize=8)
    ax1.grid(axis="y", ls="--", alpha=0.35)

    k_ben = [17 / 41, 30 / 41, 34 / 41]
    k_mal = [40 / 46, 36 / 46, 36 / 46]
    ax2.bar(xs - 0.16, [v * 100 for v in k_ben], width=0.30, label="Benign QR đúng (n=41)", color="#2E8B57")
    ax2.bar(xs + 0.16, [v * 100 for v in k_mal], width=0.30, label="Malicious QR đúng (n=46)", color="#1F4E79")
    for idx, (b, m) in enumerate(zip(k_ben, k_mal)):
        ax2.text(idx - 0.16, b * 100 + 1.5, f"{b*100:.1f}%", ha="center", fontsize=8, fontweight="bold")
        ax2.text(idx + 0.16, m * 100 + 1.5, f"{m*100:.1f}%", ha="center", fontsize=8, fontweight="bold")
    ax2.set_xticks(xs)
    ax2.set_xticklabels(stages, fontsize=8.5)
    ax2.set_ylim(0, 105)
    ax2.set_ylabel("Tỷ lệ nhận diện đúng (%)")
    ax2.set_title("Hiệu quả sửa lỗi nhận nhầm trên Kaggle QR (87 URL)", fontsize=10, fontweight="bold", color="#1F4E79")
    ax2.legend(fontsize=8, loc="lower right")
    ax2.grid(axis="y", ls="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(p5, dpi=200)
    plt.close(fig)
    figs["debias"] = p5

    # 6. Retrained Model Confusion Matrix + Validation Threshold Sweep
    p6 = FIG_DIR / "fig6_cm_and_val_calibration.png"
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.2, 4.0), dpi=200)
    cm = np.array([[667, 83], [89, 661]])
    ax1.imshow(cm, cmap="Blues")
    ax1.set_xticks([0, 1])
    ax1.set_yticks([0, 1])
    ax1.set_xticklabels(["Dự đoán: BENIGN", "Dự đoán: PHISHING"], fontsize=9)
    ax1.set_yticklabels(["Thực tế: BENIGN", "Thực tế: PHISHING"], fontsize=9)
    for i in range(2):
        for j in range(2):
            ax1.text(j, i, f"{cm[i, j]}", ha="center", va="center", fontsize=13, fontweight="bold", color="white" if cm[i, j] > 350 else "#111")
    ax1.set_title("Confusion Matrix Hybrid mới trên Test1500\n(Acc=88.53%, Spec=88.93%, Rec=88.13%)", fontsize=9.8, fontweight="bold", color="#1F4E79")

    thrs = [0.50, 0.55, 0.60, 0.65, 0.70]
    val_spec = [0.8976, 0.9207, 0.9336, 0.9460, 0.9580]
    val_rec = [0.9050, 0.8821, 0.8548, 0.8350, 0.8090]
    val_f1 = [0.8933, 0.8928, 0.8842, 0.8805, 0.8700]
    ax2.plot(thrs, val_spec, "o-", lw=2, color="#2E8B57", label="Specificity (Benign đúng)")
    ax2.plot(thrs, val_rec, "s-", lw=2, color="#DC2626", label="Recall (Phishing đúng)")
    ax2.plot(thrs, val_f1, "^-", lw=2, color="#1F4E79", label="F1-Score")
    ax2.axvline(0.55, color="#D97706", ls="--", lw=1.6, label="Ngưỡng chọn (thr=0.55)")
    ax2.set_xlabel("Ngưỡng quyết định (decision_threshold)")
    ax2.set_ylabel("Giá trị trên tập Validation")
    ax2.set_ylim(0.78, 0.98)
    ax2.set_title("Hiệu chuẩn ngưỡng Hybrid (prob_T, T=1.209, w=0.50)", fontsize=9.8, fontweight="bold", color="#1F4E79")
    ax2.legend(fontsize=8, loc="lower left")
    ax2.grid(True, ls="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(p6, dpi=200)
    plt.close(fig)
    figs["cm_val"] = p6

    return figs


def build_report(output_docx: Path) -> None:
    figs = generate_figures()
    existing_figs = {
        "qr_cond": ROOT / "artifacts/qr_expansion_eval/fig1_qr_decoding_by_condition.png",
        "kaggle_ver": ROOT / "artifacts/kaggle_multiversion_eval/fig_kaggle_qr_decode_by_version.png",
        "track_a": ROOT / "artifacts/malicious_phish_expansion/fig1_shorteners_expansion_outcomes.png",
        "track_b": ROOT / "artifacts/malicious_phish_expansion/fig2_general_stratified_outcomes.png",
    }
    card = json.loads((ROOT / "models/distilbert_quishing/model_card.json").read_text(encoding="utf-8"))
    tm = card["test_metrics"]
    db_tm = tm["standalone_distilbert"]
    cm = card["confusion_matrix"]

    body: list[str] = []

    # ==================== TRANG BIA (COVER PAGE) ====================
    body.append(p_text("HỌC VIỆN KỸ THUẬT VÀ CÔNG NGHỆ AN NINH", bold=True, align="center", size_half_pt=26, space_before=60, space_after=40))
    body.append(p_text("KHOA MẬT MÃ / CÔNG NGHỆ THÔNG TIN", bold=True, align="center", size_half_pt=26, space_before=0, space_after=360))
    body.append(p_text("BÁO CÁO CHUYÊN ĐỀ HỌC PHẦN", bold=True, align="center", size_half_pt=30, color="1F4E79", space_before=360, space_after=80))
    body.append(p_text("HỌC MÁY NÂNG CAO & AN TOÀN THÔNG TIN", bold=True, align="center", size_half_pt=28, color="1F4E79", space_before=0, space_after=220))
    body.append(
        p_text(
            "ĐỀ TÀI: PHÁT HIỆN TẤN CÔNG QUISHING QUA MÃ QR BẰNG MÔ HÌNH HỌC MÁY NHẸ DISTILBERT KẾT HỢP GIẢI MÃ ĐA TẦNG VÀ MỞ RỘNG LIÊN KẾT ĐÍCH",
            bold=True,
            align="center",
            size_half_pt=28,
            space_before=80,
            space_after=420,
        )
    )

    cover_meta = [
        ["Sinh viên thực hiện", ": NGUYỄN XUÂN THU (và nhóm thực hiện dự án)"],
        ["Giảng viên hướng dẫn", ": [Điền họ tên Giảng viên hướng dẫn]"],
        ["Ngành", ": AN TOÀN THÔNG TIN / CÔNG NGHỆ THÔNG TIN"],
        ["Chuyên ngành", ": MẬT MÃ & HỌC MÁY ỨNG DỤNG AN NINH MẠNG"],
        ["Lớp / Khóa", ": [Điền Lớp / Khóa học]"],
    ]
    # Render borderless-looking clean metadata lines
    for k, v in cover_meta:
        body.append(
            f'<w:p><w:pPr><w:ind w:left="900"/><w:spacing w:before="60" w:after="60"/></w:pPr>'
            f'<w:r><w:rPr><w:b/><w:sz w:val="26"/></w:rPr><w:t xml:space="preserve">{_esc(k.ljust(24))}</w:t></w:r>'
            f'<w:r><w:rPr><w:sz w:val="26"/></w:rPr><w:t xml:space="preserve"> {_esc(v)}</w:t></w:r></w:p>'
        )

    body.append(p_text("Hà Nội, tháng 12 năm 2026", bold=True, italic=True, align="center", size_half_pt=26, space_before=800, space_after=60))
    body.append(p_section_break_after_cover())

    # ==================== PHIEU CHAM DIEM ====================
    body.append(p_text("PHIẾU CHẤM ĐIỂM", bold=True, align="center", size_half_pt=28, color="1F4E79", space_before=60, space_after=160))
    body.append(
        p_table(
            ["Họ và tên sinh viên", "Nội dung thực hiện", "Điểm", "Chữ ký"],
            [["Nguyễn Xuân Thu\n[Mã SV]", "Khảo sát dữ liệu, xây dựng mô-đun QR/URL Expansion, huấn luyện & hiệu chuẩn DistilBERT/TF-IDF, triển khai Web 3 tầng (Chương 1–4).", "", ""]],
            [2600, 4000, 1400, 1600],
            center_align_cols={0},
            plain_border=True,
        )
    )
    body.append(p_text("", space_before=160, space_after=160))
    body.append(
        p_table(
            ["Họ và tên giảng viên", "Ghi chú", "Chữ ký"],
            [
                ["Giảng viên chấm 1\n(Ký và ghi rõ họ tên)\n\n", "", ""],
                ["Giảng viên chấm 2\n(Ký và ghi rõ họ tên)\n\n", "", ""],
            ],
            [3400, 3200, 3000],
            center_align_cols={0},
            plain_border=True,
        )
    )
    body.append(p_page_break())

    # ==================== MUC LUC ====================
    body.append(p_text("MỤC LỤC", bold=True, align="center", size_half_pt=28, color="1F4E79", space_after=180))
    toc_items = [
        ("CHƯƠNG 1: GIỚI THIỆU ĐỀ TÀI", True),
        ("   1.1. Lý do chọn đề tài", False),
        ("   1.2. Mục tiêu đề tài", False),
        ("   1.3. Đối tượng và phạm vi nghiên cứu", False),
        ("   1.4. Ý nghĩa thực tiễn và khoa học", False),
        ("   1.5. Phân tích chi tiết đặc điểm dữ liệu URL và thiên lệch mẫu", False),
        ("CHƯƠNG 2: CƠ SỞ LÝ THUYẾT", True),
        ("   2.1. Tổng quan Quishing, giải mã QR và mở rộng liên kết HTTP", False),
        ("   2.2. Các mô hình học máy truyền thống trên biểu diễn TF-IDF", False),
        ("      2.2.1. Hồi quy Logistic (Logistic Regression)", False),
        ("      2.2.2. Máy vector hỗ trợ tuyến tính (Linear SVM)", False),
        ("      2.2.3. Rừng ngẫu nhiên (Random Forest)", False),
        ("   2.3. Mô hình ngôn ngữ nhẹ Transformer cho phân loại URL", False),
        ("      2.3.1. Cơ chế Self-Attention và Tokenization WordPiece", False),
        ("      2.3.2. Kiến trúc DistilBERT và TinyBERT qua chưng cất tri thức", False),
        ("      2.3.3. Khử thiên lệch, hiệu chuẩn nhiệt độ và kết hợp Hybrid", False),
        ("   2.4. Giao thức chia tách biệt tên miền và các chỉ số đánh giá", False),
        ("CHƯƠNG 3: PHƯƠNG PHÁP NGHIÊN CỨU VÀ TRIỂN KHAI HỆ THỐNG", True),
        ("   3.1. Quy trình đề xuất tổng thể và kiến trúc Web 3 tầng", False),
        ("   3.2. Triển khai mô-đun giải mã QR đa tầng và mở rộng URL an toàn", False),
        ("   3.3. Triển khai huấn luyện, khử thiên lệch và hiệu chuẩn mô hình học máy", False),
        ("CHƯƠNG 4: KẾT QUẢ THỰC NGHIỆM VÀ ĐÁNH GIÁ", True),
        ("   4.1. Kết quả làm sạch dữ liệu và kiểm toán rò rỉ tên miền", False),
        ("   4.2. Kết quả thực nghiệm giải mã QR và mở rộng liên kết HTTP", False),
        ("   4.3. Kết quả huấn luyện, so sánh 5 mô hình và tái huấn luyện khử thiên lệch", False),
        ("   4.4. Thảo luận, phân tích lỗi biên và hướng phát triển", False),
        ("KẾT LUẬN", True),
        ("TÀI LIỆU THAM KHẢO", True),
    ]
    for title, is_major in toc_items:
        body.append(p_text(title, bold=is_major, align="left", size_half_pt=24, space_before=40 if is_major else 10, space_after=40))
    body.append(p_page_break())

    # ==================== DANH MUC TU VIET TAT ====================
    body.append(p_text("DANH MỤC TỪ VIẾT TẮT", bold=True, align="center", size_half_pt=28, color="1F4E79", space_after=160))
    acr_rows = [
        ["QR", "Quick Response (Mã phản hồi nhanh)"],
        ["Quishing", "QR Code Phishing (Tấn công lừa đảo qua mã QR)"],
        ["URL", "Uniform Resource Locator (Định danh tài nguyên thống nhất)"],
        ["HTTP / HTTPS", "Hypertext Transfer Protocol (Secure)"],
        ["SSRF", "Server-Side Request Forgery (Giả mạo yêu cầu phía máy chủ)"],
        ["IDNA", "Internationalized Domain Names in Applications (Chuẩn tên miền quốc tế)"],
        ["eTLD+1", "Effective Top-Level Domain + 1 (Tên miền đăng ký gốc)"],
        ["TF-IDF", "Term Frequency – Inverse Document Frequency"],
        ["LR / SVM / RF", "Logistic Regression / Support Vector Machine / Random Forest"],
        ["BERT", "Bidirectional Encoder Representations from Transformers"],
        ["DistilBERT", "Distilled BERT (6 tầng, 66,96 triệu tham số)"],
        ["TinyBERT", "Tiny BERT (4 tầng, 14,35 triệu tham số)"],
        ["ROC-AUC / PR-AUC", "Area Under ROC Curve / Precision-Recall AUC"],
        ["CLAHE", "Contrast Limited Adaptive Histogram Equalization"],
    ]
    body.append(_table := p_table(["Từ viết tắt", "Giải nghĩa"], acr_rows, [2800, 6800], center_align_cols={0}))
    body.append(p_page_break())

    # ==================== DANH MUC HINH ANH & BANG BIEU ====================
    body.append(p_text("DANH MỤC HÌNH ẢNH", bold=True, align="center", size_half_pt=28, color="1F4E79", space_after=140))
    fig_list = [
        "Hình 1.1. Phân bố dữ liệu gốc malicious_phish.csv và phân bố theo độ dài URL.",
        "Hình 3.1. Kiến trúc tổng thể hệ thống Quishing Guard 3 tầng và luồng xử lý 5 bước.",
        "Hình 3.2. Mã nguồn chuẩn hóa bỏ scheme+www và mô phỏng cắt ngắn '...' trong 16_train_distilbert_web.py.",
        "Hình 3.3. Mã nguồn lấy mẫu cân bằng độ dài URL (Length-matched Sampling) tách biệt tên miền.",
        "Hình 3.4. Mã nguồn huấn luyện nhanh tầng 4–5 DistilBERT trên CPU với dynamic padding.",
        "Hình 3.5. Mã nguồn huấn luyện TF-IDF Calibrator và hiệu chuẩn nhiệt độ T trên tập Validation.",
        "Hình 3.6. Mã nguồn suy luận Hybrid kết hợp trong QuishingAnalyzer (quishing_web_app.py).",
        "Hình 4.1. Tỷ lệ giải mã ảnh QR theo các điều kiện suy biến vật lý (12_eval_qr_and_url_expansion.py).",
        "Hình 4.2. Tỷ lệ giải mã 700 ảnh QR Kaggle Multi-version theo 7 phiên bản QR.",
        "Hình 4.3. Kết quả mở rộng liên kết trên 587 URL rút gọn (Track A) và 200 URL phân tầng (Track B).",
        "Hình 4.4. So sánh hiệu năng 5 mô hình học máy trên giao thức tách biệt tên miền (5 seed).",
        "Hình 4.5. Đánh đổi kích thước mô hình, độ trễ suy luận và F1-Score của 5 mô hình.",
        "Hình 4.6. So sánh trước và sau tái huấn luyện khử thiên lệch trên Test1500 và Kaggle QR.",
        "Hình 4.7. Ma trận nhầm lẫn và đường cong hiệu chuẩn ngưỡng của mô hình Hybrid mới.",
    ]
    for fl in fig_list:
        body.append(p_text(fl, align="left", size_half_pt=23, space_after=40))

    body.append(p_text("DANH MỤC BẢNG BIỂU", bold=True, align="center", size_half_pt=28, color="1F4E79", space_before=240, space_after=140))
    tbl_list = [
        "Bảng 1.1. Thống kê các biến cố thiên lệch và đặc điểm tập dữ liệu nghiên cứu.",
        "Bảng 2.1. So sánh chi tiết đặc tính kỹ thuật của 5 mô hình học máy sử dụng trong đề tài.",
        "Bảng 3.1. Quy trình giải mã QR đa tầng và bảo vệ mở rộng URL tham chiếu QsecR.",
        "Bảng 4.1. Thống kê làm sạch dữ liệu từ 651.191 dòng gốc xuống 189.613 URL sạch.",
        "Bảng 4.2. Kết quả kiểm toán rò rỉ dữ liệu tại 3 cấp độ (Exact URL, Hostname, eTLD+1).",
        "Bảng 4.3. Tổng hợp kết quả giải mã QR và khôi phục liên kết đích End-to-End.",
        "Bảng 4.4. Hiệu năng phân loại của 5 mô hình học máy qua 5 seed tách biệt tên miền.",
        "Bảng 4.5. Kiểm định thống kê cặp (Wilcoxon & Cohen's dz) và chi phí tài nguyên 5 mô hình.",
        "Bảng 4.6. Hiệu quả tái huấn luyện khử thiên lệch và kiểm thử trực tiếp trên API Web.",
    ]
    for tl in tbl_list:
        body.append(p_text(tl, align="left", size_half_pt=23, space_after=40))
    body.append(p_page_break())

    # ==================== LOI CAM ON & LOI NOI DAU ====================
    body.append(p_text("LỜI CẢM ƠN", bold=True, align="center", size_half_pt=28, color="1F4E79", space_after=160))
    body.append(
        p_text(
            "Trước tiên, em xin gửi lời cảm ơn chân thành đến Giảng viên hướng dẫn và quý thầy cô Khoa Công nghệ Thông tin / Khoa Mật mã đã trang bị nền tảng kiến thức về Học máy nâng cao, Xử lý ngôn ngữ tự nhiên và An toàn thông tin để em có thể hoàn thiện nghiên cứu này.",
            first_line=480,
        )
    )
    body.append(
        p_text(
            "Em cũng xin cảm ơn cộng đồng nghiên cứu mã nguồn mở (Hugging Face, Scikit-learn, OpenCV, Kaggle và nhóm tác giả bài báo QsecR) đã cung cấp các bộ dữ liệu và công cụ chuẩn hóa giúp việc thực nghiệm, kiểm chứng độc lập và tái lập kết quả trở nên minh bạch và đáng tin cậy.",
            first_line=480,
        )
    )
    body.append(
        p_text(
            "Mặc dù đã nỗ lực kiểm toán kỹ lưỡng từ khâu xử lý dữ liệu đến huấn luyện mô hình và triển khai hệ thống web thực tế, báo cáo khó tránh khỏi những hạn chế nhất định. Em rất mong nhận được ý kiến đóng góp của thầy cô để đề tài ngày càng hoàn thiện hơn.",
            first_line=480,
        )
    )
    body.append(p_text("Hà Nội, tháng 12 năm 2026", italic=True, bold=True, align="right", space_before=180, space_after=40))
    body.append(p_text("Sinh viên thực hiện", bold=True, align="right", space_after=40))
    body.append(p_page_break())

    body.append(p_text("LỜI NÓI ĐẦU", bold=True, align="center", size_half_pt=28, color="1F4E79", space_after=160))
    body.append(
        p_text(
            "Mã phản hồi nhanh (QR Code) đang trở thành giao diện phổ biến trong thanh toán điện tử, xác thực tài khoản và truy cập dịch vụ số. Tuy nhiên, chính tính tiện lợi che giấu địa chỉ URL đằng sau ma trận điểm ảnh đã mở ra hình thức tấn công Quishing (QR Phishing): kẻ tấn công nhúng liên kết giả mạo hoặc liên kết rút gọn qua nhiều tầng chuyển hướng HTTP để qua mặt người dùng lẫn bộ lọc tĩnh.",
            first_line=480,
        )
    )
    body.append(
        p_text(
            "Trong chuyên đề này, đề tài không chỉ dừng lại ở việc so sánh mô hình học máy thuần túy trên văn bản URL mà giải quyết trọn vẹn bài toán thực tế từ đầu đến cuối (End-to-End): giải mã ảnh QR bị suy biến trong thực tế, mở rộng chuỗi chuyển hướng HTTP có cơ chế chống SSRF, và huấn luyện mô hình ngôn ngữ nhẹ DistilBERT kết hợp hiệu chuẩn TF-IDF được khử thiên lệch định dạng và độ dài URL.",
            first_line=480,
        )
    )
    body.append(p_text("Nội dung báo cáo được tổ chức gồm 4 chương:", bold=True, space_before=80))
    body.append(p_bullet("Chương 1 — Giới thiệu đề tài: ", "Trình bày lý do thực tiễn, mục tiêu, đối tượng, phạm vi và phân tích chuyên sâu các hiện tượng thiên lệch trong dữ liệu."))
    body.append(p_bullet("Chương 2 — Cơ sở lý thuyết: ", "Trình bày nền tảng toán học và kiến trúc của 5 mô hình học máy (Logistic Regression, Linear SVM, Random Forest, TinyBERT, DistilBERT), cơ chế khử thiên lệch và hiệu chuẩn xác suất."))
    body.append(p_bullet("Chương 3 — Phương pháp nghiên cứu và triển khai hệ thống: ", "Mô tả chi tiết quy trình xử lý, mã nguồn huấn luyện/tái huấn luyện khử thiên lệch và kiến trúc website 3 tầng."))
    body.append(p_bullet("Chương 4 — Kết quả thực nghiệm và đánh giá: ", "Tổng hợp định lượng từ kiểm toán dữ liệu, giải mã QR, mở rộng URL, benchmark 5 mô hình đa seed đến hiệu quả sửa lỗi nhận nhầm trên ảnh QR Kaggle."))
    body.append(p_page_break())

    # ==================== CHUONG 1 ====================
    body.append(p_text("CHƯƠNG 1: GIỚI THIỆU ĐỀ TÀI", style="ChapterTitle"))
    body.append(p_text("1.1. Lý do chọn đề tài", style="Heading2"))
    body.append(
        p_text(
            "Sự bùng nổ của thanh toán không tiền mặt và dịch vụ công trực tuyến khiến mã QR xuất hiện ở khắp mọi nơi. Khác với siêu liên kết văn bản truyền thống nơi người dùng có thể di chuột kiểm tra tên miền trước khi nhấp, mã QR hoàn toàn che khuất nội dung URL cho đến khi camera quét và mở trình duyệt. Kẻ tấn công lợi dụng đặc tính này kết hợp dịch vụ rút gọn link (bit.ly, tinyurl.com, t.co, goo.gl) hoặc chuỗi chuyển hướng HTTP nhiều bước để che giấu trang đích độc hại.",
            first_line=480,
        )
    )
    body.append(
        p_text(
            "Các phương pháp phòng thủ truyền thống dựa vào danh sách đen (blacklist) thường phản ứng chậm trước tên miền mới tạo trong vài giờ đầu, trong khi mô hình học máy đánh giá trực tiếp trên chuỗi URL đích lại gặp hai thách thức lớn: (1) nếu không giải mã đa tầng và không mở rộng chuyển hướng HTTP, bộ phân loại chỉ nhìn thấy URL rút gọn vô nghĩa; (2) nếu chia dữ liệu ngẫu nhiên hoặc bỏ qua thiên lệch định dạng trong tập train, mô hình học máy dễ 'học vẹt' tên miền quen thuộc hoặc suy đoán sai từ giao thức http/https và độ dài URL.",
            first_line=480,
        )
    )

    body.append(p_text("1.2. Mục tiêu đề tài", style="Heading2"))
    body.append(p_bullet("Mục tiêu tổng quát: ", "Xây dựng và đánh giá hệ thống phát hiện Quishing hoàn chỉnh gồm giải mã QR đa tầng, mở rộng liên kết đích an toàn và bộ phân loại học máy nhẹ DistilBERT đạt độ chính xác cao và vận hành ổn định trên ứng dụng Web."))
    body.append(p_bullet("Mục tiêu lý thuyết: ", "Phân tích và đối chiếu cơ sở toán học của các mô hình truyền thống (Logistic Regression, Linear SVM, Random Forest trên TF-IDF) với các Transformer nén gọn (TinyBERT, DistilBERT), đồng thời xây dựng phương pháp luận khử thiên lệch dữ liệu và hiệu chuẩn xác suất."))
    body.append(p_bullet("Mục tiêu thực hành: ", "Làm sạch 651.191 URL từ bộ Malicious URLs Dataset; thiết lập chia tách biệt tên miền gốc (eTLD+1) qua kiểm toán 3 cấp độ; triển khai quy trình tái huấn luyện khử thiên lệch độ dài URL và xuất báo cáo định lượng tự động ra .docx."))
    body.append(p_bullet("Mục tiêu ứng dụng: ", "Đóng gói thành website fullstack 3 tầng (Next.js 15 + Node.js Express/SQLite + Python FastAPI), cho phép tải ảnh QR, xem chuỗi chuyển hướng đích, đánh giá đúng/sai, ghi chú theo tài khoản email và lưu trữ dữ liệu cho vòng cải tiến liên tục."))

    body.append(p_text("1.3. Đối tượng và phạm vi nghiên cứu", style="Heading2"))
    body.append(p_bullet("Bộ dữ liệu URL chính: ", "Malicious URLs Dataset (malicious_phish.csv, 651.191 bản ghi thuộc 4 nhãn: benign 428.103; defacement 96.457; phishing 94.111; malware 32.520). Sau bước lọc bài toán nhị phân benign vs phishing và làm sạch nghiêm ngặt thu được 189.613 URL duy nhất (100.000 benign và 89.613 phishing), cùng 320.474 URL benign dự trữ trong benign_not_sampled.csv."))
    body.append(p_bullet("Bộ dữ liệu ảnh QR thực tế ngoài tập huấn luyện: ", "Multi-version QR codes dataset (700 ảnh PNG trải qua 7 phiên bản mật độ QR: version 2, 6, 7, 10, 20, 30, 40; đại diện cho 87 URL duy nhất gồm 41 benign và 46 malicious)."))
    body.append(p_bullet("Công nghệ và môi trường triển khai: ", "Python 3.13.3 (PyTorch 2.15 CPU, Transformers 5.26, Scikit-learn 1.7.2, OpenCV, pyzbar, tldextract 5.4.0), Node.js v22.15 (Express + node:sqlite) và Next.js 15.5."))
    body.append(p_bullet("Phạm vi giới hạn: ", "Hệ thống tập trung vào URL HTTP/HTTPS giải mã từ mã QR; loại trừ payload phi URL (WIFI, VCARD, SMS, tel, mailto), không thực thi JavaScript phía client và không phân tích DOM/hình ảnh trang web sau khi tải về để giữ độ trễ thấp và an toàn trước mã độc."))

    body.append(p_text("1.4. Ý nghĩa thực tiễn và khoa học", style="Heading2"))
    body.append(
        p_text(
            "Về mặt khoa học, đề tài chứng minh tầm quan trọng của việc đánh giá tách biệt tên miền (domain-disjoint evaluation) và phát hiện hiện tượng học đường tắt (shortcut learning) nghiêm trọng trong bộ dữ liệu công khai (thiên lệch scheme http/https, thiên lệch độ dài URL và dấu cắt '...'). Về mặt thực tiễn, mô hình lai DistilBERT + TF-IDF Calibrator sau khi khử thiên lệch vận hành nhanh ngay trên CPU thông thường mà không đòi hỏi GPU đắt tiền, giúp tổ chức và người dùng cuối kiểm tra mã QR đáng ngờ trước khi quét trực tiếp trên điện thoại.",
            first_line=480,
        )
    )

    body.append(p_text("1.5. Phân tích chi tiết đặc điểm dữ liệu URL và thiên lệch mẫu", style="Heading2"))
    body.append(
        p_text(
            "Quá trình kiểm toán dữ liệu gốc và log quét thực tế từ người dùng đã phát hiện ba nguồn thiên lệch cốt lõi ảnh hưởng trực tiếp tới mô hình học máy nếu huấn luyện thô:",
            first_line=480,
        )
    )
    bias_tbl = [
        ["1. Thiên lệch giao thức & tiền tố www.", "Trong train_with_domains.csv, chỉ 0,6% benign dùng https:// và 3,2% dùng www.; trong khi phishing có 8,3% https:// và 39,3% www. (cao gấp 12–14 lần).", "Nếu giữ nguyên https://www., mô hình học nhầm mọi URL hiện đại bắt đầu bằng https://www. đều là PHISHING."],
        ["2. Thiên lệch độ dài URL (Length Shortcut)", "Trung bình benign sau khi bỏ scheme+www dài 56,9 ký tự (trung vị 46) vì chứa nhiều bài viết DMOZ, còn phishing ngắn hơn: trung bình 41,7 ký tự (trung vị 30).", "Mô hình học máy (nhất là khi train ít mẫu 4.000 URL) quy chụp các đường dẫn doanh nghiệp ngắn như akpsi.org/donations/ (0,771) hay al.com/news/mobile/ (0,956) thành PHISHING."],
        ["3. Wrapper pandas & chuỗi cắt '...' trên QR thật", "100% ảnh QR trong Kaggle Multi-version bị dính chuỗi 'Series.__str__' của pandas và 57% ảnh (399/700; 44/87 URL) bị cắt ở ký tự thứ 50 kèm '...'.", "Nếu bộ giải mã không chuẩn hóa và mô hình chưa từng gặp hậu tố '...' khi huấn luyện, chuỗi hợp lệ như alacrastore.com/company-snapshot/A... bị dự đoán tới 0,977 PHISHING."],
    ]
    body.append(p_table(["Hiện tượng phát hiện", "Số liệu kiểm chứng thực tế", "Hệ quả đối với mô hình ML"], bias_tbl, [2400, 3800, 3400]))
    body.append(p_image("rId101", 101, figs["data_bias"], max_width_inches=6.2))
    body.append(p_caption("Hình 1.1. Phân bố 4 lớp dữ liệu gốc malicious_phish.csv (trái) và phân bố độ dài URL dùng để lấy mẫu cân bằng (phải)."))
    body.append(p_page_break())

    # ==================== CHUONG 2 ====================
    body.append(p_text("CHƯƠNG 2: CƠ SỞ LÝ THUYẾT", style="ChapterTitle"))
    body.append(p_text("2.1. Tổng quan Quishing, giải mã QR và mở rộng liên kết HTTP", style="Heading2"))
    body.append(
        p_text(
            "Tham chiếu khung kiến trúc QsecR (Rafsanjani và cộng sự, IEEE Access 2023), một bộ quét QR an toàn cần tách biệt quy trình thành ba pha liên hoàn trước khi cho phép người dùng mở trình duyệt: (1) Giải mã chính xác chuỗi ký tự từ ảnh QR kèm phân loại giao thức (chỉ đưa HTTP/HTTPS vào pha phân tích bảo mật, các mã WIFI/VCARD/text hiển thị trực tiếp); (2) Tiền kiểm tra đuôi tệp nhị phân/thực thi (.apk, .exe, .msi, .zip, .pdf, ...) nhằm bỏ qua truy vấn HTTP nếu liên kết trỏ thẳng đến tệp tải xuống; (3) Mở rộng liên kết rút gọn bằng chuỗi chuyển hướng HTTP 3xx có giới hạn số hop, giới hạn thời gian và kiểm soát an toàn SSRF.",
            first_line=480,
        )
    )

    body.append(p_text("2.2. Các mô hình học máy truyền thống trên biểu diễn TF-IDF", style="Heading2"))
    body.append(
        p_text(
            "Trước khi đưa chuỗi URL vào các thuật toán học máy cổ điển, chuỗi URL cần được chuyển hóa thành vector số thực có kích thước cố định. Phương pháp TF-IDF (Term Frequency – Inverse Document Frequency) kết hợp N-gram ký tự (char 3–5 hoặc char_wb 3–5) và N-gram từ đặc biệt hiệu quả với URL vì bắt được các mẫu con bất kể đường dẫn lạ hay lỗi chính tả thương hiệu (typosquatting như paypa1, g00gle, ad0be):",
            first_line=480,
        )
    )
    body.append(p_formula("TF-IDF(t, u) = (1 + log(tf(t, u))) × log((1 + N) / (1 + df(t)) + 1),  với chuẩn hóa L2: x_norm = x / ||x||_2"))

    body.append(p_text("2.2.1. Hồi quy Logistic (Logistic Regression)", style="Heading3"))
    body.append(
        p_text(
            "Logistic Regression là mô hình phân loại tuyến tính xác suất, ánh xạ tổ hợp tuyến tính đặc trưng TF-IDF x ∈ R^d qua hàm Sigmoid để ước lượng xác suất URL thuộc lớp lừa đảo (y = 1):",
            first_line=480,
        )
    )
    body.append(p_formula("P(y = 1 | x) = σ(w^T x + b) = 1 / (1 + exp(-(w^T x + b)))"))
    body.append(
        p_text(
            "Quá trình huấn luyện tối thiểu hóa hàm mất mát Binary Cross-Entropy kèm điều chuẩn L2 nhằm hạn chế quá khớp khi số chiều N-gram lên tới 50.000–120.000 đặc trưng:",
            first_line=480,
        )
    )
    body.append(p_formula("L(w, b) = -(1/N) Σ [y_i log(p_i) + (1 - y_i) log(1 - p_i)] + (1 / (2C)) ||w||_2^2"))
    body.append(
        p_text(
            "Ưu điểm nổi bật của Logistic Regression là tốc độ huấn luyện cực nhanh (~0,54 phút cho ~133 nghìn URL), kích thước lưu trữ rất nhỏ (~0,80 MiB), độ trễ dự đoán dưới 0,1 ms/URL và cho phép truy xuất trực tiếp trọng số w_j để giải thích token nào đẩy URL về phía độc hại hay an toàn.",
            first_line=480,
        )
    )

    body.append(p_text("2.2.2. Máy vector hỗ trợ tuyến tính (Linear SVM)", style="Heading3"))
    body.append(
        p_text(
            "Linear SVM tìm siêu phẳng phân tách w^T x + b = 0 sao cho lề hình học (margin) giữa hai lớp benign và phishing là lớn nhất. Với dữ liệu văn bản thưa chiều cao (sparse high-dimensional TF-IDF), LinearSVC tối ưu hàm mất mát Squared Hinge Loss:",
            first_line=480,
        )
    )
    body.append(p_formula("min_{w, b}  (1/2) ||w||_2^2 + C Σ_{i=1}^N max(0, 1 - y_i (w^T x_i + b))^2,   y_i ∈ {-1, +1}"))
    body.append(
        p_text(
            "Khác với Logistic Regression tối ưu trực tiếp phân bố xác suất, Linear SVM tập trung vào các điểm nằm sát ranh giới phân tách (support vectors), đạt ROC-AUC tương đương hoặc nhỉnh hơn nhẹ trên không gian đặc trưng thưa (0,9707 so với 0,9703).",
            first_line=480,
        )
    )

    body.append(p_text("2.2.3. Rừng ngẫu nhiên (Random Forest)", style="Heading3"))
    body.append(
        p_text(
            "Random Forest (Leo Breiman, 2001) là thuật toán học tập tổng hợp (Ensemble Learning) xây dựng K cây quyết định độc lập thông qua cơ chế Bootstrap Aggregating (Bagging) kết hợp chọn ngẫu nhiên √d đặc trưng tại mỗi nút phân chia. Tại từng nút S, thuật toán chọn đặc trưng và ngưỡng tách sao cho tối đa hóa mức giảm độ bất thuần túy Gini hoặc Information Gain dựa trên Entropy:",
            first_line=480,
        )
    )
    body.append(p_formula("Gini(S) = 1 - Σ_{c=0}^1 p_c^2   |   Entropy(S) = - Σ_{c=0}^1 p_c log_2(p_c)"))
    body.append(p_formula("ŷ = arg max_{c ∈ {0,1}} Σ_{k=1}^K I(h_k(x) = c)   |   Importance_j = (1/K) Σ_k Σ_{node ∈ k} ΔGini_node · I(split=j)"))
    body.append(
        p_text(
            "Dù Random Forest xử lý tốt tương tác phi tuyến và đo lường được tầm quan trọng đặc trưng, trên không gian TF-IDF 50.000 chiều rất thưa, việc dựng 200 cây quyết định tốn bộ nhớ lớn (73,93 MiB), huấn luyện chậm hơn Logistic Regression ~20 lần (11,48 phút) và dễ bị suy giảm độ nhạy (Recall = 0,8557) so với các mô hình tuyến tính hoặc Transformer.",
            first_line=480,
        )
    )

    body.append(p_text("2.3. Mô hình ngôn ngữ nhẹ Transformer cho phân loại URL", style="Heading2"))
    body.append(p_text("2.3.1. Cơ chế Self-Attention và Tokenization WordPiece", style="Heading3"))
    body.append(
        p_text(
            "Khác với mô hình 'túi từ' TF-IDF vốn bỏ qua thứ tự toàn cục giữa tên miền và các đoạn đường dẫn ở xa nhau, kiến trúc Transformer mã hóa tuần tự các subword token (WordPiece) kèm Positional Embedding và tính toán mức độ phụ thuộc ngữ cảnh hai chiều qua cơ chế Multi-Head Scaled Dot-Product Self-Attention:",
            first_line=480,
        )
    )
    body.append(p_formula("Attention(Q, K, V) = softmax( (Q K^T) / √d_k ) V"))
    body.append(
        p_text(
            "Nhờ cơ chế này, mô hình hiểu được sự khác biệt ngữ nghĩa giữa 'paypal.com/signin' (tên miền gốc chính danh) và 'islapartmentandhotel.com/www.paypal.com/...' (tên miền thương hiệu bị nhúng trái phép vào đường dẫn của tên miền lạ) — điều mà TF-IDF dễ nhầm lẫn do đều chứa token 'paypal'.",
            first_line=480,
        )
    )

    body.append(p_text("2.3.2. Kiến trúc DistilBERT và TinyBERT qua chưng cất tri thức", style="Heading3"))
    body.append(
        p_text(
            "Để cân bằng giữa sức mạnh ngữ cảnh của BERT (12 tầng, ~110M tham số) và yêu cầu triển khai nhẹ trên Web/CPU, đề tài nghiên cứu hai kiến trúc chưng cất tri thức (Knowledge Distillation):",
            first_line=480,
        )
    )
    body.append(p_bullet("DistilBERT (distilbert-base-uncased): ", "Giữ nguyên độ rộng ẩn d = 768 và 12 attention head nhưng giảm số tầng Transformer từ 12 xuống 6 (~66,96 triệu tham số, artifact ~256,33 MiB), đạt tốc độ nhanh hơn 60% so với BERT-base trong khi bảo toàn ~97% năng lực biểu diễn thông qua tổ hợp hàm mất mát MLM, Distillation Cross-Entropy và Cosine Embedding Loss."))
    body.append(p_bullet("TinyBERT (TinyBERT_General_4L_312D): ", "Chưng cất hai giai đoạn (pretraining và task-specific) xuống chỉ còn 4 tầng với chiều ẩn d = 312 (~14,35 triệu tham số, artifact chỉ 55,66 MiB — nhỏ hơn DistilBERT 78,3%), rất phù hợp cho thiết bị biên tài nguyên hạn hẹp."))

    tbl_models = [
        ["Logistic Regression", "Tuyến tính + TF-IDF char 3–5 (L2)", "50.000 features (~0,80 MiB)", "Rất nhanh (~0,084 ms/URL), dễ giải thích trọng số.", "Không nắm bắt thứ tự ngữ cảnh dài của tên miền + đường dẫn."],
        ["Linear SVM", "Max-margin + Squared Hinge", "50.000 features (~0,80 MiB)", "Biên phân tách tốt trên vector thưa, AUC cao trong nhóm cổ điển.", "Không xuất xác suất tự nhiên, nhạy cảm với biến thiên tỷ lệ lớp."],
        ["Random Forest", "Ensemble 200 cây quyết định (Gini)", "73,93 MiB", "Xử lý phi tuyến, Specificity cao (0,9521).", "Kém hiệu quả trên ma trận thưa 50k chiều, Recall thấp (0,8557)."],
        ["TinyBERT (4L-312D)", "Transformer chưng cất siêu nhẹ", "14,35M params (55,66 MiB)", "Nhỏ gọn hơn 78,3% so với DistilBERT, giữ F1 = 0,9316.", "Dung lượng biểu diễn hẹp hơn DistilBERT ở các ca ngữ nghĩa phức tạp."],
        ["DistilBERT (6L-768D)", "Transformer chưng cất + hiệu chuẩn", "66,96M params (256,33 MiB)", "Độ chính xác và F1 cao nhất (0,9381), hiểu quan hệ host–path.", "Cần dữ liệu cân bằng độ dài & hiệu chuẩn để tránh over-confidence."],
    ]
    body.append(p_table(["Mô hình", "Cơ chế cốt lõi", "Quy mô / Kích thước", "Ưu điểm chính", "Hạn chế cần lưu ý"], tbl_models, [1700, 1900, 1700, 2150, 2150]))
    body.append(p_caption("Bảng 2.1. So sánh đặc tính kỹ thuật 5 mô hình học máy sử dụng trong đề tài."))

    body.append(p_text("2.3.3. Khử thiên lệch, hiệu chuẩn nhiệt độ và kết hợp Hybrid", style="Heading3"))
    body.append(
        p_text(
            "Khi đưa DistilBERT vào ứng dụng web thực tế quét ảnh QR đa dạng, phân tích ở Chương 1 cho thấy mô hình Transformer dễ quá tự tin (sharp logits) và phụ thuộc vào độ dài URL nếu phân bố train lệch. Vì vậy, nghiên cứu áp dụng ba kỹ thuật bổ trợ trên tập huấn luyện và tập kiểm định (Validation):",
            first_line=480,
        )
    )
    body.append(p_bullet("1. Chuẩn hóa & Cân bằng độ dài (Debiasing): ", "Loại bỏ tiền tố https?://(www.)? trước khi tokenize; lấy mẫu phân tầng sao cho phân bố độ dài (5 khoảng <=25, 25–35, 35–50, 50–80, >80 ký tự) của benign và phishing bằng nhau, bổ sung từ tập benign_not_sampled tách biệt tên miền, và mô phỏng cắt ngắn '...' (15%)."))
    body.append(p_bullet("2. Hiệu chuẩn nhiệt độ (Temperature Scaling): ", "Tìm hệ số T > 0 trên tập Validation bằng cách tối thiểu hóa Negative Log-Likelihood (NLL) mà không làm thay đổi thứ tự xếp hạng logit:"))
    body.append(p_formula("P_DB(y=1 | z) = softmax(z / T)_1,   T* = arg min_T NLL_val(z / T, y_val)"))
    body.append(p_bullet("3. Kết hợp Hybrid (DistilBERT + TF-IDF Calibrator): ", "Hòa trộn xác suất ngữ cảnh của DistilBERT với bộ phân loại TF-IDF đa cấp (char_wb 3–5 + word 1–2, LogisticRegression class_weight='balanced', C=0.5) theo trọng số w và ngưỡng quyết định τ tối ưu trên Validation:"))
    body.append(p_formula("P_hybrid(u) = (1 - w) · P_DB(u; T*) + w · P_TFIDF(u),   Nhãn = PHISHING nếu P_hybrid(u) >= τ"))

    body.append(p_text("2.4. Giao thức chia tách biệt tên miền và các chỉ số đánh giá", style="Heading2"))
    body.append(
        p_text(
            "Để tránh rò rỉ dữ liệu khiến mô hình 'nhớ tên miền' thay vì học đặc trưng tổng quát, toàn bộ 189.613 URL sạch được nhóm theo tên miền đăng ký gốc (registered_domain / eTLD+1 tra cứu từ Public Suffix List) rồi mới chia tỷ lệ 70% Train / 15% Validation / 15% Test qua 5 seed (42–46). Các chỉ số đánh giá chính gồm:",
            first_line=480,
        )
    )
    body.append(p_formula("Accuracy = (TP + TN) / (TP + TN + FP + FN)   |   Specificity = TN / (TN + FP)"))
    body.append(p_formula("Precision = TP / (TP + FP)   |   Recall = TP / (TP + FN)   |   F1 = 2·Precision·Recall / (Precision + Recall)"))
    body.append(p_page_break())

    # ==================== CHUONG 3 ====================
    body.append(p_text("CHƯƠNG 3: PHƯƠNG PHÁP NGHIÊN CỨU VÀ TRIỂN KHAI HỆ THỐNG", style="ChapterTitle"))
    body.append(p_text("3.1. Quy trình đề xuất tổng thể và kiến trúc Web 3 tầng", style="Heading2"))
    body.append(
        p_text(
            "Hệ thống hoàn chỉnh (Quishing Guard) được thiết kế theo kiến trúc tách lớp gồm 5 giai đoạn xử lý từ lúc tiếp nhận ảnh QR đến khi hiển thị kết quả phân loại, khôi phục đích đến và ghi nhận phản hồi người dùng phục vụ tái huấn luyện:",
            first_line=480,
        )
    )
    body.append(p_image("rId102", 102, figs["arch"], max_width_inches=6.3))
    body.append(p_caption("Hình 3.1. Kiến trúc tổng thể hệ thống Quishing Guard 3 tầng và quy trình xử lý 5 bước."))

    body.append(p_bullet("Bước 1 — Tiền xử lý dữ liệu (01_build_dataset_clean.py): ", "Lọc 651.191 dòng gốc về bài toán nhị phân benign/phishing (522.214 dòng), loại 4.120 URL lỗi cú pháp/ký tự điều khiển/hostname sai, loại 3.934 URL (7.890 dòng) xung đột nhãn, khử trùng lặp còn 420.474 benign và 89.613 phishing duy nhất; lấy mẫu 100.000 benign tạo dataset_all.csv (189.613 dòng) và lưu phần còn lại vào benign_not_sampled.csv (320.474 dòng)."))
    body.append(p_bullet("Bước 2 — Chia tách biệt tên miền (04_build_domain_split_revised.py): ", "Ánh xạ từng URL về registered_domain/eTLD+1 qua tldextract snapshot và kiểm toán chồng lấn tại 3 mức (Exact URL, Hostname, Registered Domain)."))
    body.append(p_bullet("Bước 3 — Giải mã QR & Mở rộng URL (qr_decoder.py, url_expander.py): ", "Khôi phục payload sạch từ ảnh QR nhiều mật độ/nhiễu và mở rộng chuỗi chuyển hướng HTTP một cách an toàn."))
    body.append(p_bullet("Bước 4 — Huấn luyện & Tái huấn luyện mô hình ML (05, 06, 16_train_distilbert_web.py): ", "Đánh giá benchmark 5 mô hình đa seed và huấn luyện mô hình DistilBERT Hybrid khử thiên lệch cho môi trường Web, tự động xuất báo cáo .docx sau khi train (training_docx_reporter.py)."))
    body.append(p_bullet("Bước 5 — Triển khai Web Fullstack 3 tầng: ", "Giao diện Next.js 15 (cổng 3000), Backend Node.js Express + SQLite (cổng 4000, hỗ trợ đăng ký/đăng nhập email, lịch sử quét kèm ghi chú cá nhân, vote Đúng/Sai và bình luận), và Python FastAPI ML Service (cổng 8001)."))

    body.append(p_text("3.2. Triển khai mô-đun giải mã QR đa tầng và mở rộng URL an toàn", style="Heading2"))
    tbl_prep = [
        ["Giải mã QR 4 tầng\n(qr_decoder.py)", "OpenCV QRCodeDetector gốc -> CLAHE + Otsu/Adaptive Threshold -> Phóng đại Cubic 3x + làm sắc nét Sharpen -> pyzbar fallback.", "Xử lý thành công các ảnh QR mật độ cao (version 30–40), độ tương phản thấp, mờ hoặc độ phân giải kém."],
        ["Làm sạch Payload", "Bóc tách wrapper pandas ('100000  https://...\\nName: url, dtype: object'), phát hiện WIFI/VCARD/tel/mailto/text thuần.", "Tách riêng non-URL text khỏi luồng mở rộng HTTP; chuẩn hóa IDNA UTS-46."],
        ["Bảo vệ SSRF & Đuôi tệp\n(url_expander.py)", "Tiền kiểm tra 30 đuôi tệp thực thi/dữ liệu (.apk, .exe, .zip, .pdf...); chặn IP loopback, private, link-local, multicast, reserved trước mỗi hop.", "Ngăn tấn công SSRF vào mạng nội bộ và không tải nhầm tệp nhị phân độc hại."],
        ["Mở rộng HTTP đa hop", "Ưu tiên HTTP HEAD, tự động fallback GET (Range bytes=0-8191 + phân tích meta refresh) khi gặp 403/405/501; tối đa 12 hop, phát hiện vòng lặp.", "Khôi phục tên miền đích thực sự ẩn sau bit.ly, tinyurl, goo.gl hoặc chuyển hướng nhiều tầng."],
    ]
    body.append(p_table(["Thành phần", "Cơ chế cài đặt chi tiết", "Vai trò bảo mật & độ tin cậy"], tbl_prep, [2200, 4400, 3000]))
    body.append(p_caption("Bảng 3.1. Chi tiết triển khai mô-đun giải mã QR và mở rộng liên kết HTTP."))

    body.append(p_text("3.3. Triển khai huấn luyện, khử thiên lệch và hiệu chuẩn mô hình học máy", style="Heading2"))
    body.append(
        p_text(
            "Đây là phần trọng tâm của hệ thống giúp chuyển từ mô hình nghiên cứu sang mô hình vận hành chính xác trên dữ liệu QR thực tế. Khi thử nghiệm lần đầu trên Web với ảnh QR benign từ tập Kaggle (như mã 100000: https://www.akpsi.org/donations/), DistilBERT huấn luyện trên 4.000 mẫu ban đầu đã nhận nhầm thành PHISHING (xác suất 0,771). Qua chẩn đoán định lượng, việc kéo dài URL giả định thành akpsi.org/donations/about-us-and-scholarship-fund làm xác suất tụt ngay xuống 0,034 — chứng minh mô hình đã học nhầm đường tắt 'URL ngắn = PHISHING'.",
            first_line=480,
        )
    )
    body.append(
        p_text(
            "Dưới đây là các bước triển khai thực tế trong 16_train_distilbert_web.py và quishing_web_app.py để giải quyết triệt để vấn đề này:",
            first_line=480,
        )
    )

    body.append(p_code_box(
        "Bước A — Chuẩn hóa bỏ scheme+www và tăng cường mô phỏng cắt chuỗi '...' (16_train_distilbert_web.py)",
        [
            "SCHEME_WWW_RE = re.compile(r\"^https?://(?:www\\.)?\", re.IGNORECASE)",
            "",
            "def canonicalize_for_model(url: str) -> str:",
            "    return SCHEME_WWW_RE.sub(\"\", str(url).strip().lower())",
            "",
            "def apply_truncation_augmentation(urls: list[str], prob: float, seed: int) -> list[str]:",
            "    rng = np.random.default_rng(seed)",
            "    out = []",
            "    for u in urls:",
            "        if len(u) > 42 and rng.random() < prob:  # prob = 0.15 đều cho cả benign & phishing",
            "            cut = int(rng.integers(32, 49))",
            "            out.append(u[:cut] + \"...\")",
            "        else:",
            "            out.append(u)",
            "    return out",
        ],
    ))
    body.append(p_caption("Hình 3.2. Mã nguồn chuẩn hóa tiền tố và tăng cường mô phỏng chuỗi cắt ngắn '...'."))

    body.append(p_code_box(
        "Bước B — Lấy mẫu cân bằng theo độ dài kết hợp nguồn benign bổ sung tách biệt tên miền",
        [
            "def sample_length_matched(df_with_s: pd.DataFrame, max_rows: int, seed: int, benign_to_phish_ratio: float = 1.0):",
            "    work = df_with_s.copy()  # gộp train_with_domains + benign_not_sampled (đã loại sạch tên miền val/test)",
            "    work[\"len_bin\"] = pd.cut(work[\"s\"].str.len(), bins=[0, 25, 35, 50, 80, 100000], labels=False)",
            "    p_all, b_all = work[work[\"label\"] == 1], work[work[\"label\"] == 0]",
            "    bin_fracs = p_all[\"len_bin\"].value_counts().sort_index() / max(1, len(p_all))",
            "    parts = []",
            "    for b_id, frac in bin_fracs.items():",
            "        sub1, sub0 = p_all[p_all[\"len_bin\"] == b_id], b_all[b_all[\"len_bin\"] == b_id]",
            "        want1 = min(len(sub1), max(1, int(round((max_rows / 2) * frac))))",
            "        want0 = min(len(sub0), max(1, int(round((max_rows / 2) * frac))))",
            "        parts.extend([sub0.sample(n=want0, random_state=seed), sub1.sample(n=want1, random_state=seed)])",
            "    return pd.concat(parts, ignore_index=True).sample(frac=1.0, random_state=seed).reset_index(drop=True)",
        ],
    ))
    body.append(p_caption("Hình 3.3. Mã nguồn lấy mẫu cân bằng độ dài giữa hai lớp trên 5 khoảng độ dài URL."))

    body.append(p_code_box(
        "Bước C — Fine-tuning DistilBERT tầng 4–5 trên CPU bằng Cached Dynamic Padding & Cosine LR",
        [
            "# Cache biểu diễn ẩn tại đầu vào layer[4] (đóng băng embeddings + layers 0..3) để tăng tốc 3x trên CPU",
            "tr_batches = extract_top_block_inputs(model, tokenizer, train_urls, train_labels, max_len=72, unfreeze_from_layer=4)",
            "trainable = [p for p in model.parameters() if p.requires_grad]  # layer[4], layer[5], pre_classifier, classifier",
            "optimizer = torch.optim.AdamW(trainable, lr=6e-5, weight_decay=0.02)",
            "scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs * len(tr_batches))",
            "loss_fn = nn.CrossEntropyLoss(label_smoothing=0.05)",
            "# Chọn checkpoint tốt nhất dựa trên 0.5 * F1_val + 0.5 * Balanced_Accuracy_val qua 6 epochs",
        ],
    ))
    body.append(p_caption("Hình 3.4. Mã nguồn tối ưu huấn luyện DistilBERT tầng 4–5 với Label Smoothing và Dynamic Padding."))

    body.append(p_code_box(
        "Bước D — Huấn luyện TF-IDF Calibrator & Hiệu chuẩn nhiệt độ T trên tập Validation",
        [
            "tfidf_pipe = Pipeline([",
            "    (\"features\", FeatureUnion([",
            "        (\"char\", TfidfVectorizer(analyzer=\"char_wb\", ngram_range=(3, 5), min_df=3, max_features=80000, sublinear_tf=True)),",
            "        (\"word\", TfidfVectorizer(analyzer=\"word\", token_pattern=r\"[a-z0-9\\-]+\", ngram_range=(1, 2), min_df=3, max_features=40000, sublinear_tf=True)),",
            "    ])),",
            "    (\"clf\", LogisticRegression(max_iter=400, C=0.5, class_weight=\"balanced\", n_jobs=-1)),",
            "])",
            "tfidf_pipe.fit(tfidf_pool[\"s\"].tolist(), tfidf_pool[\"label\"].to_numpy())  # ~142.371 URL cân bằng độ dài",
            "temp_res = minimize_scalar(lambda t: log_loss(val_y_arr, expit(val_db_diff / t)), bounds=(0.5, 5.0), method=\"bounded\")",
            "# Kết quả hiệu chuẩn trên Validation: T* = 1.209, calibrator_weight = 0.50, decision_threshold = 0.55",
        ],
    ))
    body.append(p_caption("Hình 3.5. Mã nguồn huấn luyện TF-IDF Calibrator và tìm hệ số nhiệt độ tối ưu T*."))

    body.append(p_code_box(
        "Bước E — Suy luận Hybrid thời gian thực trong hệ thống Web (quishing_web_app.py)",
        [
            "with torch.no_grad():",
            "    logits = self.model(**inp).logits / max(1e-3, self.distilbert_temperature)",
            "    probs = torch.softmax(logits, dim=1).cpu().numpy()[0]",
            "p_phish = float(probs[1])",
            "if self.calibrator is not None:",
            "    cal_input = re.sub(r\"^https?://(?:www\\.)?\", \"\", str(url).strip().lower())",
            "    p_cal = float(self.calibrator.predict_proba([cal_input])[0, 1])",
            "    p_phish = (1.0 - self.calibrator_weight) * p_phish + self.calibrator_weight * p_cal",
            "pred_id = 1 if p_phish >= self.decision_threshold else 0",
        ],
    ))
    body.append(p_caption("Hình 3.6. Mã nguồn suy luận Hybrid tại QuishingAnalyzer.predict_url()."))
    body.append(p_page_break())

    # ==================== CHUONG 4 ====================
    body.append(p_text("CHƯƠNG 4: KẾT QUẢ THỰC NGHIỆM VÀ ĐÁNH GIÁ", style="ChapterTitle"))
    body.append(p_text("4.1. Kết quả làm sạch dữ liệu và kiểm toán rò rỉ tên miền", style="Heading2"))
    body.append(
        p_text(
            "Quy trình tiền xử lý dữ liệu và kiểm toán phân chia theo tên miền đăng ký (eTLD+1) đã chạy hoàn chỉnh, đảm bảo không có bất kỳ URL, hostname hay tên miền gốc nào xuất hiện đồng thời giữa tập Train, Validation và Test:",
            first_line=480,
        )
    )
    clean_tbl = [
        ["Số dòng gốc malicious_phish.csv (4 nhãn)", "651.191", "100%"],
        ["Lọc bài toán nhị phân benign + phishing", "522.214", "80,19%"],
        ["Loại URL không hợp lệ (ký tự điều khiển / cú pháp / hostname)", "-4.120", "0,63%"],
        ["Loại URL xung đột nhãn (cùng URL chuẩn hóa mang 2 nhãn)", "-7.890 dòng (3.934 URL)", "1,21%"],
        ["Loại bản sao trùng lặp cùng nhãn", "-117", "0,02%"],
        ["Tổng URL hợp lệ duy nhất (Benign / Phishing)", "420.474 / 89.613", "82,4% / 17,6%"],
        ["Tập chuẩn dataset_all.csv (lấy mẫu 100k Benign + toàn bộ Phishing)", "189.613 (seed 42: 133.168 / 27.999 / 28.446)", "79.468 eTLD+1 duy nhất"],
        ["Tập dự trữ benign_not_sampled.csv (dùng bổ sung cân bằng độ dài)", "320.474 (250.968 tách biệt val/test)", "100% sạch"],
    ]
    body.append(p_table(["Giai đoạn xử lý dữ liệu", "Số lượng bản ghi", "Ghi chú / Tỷ lệ"], clean_tbl, [4400, 2800, 2400], right_align_cols={1}))
    body.append(p_caption("Bảng 4.1. Kết quả làm sạch dữ liệu từ tập malicious_phish.csv."))

    leak_tbl = [
        ["Exact URL overlap (URL chuẩn hóa trùng khớp)", "15 (5 seeds × 3 cặp) / seed_42: 3", "0", "PASS"],
        ["Hostname overlap (Tên máy chủ trùng khớp)", "15 (5 seeds × 3 cặp) / seed_42: 3", "0", "PASS"],
        ["Registered domain / eTLD+1 overlap", "15 (5 seeds × 3 cặp) / seed_42: 3", "0", "PASS"],
        ["Tổng hợp kiểm toán toàn bộ", "45/45 (đa seed) & 9/9 (seed_42)", "0", "100% PASS"],
    ]
    body.append(p_table(["Cấp độ kiểm toán rò rỉ", "Số cặp phân vùng kiểm tra", "Số trùng lặp", "Trạng thái"], leak_tbl, [3500, 2700, 1700, 1700], center_align_cols={2, 3}))
    body.append(p_caption("Bảng 4.2. Kết quả kiểm toán chống rò rỉ dữ liệu tại 3 cấp độ."))

    body.append(p_text("4.2. Kết quả thực nghiệm giải mã QR và mở rộng liên kết HTTP", style="Heading2"))
    body.append(
        p_text(
            "Hai bộ kiểm thử định lượng độc lập (12_eval_qr_and_url_expansion.py trên 130 ảnh + 115 tình huống HTTP, và 14/15_eval trên 700 ảnh QR Kaggle + 651.191 URL thực tế) cho thấy hệ thống tiền xử lý cải thiện đột biến tỷ lệ khôi phục liên kết đích:",
            first_line=480,
        )
    )
    prep_eval_tbl = [
        ["Giải mã ảnh QR tổng hợp (120 ảnh, 6 điều kiện)", "84,17% (low_res chỉ 10%)", "100,0% (TB 18,54 ms/ảnh)", "+15,83% (+90% ở low_res)"],
        ["Giải mã 700 ảnh QR Kaggle (7 versions: v2–v40)", "69,43% (v30: 2%; v40: 0%)", "100,0% (700/700 ảnh; sạch 100% pandas)", "+30,57% (cứu 100% v30–v40)"],
        ["Kiểm thử mở rộng URL an toàn (15 kịch bản, 115 ca)", "Không kiểm tra SSRF / không mở rộng", "100% chính xác (chặn SSRF, loopback, .apk, 12-hop)", "An toàn 15/15 kịch bản"],
        ["Khôi phục liên kết đích End-to-End (28 ảnh QR rút gọn)", "10,71%", "100,0% (TB 126,38 ms/ảnh)", "+89,29%"],
        ["Mở rộng URL rút gọn thật trên malicious_phish.csv (587 URL)", "Không phân giải bit.ly / t.co / goo.gl", "280/587 mở rộng thành công (137 đổi tên miền đích)", "Phát hiện 137 domain ẩn"],
    ]
    body.append(p_table(["Bài kiểm thử tiền xử lý", "Baseline OpenCV gốc", "Hệ thống đề xuất (Đa tầng + Expand)", "Cải thiện / Ý nghĩa"], prep_eval_tbl, [2700, 2100, 2700, 2100]))
    body.append(p_caption("Bảng 4.3. Tổng hợp kết quả giải mã QR đa tầng và mở rộng liên kết HTTP."))

    if existing_figs["qr_cond"].exists():
        body.append(p_image("rId201", 201, existing_figs["qr_cond"], max_width_inches=5.9))
        body.append(p_caption("Hình 4.1. So sánh tỷ lệ giải mã ảnh QR thành công qua 6 điều kiện suy biến hình ảnh."))
    if existing_figs["kaggle_ver"].exists():
        body.append(p_image("rId202", 202, existing_figs["kaggle_ver"], max_width_inches=5.9))
        body.append(p_caption("Hình 4.2. Tỷ lệ giải mã 700 ảnh QR Kaggle Multi-version theo 7 phiên bản QR (v2 đến v40)."))
    if existing_figs["track_a"].exists() and existing_figs["track_b"].exists():
        body.append(p_image("rId203", 203, existing_figs["track_a"], max_width_inches=5.9))
        body.append(p_image("rId204", 204, existing_figs["track_b"], max_width_inches=5.9))
        body.append(p_caption("Hình 4.3. Kết quả mở rộng URL thực tế trên tập 587 shortener (trên) và 200 URL phân tầng 4 lớp (dưới)."))

    body.append(p_text("4.3. Kết quả huấn luyện, so sánh 5 mô hình và tái huấn luyện khử thiên lệch", style="Heading2"))
    body.append(p_text("a) Đánh giá chuẩn 5 mô hình học máy qua 5 phân vùng tách biệt tên miền (Seeds 42–46):", bold=True))
    body.append(
        p_text(
            "Trên bộ dữ liệu chuẩn hóa 189.613 URL (chia đều trên 5 seed độc lập, huấn luyện đầy đủ toàn bộ ~133k URL train/seed), hai mô hình Transformer nhẹ vượt trội hoàn toàn cả 3 mô hình học máy truyền thống trên mọi thước đo tổng hợp:",
            first_line=480,
        )
    )
    tbl_5m = [
        ["DistilBERT (6L-768D)", "0,9418 ± 0,0077", "0,9420 ± 0,0165", "0,9344 ± 0,0087", "0,9484 ± 0,0160", "0,9381 ± 0,0078", "0,9874 ± 0,0021"],
        ["TinyBERT (4L-312D)", "0,9363 ± 0,0083", "0,9424 ± 0,0085", "0,9212 ± 0,0178", "0,9498 ± 0,0074", "0,9316 ± 0,0094", "0,9845 ± 0,0033"],
        ["Logistic Regression", "0,9173 ± 0,0157", "0,9289 ± 0,0218", "0,8931 ± 0,0160", "0,9389 ± 0,0194", "0,9106 ± 0,0168", "0,9703 ± 0,0073"],
        ["Linear SVM", "0,9154 ± 0,0230", "0,9207 ± 0,0342", "0,8986 ± 0,0196", "0,9304 ± 0,0321", "0,9093 ± 0,0238", "0,9707 ± 0,0099"],
        ["Random Forest", "0,9067 ± 0,0151", "0,9409 ± 0,0045", "0,8557 ± 0,0301", "0,9521 ± 0,0026", "0,8961 ± 0,0182", "0,9671 ± 0,0082"],
    ]
    body.append(p_table(["Mô hình", "Accuracy", "Precision", "Recall", "Specificity", "F1-Score", "ROC-AUC"], tbl_5m, [1800, 1300, 1300, 1300, 1300, 1300, 1300], right_align_cols={1, 2, 3, 4, 5, 6}))
    body.append(p_caption("Bảng 4.4. So sánh hiệu năng 5 mô hình học máy qua 5 seed tách biệt tên miền (Mean ± SD)."))

    body.append(p_image("rId103", 103, figs["five_models"], max_width_inches=6.2))
    body.append(p_caption("Hình 4.4. Biểu đồ so sánh Accuracy, Precision, Recall, F1-Score và ROC-AUC giữa 5 mô hình."))

    tbl_stat = [
        ["DistilBERT vs TinyBERT", "+0,0065 ([0,0002; 0,0128])", "1,29 (p = 0,0625)", "DistilBERT: 256,33 MiB | 1,458 ms/URL | 56,60 phút"],
        ["DistilBERT vs Logistic Regression", "+0,0275 ([0,0124; 0,0427])", "2,26 (p = 0,0625)", "TinyBERT: 55,66 MiB (-78,3%) | 1,262 ms/URL | 38,93 phút"],
        ["DistilBERT vs Linear SVM", "+0,0288 ([0,0055; 0,0520])", "1,54 (p = 0,0625)", "Logistic Regression: 0,80 MiB | 0,084 ms/URL | 0,54 phút"],
        ["DistilBERT vs Random Forest", "+0,0420 ([0,0257; 0,0583])", "3,19 (p = 0,0625)", "Random Forest: 73,93 MiB | 0,254 ms/URL | 11,48 phút"],
    ]
    body.append(p_table(["Cặp so sánh (ΔF1)", "Chênh lệch F1 (95% CI)", "Cohen's dz (Wilcoxon)", "Chi phí tài nguyên & độ trễ"], tbl_stat, [2300, 2300, 1900, 3100]))
    body.append(p_caption("Bảng 4.5. Kiểm định thống kê cặp và đánh đổi chi phí tài nguyên 5 mô hình."))

    body.append(p_image("rId104", 104, figs["tradeoff"], max_width_inches=6.2))
    body.append(p_caption("Hình 4.5. Biểu đồ đánh đổi giữa kích thước lưu trữ / độ trễ suy luận và F1-Score."))

    body.append(p_text("b) Kết quả tái huấn luyện khử thiên lệch mô hình Web (16_train_distilbert_web.py):", bold=True, space_before=120))
    body.append(
        p_text(
            "Sau khi phát hiện sự cố URL benign ngắn trên Kaggle bị DistilBERT dự đoán nhầm thành PHISHING, phiên bản tái huấn luyện mới (9.998 mẫu cân bằng độ dài từ train + 250.968 benign bổ sung, tăng cường cắt ngắn 15%, mở khóa tầng 4–5 trong 6 epoch, kết hợp bộ hiệu chuẩn TF-IDF cân bằng độ dài và nhiệt độ T = 1.209 ở ngưỡng 0.55) đã cải thiện mạnh đồng thời cả tập kiểm thử tách biệt tên miền lẫn dữ liệu QR thực tế Kaggle:",
            first_line=480,
        )
    )
    tbl_debias = [
        ["DistilBERT cũ (4k mẫu, tầng 5)", "0,8633", "0,8705", "0,9392", "17/41 (41,5%)", "40/46 (87,0%)", "0,771 (PHISHING - Sai)"],
        ["DistilBERT mới (10k cân bằng, tầng 4–5)", "0,8853", "0,8871", "0,9496", "30/41 (73,2%)", "36/46 (78,3%)", "0,581"],
        ["Hybrid mới (DB T=1.209 + TF-IDF w=0,5)", f"{tm['accuracy']:.4f}", f"{tm['f1']:.4f}", f"{tm['roc_auc']:.4f}", "34/41 (82,9%)", "36/46 (78,3%)", "0,5449 (BENIGN - Đúng)"],
    ]
    body.append(p_table(["Phiên bản mô hình Web", "Test Acc", "Test F1", "Test AUC", "Kaggle Benign", "Kaggle Malicious", "Mẫu akpsi.org/donations/"], tbl_debias, [2300, 950, 950, 950, 1450, 1450, 1550], right_align_cols={1, 2, 3}))
    body.append(p_caption("Bảng 4.6. Đối chiếu kết quả trước và sau tái huấn luyện khử thiên lệch trên Test1500, Kaggle QR (87 URL) và ca thực tế của người dùng."))

    body.append(p_image("rId105", 105, figs["debias"], max_width_inches=6.2))
    body.append(p_caption("Hình 4.6. Cải thiện độ chính xác trên tập Test1500 và tỷ lệ nhận diện đúng ảnh QR Benign Kaggle (41,5% -> 82,9%)."))
    body.append(p_image("rId106", 106, figs["cm_val"], max_width_inches=6.2))
    body.append(p_caption(f"Hình 4.7. Ma trận nhầm lẫn trên Test1500 (TN={cm['tn']}, FP={cm['fp']}, FN={cm['fn']}, TP={cm['tp']}) và đồ thị hiệu chuẩn ngưỡng trên Validation."))

    body.append(
        p_text(
            "Kiểm thử đầu cuối trực tiếp qua API dịch vụ ML (http://127.0.0.1:8001/analyze và cổng Web 3000) trên 8 ảnh QR mẫu từ Multi-version QR codes dataset cho kết quả chính xác 8/8: các ảnh benign gồm akpsi.org/donations/ (p=0,5449 -> BENIGN), akrofire.com/MohawkWovenNylonCarpe... (p=0,5404 -> BENIGN), akron.com/20060921/wsl57.asp (p=0,2580 -> BENIGN), akufen.ca/ (p=0,0810 -> BENIGN), al-anon-montreal.org/H20reunionsan... (p=0,0455 -> BENIGN); và các ảnh malicious gồm patelmunaf.com/adobe/adobe/ (p=0,9503 -> PHISHING), atrading.akid.website/wp-admin/css/colo... (p=0,9230 -> PHISHING), asiatechno.kz/admin/document/version/cl... (p=0,9437 -> PHISHING).",
            first_line=480,
        )
    )

    body.append(p_text("4.4. Thảo luận, phân tích lỗi biên và hướng phát triển", style="Heading2"))
    body.append(
        p_text(
            "Mặc dù tỷ lệ nhận diện đúng benign trên Kaggle đã tăng gấp đôi từ 41,5% lên 82,9% (ROC-AUC Kaggle đạt 0,8913), vẫn còn 7/41 URL benign rất ngắn và tên miền ít gặp (như akwarner.com/sade/, alaa.se/work/yoopa/, akripol.si/en/podjetje/) và 10/46 URL độc hại có tên miền ít đặc trưng nghi vấn (như bestchanle.net.ru/, directregelen.org/abn%20amro/) bị phân loại nhầm ở vùng biên.",
            first_line=480,
        )
    )
    body.append(p_bullet("Giới hạn bản chất của phân tích thuần chuỗi URL: ", "Khi không tra cứu danh sách uy tín tên miền (Tranco/Alexa), chứng chỉ SSL, tuổi tên miền WHOIS hay nội dung HTML, một URL ngắn dạng 'domain-lạ.tld/từ-khóa/' có phân bố ký tự gần như đồng nhất giữa trang doanh nghiệp nhỏ và trang giả mạo."))
    body.append(p_bullet("Hướng cải tiến tiếp theo: ", "(1) Tận dụng vòng phản hồi vote Đúng/Sai và bình luận thu thập trong SQLite/JSONL của website để bổ sung các ca thực tế đã xác minh vào tập tái huấn luyện; (2) Bổ sung đặc trưng ngoại biên nhẹ như tuổi tên miền WHOIS, chỉ số xếp hạng uy tín và kiểm tra độ tương đồng tiêu đề thương hiệu."))
    body.append(p_page_break())

    # ==================== KET LUAN ====================
    body.append(p_text("KẾT LUẬN", style="ChapterTitle"))
    body.append(
        p_text(
            "Đề tài đã xây dựng và kiểm chứng toàn diện một hệ thống phát hiện tấn công Quishing thực tế, kết nối liền mạch từ khâu xử lý thị giác máy tính (giải mã ảnh QR đa tầng đạt 100% trên 700 ảnh Kaggle và 120 ảnh suy biến), khâu mạng an toàn (mở rộng chuỗi chuyển hướng HTTP chống SSRF và lọc tệp thực thi đạt 100% ở 15 kịch bản), đến khâu cốt lõi là huấn luyện và hiệu chuẩn mô hình học máy.",
            first_line=480,
        )
    )
    body.append(
        p_text(
            "Về mặt học máy, nghiên cứu khẳng định ưu thế vượt trội của các mô hình Transformer nén gọn (DistilBERT đạt F1 = 0,9381 ± 0,0078, ROC-AUC = 0,9874; TinyBERT giảm 78,3% dung lượng nhưng vẫn đạt F1 = 0,9316) so với Logistic Regression, Linear SVM và Random Forest trên giao thức đánh giá tách biệt tên miền. Đặc biệt, bằng việc chẩn đoán đúng nguyên nhân thiên lệch độ dài và ký tự cắt ngắn '...', quy trình tái huấn luyện khử thiên lệch kết hợp hiệu chuẩn nhiệt độ T = 1.209 và TF-IDF Calibrator đã giải quyết hiệu quả lỗi nhận nhầm ảnh QR benign trên môi trường Web thật, nâng Test ROC-AUC lên 0,9563 và Kaggle benign lên 82,9%, sẵn sàng triển khai và tích hợp báo cáo tự động sau mỗi lần huấn luyện.",
            first_line=480,
        )
    )
    body.append(p_page_break())

    # ==================== TAI LIEU THAM KHAO ====================
    body.append(p_text("TÀI LIỆU THAM KHẢO", style="ChapterTitle"))
    refs = [
        "[1] A. Rafsanjani et al., 'QsecR: Secure QR Code Scanner According to a Novel Malicious URL Detection Framework,' IEEE Access, 2023.",
        "[2] V. Sanh, L. Debut, J. Chaumond, and T. Wolf, 'DistilBERT, a distilled version of BERT: smaller, faster, cheaper and lighter,' NeurIPS Workshop on Energy Efficient Machine Learning and Cognitive Computing, 2019.",
        "[3] X. Jiao et al., 'TinyBERT: Distilling BERT for Natural Language Understanding,' Findings of EMNLP, 2020.",
        "[4] K. Haynes, H. Shirazi, and I. Ray, 'Lightweight URL-based phishing detection using natural language processing transformers for mobile devices,' Procedia Computer Science, vol. 191, pp. 127–134, 2021.",
        "[5] L. Breiman, 'Random Forests,' Machine Learning, vol. 45, no. 1, pp. 5–32, 2001.",
        "[6] A. Vaswani et al., 'Attention Is All You Need,' Advances in Neural Information Processing Systems (NeurIPS), 2017.",
        "[7] J. Devlin et al., 'BERT: Pre-training of Deep Bidirectional Transformers for Language Understanding,' NAACL-HLT, 2019.",
        "[8] C. Guo, G. Pleiss, Y. Sun, and K. Q. Weinberger, 'On Calibration of Modern Neural Networks,' ICML, 2017.",
        "[9] M. Siddhartha, 'Malicious URLs Dataset (651,191 URLs),' Kaggle Repository.",
        "[10] Kaggle Dataset, 'Multi-version QR Codes Dataset (versions 2, 6, 7, 10, 20, 30, 40).' ",
    ]
    for rf in refs:
        body.append(p_text(rf, align="left", size_half_pt=24, space_after=80))

    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        "<w:body>"
        + "".join(body)
        + '<w:sectPr>'
        '<w:footerReference w:type="default" r:id="rId2"/>'
        '<w:pgSz w:w="11906" w:h="16838"/>'
        '<w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1417" w:header="708" w:footer="708" w:gutter="0"/>'
        '</w:sectPr></w:body></w:document>'
    )

    img_entries: list[tuple[str, Path]] = [
        ("rId101", figs["data_bias"]),
        ("rId102", figs["arch"]),
        ("rId103", figs["five_models"]),
        ("rId104", figs["tradeoff"]),
        ("rId105", figs["debias"]),
        ("rId106", figs["cm_val"]),
    ]
    for rid, key in [("rId201", "qr_cond"), ("rId202", "kaggle_ver"), ("rId203", "track_a"), ("rId204", "track_b")]:
        if existing_figs[key].exists():
            img_entries.append((rid, existing_figs[key]))

    rels = [
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>',
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/>',
    ] + [
        f'<Relationship Id="{rid}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/{p.name}"/>'
        for rid, p in img_entries
    ]
    doc_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        + "".join(rels)
        + "</Relationships>"
    )

    output_docx.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_docx, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", CONTENT_TYPES_XML)
        zf.writestr("_rels/.rels", ROOT_RELS_XML)
        zf.writestr("word/styles.xml", STYLES_XML)
        zf.writestr("word/footer1.xml", FOOTER_XML)
        zf.writestr("word/document.xml", doc_xml)
        zf.writestr("word/_rels/document.xml.rels", doc_rels_xml)
        for _, p in img_entries:
            zf.write(p, f"word/media/{p.name}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Build full thesis-style Quishing DOCX report.")
    parser.add_argument("--output", type=Path, default=ROOT / "Bao_cao_chuyen_de_Quishing_DistilBERT.docx")
    args = parser.parse_args()
    build_report(args.output)
    print(f"Generated thesis-style DOCX: {args.output.resolve()} ({args.output.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
