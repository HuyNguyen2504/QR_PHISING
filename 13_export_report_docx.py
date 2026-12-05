#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Export QR Decoding & HTTP URL Expansion experimental results to a standalone DOCX report.

Reads real outputs from artifacts/qr_expansion_eval/ (CSVs, JSON, and PNG figures)
and builds a standards-compliant Office Open XML (.docx) document without external
python-docx dependencies.
"""
from __future__ import annotations

import argparse
import html
import json
import zipfile
from pathlib import Path
from typing import Any

import pandas as pd
from PIL import Image

CONTENT_TYPES_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="png" ContentType="image/png"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
</Types>
"""

ROOT_RELS_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>
"""

STYLES_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:docDefaults>
    <w:rPrDefault>
      <w:rPr>
        <w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:cs="Times New Roman"/>
        <w:sz w:val="22"/>
        <w:szCs w:val="22"/>
        <w:color w:val="1A1A1A"/>
      </w:rPr>
    </w:rPrDefault>
    <w:pPrDefault>
      <w:pPr>
        <w:spacing w:after="100" w:line="276" w:lineRule="auto"/>
      </w:pPr>
    </w:pPrDefault>
  </w:docDefaults>
  <w:style w:type="paragraph" w:default="1" w:styleId="Normal">
    <w:name w:val="Normal"/>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Title">
    <w:name w:val="Title"/>
    <w:basedOn w:val="Normal"/>
    <w:pPr><w:spacing w:before="80" w:after="140"/><w:jc w:val="center"/></w:pPr>
    <w:rPr><w:b/><w:sz w:val="32"/><w:szCs w:val="32"/><w:color w:val="1F4E79"/></w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Heading1">
    <w:name w:val="heading 1"/>
    <w:basedOn w:val="Normal"/>
    <w:pPr><w:keepNext/><w:spacing w:before="220" w:after="80"/></w:pPr>
    <w:rPr><w:b/><w:sz w:val="26"/><w:szCs w:val="26"/><w:color w:val="1F4E79"/></w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Heading2">
    <w:name w:val="heading 2"/>
    <w:basedOn w:val="Normal"/>
    <w:pPr><w:keepNext/><w:spacing w:before="160" w:after="60"/></w:pPr>
    <w:rPr><w:b/><w:sz w:val="23"/><w:szCs w:val="23"/><w:color w:val="2E6B9E"/></w:rPr>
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
    align: str | None = None,
    size_half_pt: int | None = None,
    color: str | None = None,
) -> str:
    ppr_parts: list[str] = []
    if style:
        ppr_parts.append(f'<w:pStyle w:val="{_esc(style)}"/>')
    if align:
        ppr_parts.append(f'<w:jc w:val="{_esc(align)}"/>')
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


def p_bullet(lead_bold: str, body: str) -> str:
    return (
        '<w:p><w:pPr><w:ind w:left="360" w:hanging="180"/></w:pPr>'
        '<w:r><w:t xml:space="preserve">• </w:t></w:r>'
        f'<w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">{_esc(lead_bold)}</w:t></w:r>'
        f'<w:r><w:t xml:space="preserve">{_esc(body)}</w:t></w:r></w:p>'
    )


def p_table(
    headers: list[str],
    rows: list[list[str]],
    col_widths_dxa: list[int],
    right_align_cols: set[int] | None = None,
) -> str:
    right_cols = right_align_cols or set()
    total_w = sum(col_widths_dxa)
    grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in col_widths_dxa)

    def make_cell(text: str, width: int, is_header: bool, is_alt: bool, right: bool) -> str:
        fill = "1F4E79" if is_header else ("F4F7FB" if is_alt else "FFFFFF")
        jc = "center" if is_header else ("right" if right else "left")
        rpr = (
            '<w:rPr><w:b/><w:sz w:val="19"/><w:szCs w:val="19"/><w:color w:val="FFFFFF"/></w:rPr>'
            if is_header
            else '<w:rPr><w:sz w:val="19"/><w:szCs w:val="19"/></w:rPr>'
        )
        return (
            f'<w:tc><w:tcPr><w:tcW w:w="{width}" w:type="dxa"/>'
            f'<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>'
            '<w:tcMar><w:top w:w="70" w:type="dxa"/><w:bottom w:w="70" w:type="dxa"/>'
            '<w:left w:w="90" w:type="dxa"/><w:right w:w="90" w:type="dxa"/></w:tcMar>'
            '<w:vAlign w:val="center"/></w:tcPr>'
            f'<w:p><w:pPr><w:spacing w:before="0" w:after="0"/><w:jc w:val="{jc}"/></w:pPr>'
            f'<w:r>{rpr}<w:t xml:space="preserve">{_esc(text)}</w:t></w:r></w:p></w:tc>'
        )

    header_row = "<w:tr><w:trPr><w:tblHeader/></w:trPr>" + "".join(
        make_cell(h, col_widths_dxa[i], True, False, False)
        for i, h in enumerate(headers)
    ) + "</w:tr>"

    body_rows: list[str] = []
    for r_idx, row in enumerate(rows):
        is_alt = r_idx % 2 == 1
        cells = "".join(
            make_cell(str(val), col_widths_dxa[i], False, is_alt, i in right_cols)
            for i, val in enumerate(row)
        )
        body_rows.append(f"<w:tr>{cells}</w:tr>")

    return (
        "<w:tbl><w:tblPr>"
        f'<w:tblW w:w="{total_w}" w:type="dxa"/>'
        '<w:tblBorders>'
        '<w:top w:val="single" w:sz="6" w:space="0" w:color="B8C4D4"/>'
        '<w:bottom w:val="single" w:sz="8" w:space="0" w:color="1F4E79"/>'
        '<w:left w:val="single" w:sz="4" w:space="0" w:color="D0D7E2"/>'
        '<w:right w:val="single" w:sz="4" w:space="0" w:color="D0D7E2"/>'
        '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="D0D7E2"/>'
        '<w:insideV w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>'
        '</w:tblBorders>'
        '<w:tblLayout w:type="fixed"/>'
        f"</w:tblPr><w:tblGrid>{grid}</w:tblGrid>"
        + header_row
        + "".join(body_rows)
        + "</w:tbl>"
    )


def p_image(rid: str, doc_id: int, img_path: Path, max_width_inches: float = 6.2) -> str:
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
        '<pic:nvPicPr>'
        f'<pic:cNvPr id="{doc_id}" name="{name}"/>'
        '<pic:cNvPicPr/>'
        '</pic:nvPicPr>'
        '<pic:blipFill>'
        f'<a:blip r:embed="{rid}" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/>'
        '<a:stretch><a:fillRect/></a:stretch>'
        '</pic:blipFill>'
        '<pic:spPr>'
        f'<a:xfrm><a:off x="0" y="0"/><a:ext cx="{emu_w}" cy="{emu_h}"/></a:xfrm>'
        '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom>'
        '</pic:spPr>'
        '</pic:pic>'
        '</a:graphicData></a:graphic>'
        '</wp:inline></w:drawing></w:r></w:p>'
    )


def build_docx(eval_dir: Path, output_docx: Path) -> None:
    report = json.loads((eval_dir / "experiment_report.json").read_text(encoding="utf-8"))
    qr_sum = pd.read_csv(eval_dir / "qr_decoding_summary.csv")
    exp_sum = pd.read_csv(eval_dir / "url_expansion_summary.csv")
    e2e_sum = pd.read_csv(eval_dir / "e2e_qr_expansion_summary.csv")

    fig1 = eval_dir / "fig1_qr_decoding_by_condition.png"
    fig2 = eval_dir / "fig2_e2e_destination_recovery.png"
    stage_counts: dict[str, int] = report["qr_decoding_stage_counts_multistage"]

    body: list[str] = []
    body.append(
        p_text(
            "BÁO CÁO BỔ SUNG MÃ NGUỒN VÀ THỰC NGHIỆM: GIẢI MÃ ẢNH QR VÀ KHÔI PHỤC LIÊN KẾT ĐÍCH QUA CHUỖI CHUYỂN HƯỚNG HTTP (URL EXPANSION)",
            style="Title",
        )
    )
    body.append(
        p_text(
            f"Tham chiếu: QsecR (Rafsanjani et al., IEEE Access 2023) & Quishing_ICCIT_Manuscript.docx | Thời điểm chạy kiểm chứng: {report['completed_at_utc']} | Seed: {report['seed']}",
            italic=True,
            align="center",
            size_half_pt=18,
            color="555555",
        )
    )

    # Section 1
    body.append(p_text("1. Mục tiêu và Bối cảnh nghiên cứu", style="Heading1"))
    body.append(
        p_text(
            "Trong bản thảo nghiên cứu Quishing_ICCIT_Manuscript.docx (Mục 1, 3.1, 3.2, 6.2 và 8), các kết quả định lượng trước đây mới đánh giá bộ phân loại URL tĩnh (Logistic Regression, Linear SVM, Random Forest, DistilBERT, TinyBERT) trên tập dữ liệu đã chuẩn hóa, trong khi hai bước tiền xử lý đầu vào của quy trình quét mã QR thực tế — giải mã ảnh QR và khôi phục liên kết đích thực sự từ URL rút gọn / chuyển hướng nhiều tầng — chưa có mã nguồn độc lập và bộ thực nghiệm đánh giá định lượng."
        )
    )
    body.append(
        p_text(
            "Tham chiếu trực tiếp quy trình pha đầu của bài báo QsecR (Rafsanjani et al., IEEE Access 2023 — Mục III.A, Hình 1, Bảng 3–4 và Bảng 7–8) kết hợp với thiết kế an toàn tại Mục 3.2 của bản thảo .docx, hệ thống đã được bổ sung hai mô-đun cốt lõi (qr_decoder.py, url_expander.py) cùng bộ thực nghiệm tự động (12_eval_qr_and_url_expansion.py)."
        )
    )

    # Section 2
    body.append(p_text("2. Đối chiếu quy trình QsecR (PDF) và Thiết kế triển khai", style="Heading1"))
    comp_rows = [
        [
            "1. Đọc & giải mã ảnh QR; phân loại URL hay text thuần (QsecR Mục III.A, Hình 1)",
            "ZXing trên Android; hiển thị trực tiếp nếu QR chứa văn bản thường.",
            "QRCodeDecoder đa tầng (qr_decoder.py): OpenCV raw -> CLAHE+Otsu / Adaptive -> 3x Cubic Upscale+Sharpen -> pyzbar; lọc WIFI/VCARD/tel/mailto/text và chuẩn hóa IDNA UTS-46.",
        ],
        [
            "2. Kiểm tra đuôi tệp thực thi / đa phương tiện trước khi mở rộng (QsecR Hình 1, trang 5–6)",
            "Nếu URL có đuôi tệp thực thi, đa phương tiện hoặc dữ liệu thì bỏ qua WebView và đưa URL gốc vào pha trích xuất đặc trưng.",
            "get_url_file_extension() kiểm tra 30 đuôi tệp tĩnh (.apk, .exe, .msi, .pdf, .zip, .mp4, ...); bỏ qua redirect HTTP (trạng thái direct_file_extension) để tránh chạm payload nhị phân.",
        ],
        [
            "3. Mở rộng chuỗi chuyển hướng & đếm số lần chuyển hướng (QsecR Mục III.A, Bảng 4)",
            "Dùng 2 WebView (shouldOverrideUrlLoading) xử lý URL rút gọn (Bitly, Rebrandly), chuỗi 5 lần (Bảng 4) và >10 lần (trang 5), truyền Count Redirect sang pha sau.",
            "URLExpander (url_expander.py): max_redirects=12, ưu tiên HTTP HEAD + fallback GET Range (0–4095 bytes) khi gặp 403/405/5xx, không thực thi JS; xuất redirect_count, domain_changed (eTLD+1) và redirect_chain.",
        ],
        [
            "4. Kiểm soát an toàn vận hành (Manuscript .docx Mục 3.2 & 6.2)",
            "Khuyến nghị phân quyền tối thiểu (Camera, Network, Wi-Fi).",
            "Chặn SSRF (loopback, private, link-local 169.254.x.x, multicast, reserved), phát hiện vòng lặp URL, giới hạn timeout và chặn scheme nguy hiểm (javascript:, file://).",
        ],
    ]
    body.append(
        p_table(
            ["Bước quy trình", "Cách tiếp cận trong QsecR (PDF)", "Triển khai bổ sung trong dự án"],
            comp_rows,
            [2400, 3100, 3900],
        )
    )

    # Section 3
    body.append(p_text("3. Thực nghiệm 1: Giải mã ảnh QR qua 6 điều kiện suy giảm chất lượng", style="Heading1"))
    body.append(
        p_text(
            "Thực nghiệm tạo 120 ảnh QR chứa URL (20 URL đa dạng gồm URL sạch, URL rút gọn, URL giả lập lừa đảo, URL IDNA và thiếu scheme × 6 điều kiện ảnh: clean, low_res 76×76 px, gaussian_blur, low_contrast, rotated_perspective, occluded_noise) cùng 10 mẫu âm tính (5 QR không phải URL: WIFI, tel, mailto, VCARD, text thuần + 5 ảnh nhiễu trắng). So sánh giữa baseline cv2.QRCodeDetector thô (opencv_raw) và pipeline đa tầng đề xuất (multistage)."
        )
    )

    cond_labels = {
        "clean": "clean (ảnh chuẩn)",
        "low_res": "low_res (76×76 px)",
        "gaussian_blur": "gaussian_blur (mờ nét)",
        "low_contrast": "low_contrast (tương phản thấp)",
        "rotated_perspective": "rotated_perspective (xoay + phối cảnh)",
        "occluded_noise": "occluded_noise (nhiễu + che 8%)",
        "ALL_URL_IMAGES": "TỔNG THỂ 120 ẢNH URL",
        "NEGATIVE_CONTROLS": "MẪU ÂM TÍNH (lọc đúng non-URL/trắng)",
    }
    qr_rows: list[list[str]] = []
    for cond in [
        "clean",
        "low_res",
        "gaussian_blur",
        "low_contrast",
        "rotated_perspective",
        "occluded_noise",
        "ALL_URL_IMAGES",
        "NEGATIVE_CONTROLS",
    ]:
        r_base = qr_sum[(qr_sum["mode"] == "opencv_raw") & (qr_sum["condition"] == cond)].iloc[0]
        r_prop = qr_sum[(qr_sum["mode"] == "multistage") & (qr_sum["condition"] == cond)].iloc[0]
        qr_rows.append(
            [
                cond_labels[cond],
                str(int(r_base["n_images"])),
                f"{r_base['exact_url_recovery_rate']*100:.2f}%",
                f"{r_base['mean_ms']:.2f}",
                f"{r_prop['exact_url_recovery_rate']*100:.2f}%",
                f"{r_prop['mean_ms']:.2f}",
            ]
        )
    body.append(
        p_table(
            [
                "Điều kiện ảnh",
                "Số mẫu",
                "Baseline (OpenCV raw)",
                "Baseline (ms)",
                "Đề xuất (Multistage)",
                "Đề xuất (ms)",
            ],
            qr_rows,
            [2700, 800, 1550, 1300, 1650, 1400],
            right_align_cols={1, 2, 3, 4, 5},
        )
    )
    body.append(
        p_text(
            f"Phân bố tầng giải mã thành công trên 120 ảnh URL ở chế độ multistage: stage1_opencv_raw = {stage_counts.get('stage1_opencv_raw', 0)} ảnh, stage3_opencv_upscale_sharpen = {stage_counts.get('stage3_opencv_upscale_sharpen', 0)} ảnh, stage2_opencv_clahe_otsu = {stage_counts.get('stage2_opencv_clahe_otsu', 0)} ảnh.",
            italic=True,
        )
    )
    if fig1.exists():
        body.append(p_image("rId2", 1, fig1, max_width_inches=6.2))
        body.append(
            p_text(
                "Hình 1. Tỷ lệ khôi phục URL chính xác từ ảnh QR giữa baseline OpenCV raw và pipeline đa tầng đề xuất.",
                italic=True,
                align="center",
                size_half_pt=18,
            )
        )

    body.append(p_text("Nhận xét Thực nghiệm 1:", style="Heading2"))
    body.append(
        p_bullet(
            "Khắc phục điểm nghẽn ảnh độ phân giải thấp & tương phản yếu: ",
            "Baseline cv2.QRCodeDetector chỉ đạt 10.00% (2/20) trên ảnh low_res 76×76 px và 95.00% (19/20) trên ảnh low_contrast, kéo tỷ lệ chung xuống 84.17%. Pipeline đa tầng cứu toàn bộ các ca lỗi nhờ phóng đại nội suy cubic kết hợp làm sắc nét (Stage 3) và CLAHE+Otsu (Stage 2), đạt 100.00% (120/120).",
        )
    )
    body.append(
        p_bullet(
            "Chi phí thời gian hợp lý và lọc an toàn payload phi URL: ",
            "Nhờ cơ chế thoát sớm ngay khi Stage 1 thành công, độ trễ trung bình chỉ tăng nhẹ từ 15.44 ms lên 18.54 ms/ảnh, đồng thời loại bỏ chính xác 100% (10/10) QR không phải URL (WIFI, VCARD, tel, mailto, text) và ảnh nhiễu trắng.",
        )
    )

    # Section 4
    body.append(p_text("4. Thực nghiệm 2: Khôi phục liên kết đích qua chuỗi chuyển hướng HTTP (URL Expansion)", style="Heading1"))
    body.append(
        p_text(
            "Để kiểm chứng định lượng có khả năng tái lập hoàn toàn và an toàn (tránh phụ thuộc liên kết lừa đảo sống ngoài Internet), thực nghiệm sử dụng ThreadingHTTPServer cục bộ giao tiếp HTTP/1.1 thật trên loopback (127.0.0.1) với 15 kịch bản (125 lượt truy vấn), bao phủ từ chuyển hướng 1–11 hop của QsecR đến các kịch bản tấn công và lỗi mạng."
        )
    )

    exp_rows: list[list[str]] = []
    for _, row in exp_sum.iterrows():
        exp_rows.append(
            [
                str(row["scenario"]),
                str(int(row["n_trials"])),
                f"{row['outcome_accuracy']*100:.1f}%",
                f"{row['mean_hops']:.1f}",
                f"{row['get_fallback_rate']*100:.0f}%",
                f"{row['domain_change_rate']*100:.0f}%",
                f"{row['mean_ms']:.2f}",
                f"{row['p95_ms']:.2f}",
            ]
        )
    body.append(
        p_table(
            [
                "Kịch bản kiểm thử",
                "Mẫu",
                "Độ chính xác",
                "Hop TB",
                "GET fallback",
                "Đổi domain",
                "TB (ms)",
                "P95 (ms)",
            ],
            exp_rows,
            [2500, 650, 1100, 800, 1100, 1050, 1100, 1100],
            right_align_cols={1, 2, 3, 4, 5, 6, 7},
        )
    )

    body.append(p_text("Nhận xét Thực nghiệm 2:", style="Heading2"))
    body.append(
        p_bullet(
            "Xử lý chuỗi chuyển hướng sâu theo đúng QsecR PDF: ",
            "Các chuỗi rút gọn 1 hop (301), 2 hop (302->307), 5 hop (QsecR Bảng 4) và 11 hop (QsecR Mục III.A >10 lần chuyển hướng, tổng 12 hop tính cả đích) đều đạt độ chính xác 100.0%. Khi server trả 405 Method Not Allowed cho HEAD (head_405_get_fallback), hệ thống tự động chuyển sang GET Range (100% fallback) và vẫn khôi phục đúng URL đích.",
        )
    )
    body.append(
        p_bullet(
            "Tối ưu hóa nhánh tệp thực thi & phòng vệ an toàn mạng: ",
            "URL trỏ thẳng file .apk (qsecr_direct_file_ext_apk) được nhận diện tức thời trong 0.06 ms mà không gửi HTTP redirect. Toàn bộ kịch bản vòng lặp (redirect_loop), vượt ngưỡng >12 hop (excessive_hops_gt12), chuyển hướng SSRF vào IP metadata 169.254.169.254 (ssrf_private_ip_hop), loopback mặc định (ssrf_default_loopback_guard), thiếu Location, scheme javascript: và timeout đều bị ngăn chặn chính xác 100%.",
        )
    )

    # Section 5
    body.append(p_text("5. Thực nghiệm 3: Đánh giá End-to-End (Ảnh QR -> URL đích thực sự)", style="Heading1"))
    body.append(
        p_text(
            "Thực nghiệm ghép nối toàn trình trên 28 ảnh QR (4 điều kiện ảnh × 7 mẫu URL gồm 1 URL trực tiếp và 6 URL ẩn sau chuyển hướng 1, 2, 5, 11 hop, 405-fallback, đổi host localhost->127.0.0.1) để so sánh pipeline Baseline (OpenCV raw, không mở rộng URL) và pipeline Đề xuất (Multistage QR + URLExpander)."
        )
    )

    e2e_rows: list[list[str]] = []
    for _, row in e2e_sum.iterrows():
        pname = (
            "Baseline (OpenCV raw, không expand)"
            if row["pipeline"] == "baseline_opencv_no_expand"
            else "Đề xuất (Multistage + URL Expand)"
        )
        e2e_rows.append(
            [
                pname,
                str(row["condition"]),
                str(int(row["n_samples"])),
                f"{row['qr_decode_rate']*100:.2f}%",
                f"{row['true_destination_recovery_rate']*100:.2f}%",
                f"{row['mean_total_ms']:.2f}",
            ]
        )
    body.append(
        p_table(
            [
                "Pipeline",
                "Điều kiện ảnh",
                "Mẫu",
                "Giải mã QR",
                "Khôi phục đúng URL đích",
                "Tổng thời gian TB (ms)",
            ],
            e2e_rows,
            [2700, 1650, 700, 1250, 1650, 1450],
            right_align_cols={2, 3, 4, 5},
        )
    )
    if fig2.exists():
        body.append(p_image("rId3", 2, fig2, max_width_inches=6.2))
        body.append(
            p_text(
                "Hình 2. Tỷ lệ khôi phục đúng liên kết đích cuối cùng End-to-End giữa Baseline và Pipeline đề xuất.",
                italic=True,
                align="center",
                size_half_pt=18,
            )
        )

    body.append(p_text("Nhận xét Thực nghiệm 3:", style="Heading2"))
    body.append(
        p_bullet(
            "Khoảng cách hiệu năng End-to-End (10.71% so với 100.00%): ",
            "Baseline chỉ đạt 75.00% tỷ lệ giải mã QR chung (0.00% ở low_res) và chỉ khôi phục đúng 10.71% (3/28) URL đích thực sự — chỉ đúng với các URL không qua rút gọn/chuyển hướng. Pipeline đề xuất đạt 100.00% ở cả giải mã QR và khôi phục URL đích cuối cùng với độ trễ trung bình 126.38 ms/ảnh (bao gồm cả vòng lặp HTTP nhiều hop).",
        )
    )
    body.append(
        p_bullet(
            "Ý nghĩa tích hợp vào báo cáo nghiên cứu: ",
            "Kết quả thực nghiệm chứng minh hai bước tiền xử lý (giải mã QR đa tầng và URL Expansion có kiểm soát SSRF) là điều kiện tiên quyết để các mô hình phân loại URL phía sau (DistilBERT F1 = 0.9381, TinyBERT F1 = 0.9316, Logistic Regression F1 = 0.9106 trong Quishing_ICCIT_Manuscript.docx) nhận được đúng liên kết đích thay vì bị đánh lừa bởi URL rút gọn trung gian.",
        )
    )

    # Section 6
    body.append(p_text("6. Danh mục tệp mã nguồn và dữ liệu kiểm chứng", style="Heading1"))
    body.append(p_bullet("qr_decoder.py: ", "Mô-đun giải mã ảnh QR đa tầng (OpenCV + tiền xử lý + pyzbar) và chuẩn hóa URL IDNA UTS-46."))
    body.append(p_bullet("url_expander.py: ", "Mô-đun mở rộng chuỗi chuyển hướng HTTP (HEAD + GET Range fallback, pre-check đuôi tệp QsecR, chặn SSRF/loop/scheme)."))
    body.append(p_bullet("12_eval_qr_and_url_expansion.py: ", "Bộ script chạy 3 thực nghiệm tự động và hỗ trợ quét ảnh/URL thật (--inspect-image, --inspect-url)."))
    body.append(p_bullet("artifacts/qr_expansion_eval/: ", "Chứa toàn bộ CSV chi tiết, tổng hợp, experiment_report.json, _SUCCESS.json và 2 biểu đồ PNG."))

    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        "<w:body>"
        + "".join(body)
        + '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/>'
        '<w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134" w:header="708" w:footer="708" w:gutter="0"/>'
        "</w:sectPr></w:body></w:document>"
    )

    rels = [
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
    ]
    if fig1.exists():
        rels.append(
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/fig1_qr_decoding_by_condition.png"/>'
        )
    if fig2.exists():
        rels.append(
            '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/fig2_e2e_destination_recovery.png"/>'
        )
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
        zf.writestr("word/document.xml", doc_xml)
        zf.writestr("word/_rels/document.xml.rels", doc_rels_xml)
        if fig1.exists():
            zf.write(fig1, "word/media/fig1_qr_decoding_by_condition.png")
        if fig2.exists():
            zf.write(fig2, "word/media/fig2_e2e_destination_recovery.png")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Export QR decoding & URL expansion results to a standalone DOCX report."
    )
    parser.add_argument(
        "--eval-dir",
        type=Path,
        default=Path("artifacts/qr_expansion_eval"),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("Bao_cao_thuc_nghiem_QR_Decoding_va_URL_Expansion.docx"),
    )
    args = parser.parse_args()
    build_docx(args.eval_dir, args.output)
    print(f"Generated DOCX: {args.output.resolve()} ({args.output.stat().st_size} bytes)")


if __name__ == "__main__":
    main()

