"""Cybersecurity-themed PDF Security Audit Report generator for ECDAT."""

from __future__ import annotations

from datetime import datetime, timezone
from io import BytesIO
from typing import Any, Dict, List, Sequence, Tuple
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Pass")

SEVERITY_META = {
    "Critical": {
        "color": colors.HexColor("#be123c"),
        "bg": colors.HexColor("#fff1f2"),
        "meaning": "Broken or deprecated primitive; immediate replacement required.",
    },
    "High": {
        "color": colors.HexColor("#c2410c"),
        "bg": colors.HexColor("#fff7ed"),
        "meaning": "Weak key size, legacy protocol, or unspecified hash variant.",
    },
    "Medium": {
        "color": colors.HexColor("#b45309"),
        "bg": colors.HexColor("#fffbeb"),
        "meaning": "Classically acceptable, but vulnerable to Shor's algorithm (PQC plan needed).",
    },
    "Low": {
        "color": colors.HexColor("#0e7490"),
        "bg": colors.HexColor("#ecfeff"),
        "meaning": "Acceptable baseline; consider stronger key/hash margin for long-lived data.",
    },
    "Pass": {
        "color": colors.HexColor("#047857"),
        "bg": colors.HexColor("#ecfdf5"),
        "meaning": "Aligned with modern AEAD / SHA-384+ / NIST PQC standards.",
    },
}

COLOR_DARK_NAVY = colors.HexColor("#07101f")
COLOR_SLATE_900 = colors.HexColor("#0f172a")
COLOR_SLATE_700 = colors.HexColor("#334155")
COLOR_SLATE_500 = colors.HexColor("#64748b")
COLOR_SLATE_200 = colors.HexColor("#e2e8f0")
COLOR_SLATE_100 = colors.HexColor("#f1f5f9")
COLOR_SURFACE = colors.HexColor("#f8fafc")
COLOR_CYAN = colors.HexColor("#06b6d4")
COLOR_CYAN_BRIGHT = colors.HexColor("#22d3ee")
COLOR_EMERALD = colors.HexColor("#10b981")


def _compute_posture_and_counts(findings: Sequence[Dict[str, Any]]) -> Tuple[int, Dict[str, int]]:
    counts = {level: 0 for level in SEVERITY_ORDER}
    for item in findings:
        sev = str(item.get("severity", "Medium"))
        if sev not in counts:
            sev = "Medium"
        counts[sev] += 1

    penalty = (
        counts["Critical"] * 30
        + counts["High"] * 18
        + counts["Medium"] * 8
        + counts["Low"] * 3
    )
    score = max(0, 100 - penalty) if findings else 100
    return score, counts


def _assess_overall_security(
    posture_score: int,
    counts: Dict[str, int],
    files_scanned: int,
    total_lines: int,
    findings: Sequence[Dict[str, Any]],
) -> Tuple[str, colors.Color, str]:
    """Generate an objective security assessment strictly from actual scan data."""
    total_findings = len(findings)

    if total_findings == 0:
        return (
            "NO CRYPTO REFERENCES DETECTED",
            COLOR_CYAN,
            (
                f"ECDAT scanned {files_scanned} file(s) ({total_lines} total lines) and detected "
                "0 cryptographic algorithm references matching the signature baseline. "
                "No weak or deprecated primitives were observed in the inspected source files. "
                "If encryption is handled via external libraries or binary dependencies, perform a "
                "companion configuration and runtime TLS audit."
            ),
        )

    urgent_algs = sorted(
        {
            str(f.get("algorithm", "")).upper()
            for f in findings
            if f.get("severity") in ("Critical", "High") and f.get("algorithm")
        }
    )
    pqc_or_strong_algs = sorted(
        {
            str(f.get("algorithm", "")).upper()
            for f in findings
            if f.get("severity") == "Pass" and f.get("algorithm")
        }
    )

    if counts["Critical"] > 0:
        rating = "CRITICAL RISK — IMMEDIATE REMEDIATION REQUIRED"
        accent = SEVERITY_META["Critical"]["color"]
        lead = (
            f"The codebase achieved a cryptographic posture score of {posture_score}/100 across "
            f"{files_scanned} file(s) ({total_lines} lines) with {counts['Critical']} Critical and "
            f"{counts['High']} High severity finding(s). Broken or deprecated primitives pose immediate "
            "cryptographic exposure."
        )
    elif counts["High"] > 0:
        rating = "HIGH RISK — URGENT HARDENING NEEDED"
        accent = SEVERITY_META["High"]["color"]
        lead = (
            f"The codebase achieved a posture score of {posture_score}/100 across {files_scanned} file(s) "
            f"({total_lines} lines) with {counts['High']} High severity finding(s) requiring prompt hardening."
        )
    elif counts["Medium"] > 0:
        rating = "MODERATE RISK — PQC MIGRATION PLANNING"
        accent = SEVERITY_META["Medium"]["color"]
        lead = (
            f"The codebase achieved a posture score of {posture_score}/100 across {files_scanned} file(s) "
            f"({total_lines} lines). No Critical or High issues were found, though {counts['Medium']} "
            "quantum-vulnerable asymmetric reference(s) require long-term post-quantum migration planning."
        )
    elif counts["Low"] > 0:
        rating = "LOW RISK — GOOD CRYPTOGRAPHIC HYGIENE"
        accent = SEVERITY_META["Low"]["color"]
        lead = (
            f"The codebase achieved a posture score of {posture_score}/100 across {files_scanned} file(s) "
            f"({total_lines} lines) with only {counts['Low']} Low severity advisory finding(s)."
        )
    else:
        rating = "STRONG — COMPLIANT CRYPTOGRAPHIC BASELINE"
        accent = SEVERITY_META["Pass"]["color"]
        lead = (
            f"The codebase achieved a posture score of {posture_score}/100 across {files_scanned} file(s) "
            f"({total_lines} lines). All {counts['Pass']} detected cryptographic reference(s) meet "
            "modern security and post-quantum readiness standards."
        )

    extras: List[str] = []
    if urgent_algs:
        extras.append(f"Priority algorithms to remediate: {', '.join(urgent_algs)}.")
    if pqc_or_strong_algs:
        extras.append(f"Compliant / PQC-ready primitives observed: {', '.join(pqc_or_strong_algs)}.")

    return rating, accent, f"{lead} {' '.join(extras)}".strip()


def _format_timestamp(iso_str: str | None) -> str:
    if iso_str:
        try:
            parsed = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
            return parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        except ValueError:
            pass
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def build_security_audit_pdf(scan_data: Dict[str, Any]) -> bytes:
    """Build a cybersecurity-themed PDF audit report from actual source scan results."""
    file_summaries = list(scan_data.get("file_summaries") or [])
    findings = list(scan_data.get("findings") or [])

    files_scanned = len(file_summaries)
    total_lines = sum(int(item.get("line_count", 0)) for item in file_summaries)
    total_findings = len(findings)
    posture_score, counts = _compute_posture_and_counts(findings)
    generated_at = _format_timestamp(datetime.now(timezone.utc).isoformat())
    scanned_at = _format_timestamp(scan_data.get("analyzed_at"))

    rating, rating_color, assessment_text = _assess_overall_security(
        posture_score=posture_score,
        counts=counts,
        files_scanned=files_scanned,
        total_lines=total_lines,
        findings=findings,
    )

    buffer = BytesIO()
    page_width, page_height = A4
    left_margin = 16 * mm
    right_margin = 16 * mm
    usable_width = page_width - left_margin - right_margin

    def draw_page_chrome(canvas_obj, doc_obj):
        canvas_obj.saveState()
        page_num = doc_obj.page

        if page_num == 1:
            banner_height = 36 * mm
            canvas_obj.setFillColor(COLOR_DARK_NAVY)
            canvas_obj.rect(0, page_height - banner_height, page_width, banner_height, stroke=0, fill=1)

            canvas_obj.setFillColor(COLOR_CYAN_BRIGHT)
            canvas_obj.rect(0, page_height - banner_height, page_width, 1.6, stroke=0, fill=1)

            canvas_obj.setFillColor(COLOR_EMERALD)
            canvas_obj.setFont("Helvetica-Bold", 8.5)
            canvas_obj.drawString(left_margin, page_height - 11 * mm, "ECDAT  //  SECURITY AUDIT REPORT")

            canvas_obj.setFillColor(colors.white)
            canvas_obj.setFont("Helvetica-Bold", 15.5)
            canvas_obj.drawString(
                left_margin,
                page_height - 19 * mm,
                "Enterprise Cryptographic Discovery & Analysis Tool",
            )

            canvas_obj.setFillColor(colors.HexColor("#94a3b8"))
            canvas_obj.setFont("Helvetica", 9)
            canvas_obj.drawString(
                left_margin,
                page_height - 26.5 * mm,
                f"Source Code Cryptographic Security Assessment   |   Generated: {generated_at}",
            )
        else:
            bar_height = 14 * mm
            canvas_obj.setFillColor(COLOR_DARK_NAVY)
            canvas_obj.rect(0, page_height - bar_height, page_width, bar_height, stroke=0, fill=1)
            canvas_obj.setFillColor(COLOR_CYAN)
            canvas_obj.rect(0, page_height - bar_height, page_width, 1.2, stroke=0, fill=1)

            canvas_obj.setFillColor(colors.white)
            canvas_obj.setFont("Helvetica-Bold", 8.5)
            canvas_obj.drawString(left_margin, page_height - 9 * mm, "ECDAT — Cryptographic Security Audit Report")
            canvas_obj.setFillColor(colors.HexColor("#94a3b8"))
            canvas_obj.setFont("Helvetica", 8)
            canvas_obj.drawRightString(page_width - right_margin, page_height - 9 * mm, generated_at)

        # Footer
        canvas_obj.setStrokeColor(COLOR_SLATE_200)
        canvas_obj.setLineWidth(0.6)
        canvas_obj.line(left_margin, 13 * mm, page_width - right_margin, 13 * mm)

        canvas_obj.setFillColor(COLOR_SLATE_500)
        canvas_obj.setFont("Helvetica", 8)
        canvas_obj.drawString(
            left_margin,
            8.5 * mm,
            "ECDAT Automated Cryptographic Discovery & PQC Readiness Report",
        )
        canvas_obj.drawRightString(page_width - right_margin, 8.5 * mm, f"Page {page_num}")
        canvas_obj.restoreState()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=left_margin,
        rightMargin=right_margin,
        topMargin=42 * mm,
        bottomMargin=19 * mm,
        title="ECDAT Security Audit Report",
        author="Enterprise Cryptographic Discovery & Analysis Tool (ECDAT)",
    )

    styles = getSampleStyleSheet()
    section_heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=11.5,
        textColor=COLOR_SLATE_900,
        spaceBefore=10,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "BodyTextDark",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=13,
        textColor=COLOR_SLATE_700,
    )
    cell_style = ParagraphStyle(
        "TableCell",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.2,
        leading=11,
        textColor=COLOR_SLATE_900,
    )
    cell_mono_style = ParagraphStyle(
        "TableCellMono",
        parent=styles["Normal"],
        fontName="Courier-Bold",
        fontSize=8.2,
        leading=10.5,
        textColor=COLOR_SLATE_900,
    )
    header_cell_style = ParagraphStyle(
        "TableHeaderCell",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=8.2,
        leading=10.5,
        textColor=colors.white,
    )
    kpi_label_style = ParagraphStyle(
        "KpiLabel",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=7.5,
        textColor=COLOR_SLATE_500,
    )
    kpi_value_style = ParagraphStyle(
        "KpiValue",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=13,
        leading=16,
        textColor=COLOR_SLATE_900,
    )

    story: List[Any] = []

    # 1. Scan Summary & Metadata
    story.append(Paragraph("1. Executive Scan Summary", section_heading_style))
    kpi_data = [
        [
            Paragraph("POSTURE SCORE", kpi_label_style),
            Paragraph("FILES SCANNED", kpi_label_style),
            Paragraph("TOTAL LINES SCANNED", kpi_label_style),
            Paragraph("TOTAL FINDINGS", kpi_label_style),
        ],
        [
            Paragraph(f"{posture_score} / 100", kpi_value_style),
            Paragraph(str(files_scanned), kpi_value_style),
            Paragraph(str(total_lines), kpi_value_style),
            Paragraph(str(total_findings), kpi_value_style),
        ],
        [
            Paragraph(f"<b>Project:</b> ECDAT", cell_style),
            Paragraph(f"<b>Scan Timestamp:</b> {escape(scanned_at)}", cell_style),
            Paragraph(f"<b>Report Date:</b> {escape(generated_at)}", cell_style),
            Paragraph(f"<b>Status:</b> {escape(rating.split('—')[0].strip())}", cell_style),
        ],
    ]
    kpi_col_w = usable_width / 4.0
    kpi_table = Table(kpi_data, colWidths=[kpi_col_w] * 4)
    kpi_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 1), COLOR_SURFACE),
                ("BACKGROUND", (0, 2), (-1, 2), COLOR_SLATE_100),
                ("BOX", (0, 0), (-1, -1), 0.75, COLOR_SLATE_200),
                ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_SLATE_200),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    story.append(kpi_table)
    story.append(Spacer(1, 8))

    # 2. Overall Security Assessment
    story.append(Paragraph("2. Overall Security Assessment", section_heading_style))
    assessment_heading = ParagraphStyle(
        "AssessmentTitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=9.5,
        textColor=rating_color,
        spaceAfter=4,
    )
    assessment_table = Table(
        [
            [Paragraph(escape(rating), assessment_heading)],
            [Paragraph(escape(assessment_text), body_style)],
        ],
        colWidths=[usable_width],
    )
    assessment_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), COLOR_SURFACE),
                ("BOX", (0, 0), (-1, -1), 0.75, COLOR_SLATE_200),
                ("LINEBEFORE", (0, 0), (0, -1), 3.5, rating_color),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ("LEFTPADDING", (0, 0), (-1, -1), 11),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    story.append(assessment_table)
    story.append(Spacer(1, 8))

    # 3. Severity Breakdown (Critical, High, Medium, Low, Pass)
    story.append(Paragraph("3. Severity Distribution", section_heading_style))
    sev_rows = [
        [
            Paragraph("Severity Level", header_cell_style),
            Paragraph("Count", header_cell_style),
            Paragraph("Share", header_cell_style),
            Paragraph("Security Meaning", header_cell_style),
        ]
    ]
    sev_style_cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), COLOR_DARK_NAVY),
        ("BOX", (0, 0), (-1, -1), 0.75, COLOR_SLATE_200),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_SLATE_200),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]
    for idx, level in enumerate(SEVERITY_ORDER, start=1):
        count = counts[level]
        pct = f"{(count / total_findings * 100):.1f}%" if total_findings else "0.0%"
        meta = SEVERITY_META[level]
        sev_label_style = ParagraphStyle(
            f"SevLabel_{level}",
            parent=cell_style,
            fontName="Helvetica-Bold",
            textColor=meta["color"],
        )
        sev_rows.append(
            [
                Paragraph(level, sev_label_style),
                Paragraph(f"<b>{count}</b>", cell_style),
                Paragraph(pct, cell_style),
                Paragraph(meta["meaning"], cell_style),
            ]
        )
        sev_style_cmds.append(("BACKGROUND", (0, idx), (0, idx), meta["bg"]))

    sev_table = Table(
        sev_rows,
        colWidths=[usable_width * 0.16, usable_width * 0.10, usable_width * 0.12, usable_width * 0.62],
    )
    sev_table.setStyle(TableStyle(sev_style_cmds))
    story.append(sev_table)
    story.append(Spacer(1, 8))

    # 4. Uploaded Files & Lines Scanned
    story.append(Paragraph("4. Scanned Source Files", section_heading_style))
    file_rows = [
        [
            Paragraph("File Name", header_cell_style),
            Paragraph("File Type", header_cell_style),
            Paragraph("Lines Scanned", header_cell_style),
            Paragraph("Findings Detected", header_cell_style),
        ]
    ]
    for item in file_summaries:
        file_rows.append(
            [
                Paragraph(escape(str(item.get("file_name", "unknown"))), cell_mono_style),
                Paragraph(escape(str(item.get("extension", ""))), cell_style),
                Paragraph(str(int(item.get("line_count", 0))), cell_style),
                Paragraph(str(int(item.get("findings_count", 0))), cell_style),
            ]
        )
    file_rows.append(
        [
            Paragraph(f"<b>Total ({files_scanned} file(s))</b>", cell_style),
            Paragraph("<b>--</b>", cell_style),
            Paragraph(f"<b>{total_lines}</b>", cell_style),
            Paragraph(f"<b>{total_findings}</b>", cell_style),
        ]
    )

    files_table = Table(
        file_rows,
        colWidths=[usable_width * 0.48, usable_width * 0.14, usable_width * 0.19, usable_width * 0.19],
        repeatRows=1,
    )
    files_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), COLOR_DARK_NAVY),
                ("ROWBACKGROUNDS", (0, 1), (-1, -2), [colors.white, COLOR_SURFACE]),
                ("BACKGROUND", (0, -1), (-1, -1), COLOR_SLATE_100),
                ("BOX", (0, 0), (-1, -1), 0.75, COLOR_SLATE_200),
                ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_SLATE_200),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    story.append(files_table)
    story.append(Spacer(1, 8))

    # 5. Detailed Cryptographic Findings
    story.append(Paragraph("5. Detailed Cryptographic Findings & Recommendations", section_heading_style))
    if not findings:
        story.append(
            Paragraph(
                "No cryptographic algorithm references were detected across the uploaded source files.",
                body_style,
            )
        )
    else:
        finding_rows = [
            [
                Paragraph("#", header_cell_style),
                Paragraph("File Name", header_cell_style),
                Paragraph("Line", header_cell_style),
                Paragraph("Algorithm", header_cell_style),
                Paragraph("Severity", header_cell_style),
                Paragraph("Security Recommendation", header_cell_style),
            ]
        ]
        finding_cmds = [
            ("BACKGROUND", (0, 0), (-1, 0), COLOR_DARK_NAVY),
            ("BOX", (0, 0), (-1, -1), 0.75, COLOR_SLATE_200),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_SLATE_200),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]
        for idx, item in enumerate(findings, start=1):
            sev = str(item.get("severity", "Medium"))
            meta = SEVERITY_META.get(sev, SEVERITY_META["Medium"])
            sev_badge_style = ParagraphStyle(
                f"FindingSev_{idx}",
                parent=cell_style,
                fontName="Helvetica-Bold",
                textColor=meta["color"],
            )
            file_name = escape(str(item.get("file_name", "")))
            line_no = escape(str(item.get("line_number", "")))
            algorithm = escape(str(item.get("algorithm", "")))
            quantum_status = escape(str(item.get("quantum_status", "")))
            recommendation = escape(str(item.get("recommendation", "")))

            rec_html = f"<b>[{quantum_status}]</b> {recommendation}" if quantum_status else recommendation
            finding_rows.append(
                [
                    Paragraph(str(idx), cell_style),
                    Paragraph(file_name, cell_mono_style),
                    Paragraph(line_no, cell_mono_style),
                    Paragraph(algorithm, cell_mono_style),
                    Paragraph(escape(sev), sev_badge_style),
                    Paragraph(rec_html, cell_style),
                ]
            )
            bg_row = colors.white if idx % 2 == 1 else COLOR_SURFACE
            finding_cmds.append(("BACKGROUND", (0, idx), (-1, idx), bg_row))
            finding_cmds.append(("BACKGROUND", (4, idx), (4, idx), meta["bg"]))

        findings_table = Table(
            finding_rows,
            colWidths=[
                usable_width * 0.05,
                usable_width * 0.17,
                usable_width * 0.07,
                usable_width * 0.15,
                usable_width * 0.11,
                usable_width * 0.45,
            ],
            repeatRows=1,
        )
        findings_table.setStyle(TableStyle(finding_cmds))
        story.append(findings_table)

    doc.build(story, onFirstPage=draw_page_chrome, onLaterPages=draw_page_chrome)
    return buffer.getvalue()


def build_quantum_analysis_pdf(quantum_data: Dict[str, Any]) -> bytes:
    """Build a Quantum Security Analysis PDF report from actual quantum analysis data."""
    category_counts = dict(quantum_data.get("category_counts") or {})
    chart_dist = dict(quantum_data.get("chart_distribution") or {})
    algorithm_profiles = list(quantum_data.get("algorithm_profiles") or [])
    file_summaries = list(quantum_data.get("file_summaries") or [])

    files_scanned = int(quantum_data.get("files_scanned", len(file_summaries)))
    total_lines = int(quantum_data.get("total_lines_scanned", 0))
    total_detected = int(quantum_data.get("total_algorithms_detected", 0))
    unique_count = int(quantum_data.get("unique_algorithms_count", len(algorithm_profiles)))
    readiness_label = str(quantum_data.get("overall_quantum_readiness", "Quantum Analysis"))
    readiness_summary = str(quantum_data.get("readiness_summary", ""))
    generated_at = _format_timestamp(datetime.now(timezone.utc).isoformat())
    scanned_at = _format_timestamp(quantum_data.get("analyzed_at"))

    buffer = BytesIO()
    page_width, page_height = A4
    left_margin = 16 * mm
    right_margin = 16 * mm
    usable_width = page_width - left_margin - right_margin

    def draw_quantum_chrome(canvas_obj, doc_obj):
        canvas_obj.saveState()
        page_num = doc_obj.page

        if page_num == 1:
            banner_height = 36 * mm
            canvas_obj.setFillColor(COLOR_DARK_NAVY)
            canvas_obj.rect(0, page_height - banner_height, page_width, banner_height, stroke=0, fill=1)

            canvas_obj.setFillColor(COLOR_CYAN_BRIGHT)
            canvas_obj.rect(0, page_height - banner_height, page_width, 1.6, stroke=0, fill=1)

            canvas_obj.setFillColor(COLOR_EMERALD)
            canvas_obj.setFont("Helvetica-Bold", 8.5)
            canvas_obj.drawString(left_margin, page_height - 11 * mm, "ECDAT  //  QUANTUM VULNERABILITY ANALYSIS")

            canvas_obj.setFillColor(colors.white)
            canvas_obj.setFont("Helvetica-Bold", 15.5)
            canvas_obj.drawString(
                left_margin,
                page_height - 19 * mm,
                "Quantum Security & Post-Quantum Readiness Report",
            )

            canvas_obj.setFillColor(colors.HexColor("#94a3b8"))
            canvas_obj.setFont("Helvetica", 9)
            canvas_obj.drawString(
                left_margin,
                page_height - 26.5 * mm,
                f"Enterprise Cryptographic Discovery & Analysis Tool   |   Generated: {generated_at}",
            )
        else:
            bar_height = 14 * mm
            canvas_obj.setFillColor(COLOR_DARK_NAVY)
            canvas_obj.rect(0, page_height - bar_height, page_width, bar_height, stroke=0, fill=1)
            canvas_obj.setFillColor(COLOR_CYAN)
            canvas_obj.rect(0, page_height - bar_height, page_width, 1.2, stroke=0, fill=1)

            canvas_obj.setFillColor(colors.white)
            canvas_obj.setFont("Helvetica-Bold", 8.5)
            canvas_obj.drawString(left_margin, page_height - 9 * mm, "ECDAT — Quantum Vulnerability Analysis Report")
            canvas_obj.setFillColor(colors.HexColor("#94a3b8"))
            canvas_obj.setFont("Helvetica", 8)
            canvas_obj.drawRightString(page_width - right_margin, page_height - 9 * mm, generated_at)

        canvas_obj.setStrokeColor(COLOR_SLATE_200)
        canvas_obj.setLineWidth(0.6)
        canvas_obj.line(left_margin, 13 * mm, page_width - right_margin, 13 * mm)

        canvas_obj.setFillColor(COLOR_SLATE_500)
        canvas_obj.setFont("Helvetica", 8)
        canvas_obj.drawString(left_margin, 8.5 * mm, "ECDAT Quantum Vulnerability & NIST PQC Readiness Report")
        canvas_obj.drawRightString(page_width - right_margin, 8.5 * mm, f"Page {page_num}")
        canvas_obj.restoreState()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=left_margin,
        rightMargin=right_margin,
        topMargin=42 * mm,
        bottomMargin=19 * mm,
        title="ECDAT Quantum Security Analysis Report",
        author="Enterprise Cryptographic Discovery & Analysis Tool (ECDAT)",
    )

    styles = getSampleStyleSheet()
    section_heading_style = ParagraphStyle(
        "QSectionHeading",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=11.5,
        textColor=COLOR_SLATE_900,
        spaceBefore=10,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "QBodyText",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=13,
        textColor=COLOR_SLATE_700,
    )
    cell_style = ParagraphStyle(
        "QTableCell",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.1,
        leading=11,
        textColor=COLOR_SLATE_900,
    )
    cell_mono_style = ParagraphStyle(
        "QTableCellMono",
        parent=styles["Normal"],
        fontName="Courier-Bold",
        fontSize=8.1,
        leading=10.5,
        textColor=COLOR_SLATE_900,
    )
    header_cell_style = ParagraphStyle(
        "QTableHeaderCell",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=8.1,
        leading=10.5,
        textColor=colors.white,
    )
    kpi_label_style = ParagraphStyle(
        "QKpiLabel",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=7.3,
        textColor=COLOR_SLATE_500,
    )
    kpi_value_style = ParagraphStyle(
        "QKpiValue",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=12.5,
        leading=15.5,
        textColor=COLOR_SLATE_900,
    )

    q_vul = int(category_counts.get("Quantum-Vulnerable", 0))
    pqc_ready = int(category_counts.get("Post-Quantum Ready", 0))
    req_review = int(category_counts.get("Requires Review", 0))
    deprecated = int(category_counts.get("Deprecated / Broken", 0))

    if deprecated > 0:
        accent_color = SEVERITY_META["Critical"]["color"]
    elif q_vul > 0:
        accent_color = SEVERITY_META["Medium"]["color"]
    elif req_review > 0:
        accent_color = SEVERITY_META["Low"]["color"]
    else:
        accent_color = SEVERITY_META["Pass"]["color"]

    story: List[Any] = []

    # 1. Quantum Executive Metrics
    story.append(Paragraph("1. Quantum Posture Summary", section_heading_style))
    kpi_data = [
        [
            Paragraph("TOTAL DETECTED", kpi_label_style),
            Paragraph("QUANTUM-VULNERABLE", kpi_label_style),
            Paragraph("POST-QUANTUM READY", kpi_label_style),
            Paragraph("REQUIRES REVIEW", kpi_label_style),
            Paragraph("DEPRECATED / BROKEN", kpi_label_style),
        ],
        [
            Paragraph(f"{total_detected} ({unique_count} unique)", kpi_value_style),
            Paragraph(str(q_vul), kpi_value_style),
            Paragraph(str(pqc_ready), kpi_value_style),
            Paragraph(str(req_review), kpi_value_style),
            Paragraph(str(deprecated), kpi_value_style),
        ],
        [
            Paragraph(f"<b>Files:</b> {files_scanned}", cell_style),
            Paragraph(f"<b>Lines:</b> {total_lines}", cell_style),
            Paragraph(f"<b>Scan:</b> {escape(scanned_at)}", cell_style),
            Paragraph(f"<b>Secure Group:</b> {int(chart_dist.get('Secure', 0))}", cell_style),
            Paragraph(f"<b>Vulnerable Group:</b> {int(chart_dist.get('Vulnerable', 0))}", cell_style),
        ],
    ]
    kpi_w = usable_width / 5.0
    kpi_table = Table(kpi_data, colWidths=[kpi_w] * 5)
    kpi_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 1), COLOR_SURFACE),
                ("BACKGROUND", (0, 2), (-1, 2), COLOR_SLATE_100),
                ("BOX", (0, 0), (-1, -1), 0.75, COLOR_SLATE_200),
                ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_SLATE_200),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    story.append(kpi_table)
    story.append(Spacer(1, 8))

    # 2. Overall Quantum Readiness Assessment
    story.append(Paragraph("2. Quantum Security Assessment", section_heading_style))
    assess_title_style = ParagraphStyle(
        "QAssessTitle",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=9.5,
        textColor=accent_color,
        spaceAfter=4,
    )
    assess_table = Table(
        [
            [Paragraph(escape(readiness_label), assess_title_style)],
            [Paragraph(escape(readiness_summary), body_style)],
        ],
        colWidths=[usable_width],
    )
    assess_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), COLOR_SURFACE),
                ("BOX", (0, 0), (-1, -1), 0.75, COLOR_SLATE_200),
                ("LINEBEFORE", (0, 0), (0, -1), 3.5, accent_color),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ("LEFTPADDING", (0, 0), (-1, -1), 11),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    story.append(assess_table)
    story.append(Spacer(1, 8))

    # 3. Algorithm Comparison Table
    story.append(Paragraph("3. Algorithm Quantum Comparison Matrix", section_heading_style))
    if not algorithm_profiles:
        story.append(
            Paragraph(
                "No cryptographic algorithms were detected in the scanned source files.",
                body_style,
            )
        )
    else:
        matrix_rows = [
            [
                Paragraph("Algorithm", header_cell_style),
                Paragraph("Locations", header_cell_style),
                Paragraph("Quantum Status", header_cell_style),
                Paragraph("Severity", header_cell_style),
                Paragraph("Recommended Action", header_cell_style),
            ]
        ]
        matrix_cmds = [
            ("BACKGROUND", (0, 0), (-1, 0), COLOR_DARK_NAVY),
            ("BOX", (0, 0), (-1, -1), 0.75, COLOR_SLATE_200),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_SLATE_200),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]
        for idx, prof in enumerate(algorithm_profiles, start=1):
            sev = str(prof.get("severity", "Medium"))
            meta = SEVERITY_META.get(sev, SEVERITY_META["Medium"])
            sev_style = ParagraphStyle(
                f"QMatrixSev_{idx}",
                parent=cell_style,
                fontName="Helvetica-Bold",
                textColor=meta["color"],
            )
            locs = ", ".join(str(loc) for loc in (prof.get("locations") or [])[:5])
            if len(prof.get("locations") or []) > 5:
                locs += f" (+{len(prof['locations']) - 5} more)"

            matrix_rows.append(
                [
                    Paragraph(escape(str(prof.get("algorithm", ""))), cell_mono_style),
                    Paragraph(escape(locs), cell_mono_style),
                    Paragraph(escape(str(prof.get("quantum_status", ""))), cell_style),
                    Paragraph(escape(sev), sev_style),
                    Paragraph(escape(str(prof.get("recommended_action", ""))), cell_style),
                ]
            )
            bg_row = colors.white if idx % 2 == 1 else COLOR_SURFACE
            matrix_cmds.append(("BACKGROUND", (0, idx), (-1, idx), bg_row))
            matrix_cmds.append(("BACKGROUND", (3, idx), (3, idx), meta["bg"]))

        matrix_table = Table(
            matrix_rows,
            colWidths=[
                usable_width * 0.14,
                usable_width * 0.18,
                usable_width * 0.22,
                usable_width * 0.10,
                usable_width * 0.36,
            ],
            repeatRows=1,
        )
        matrix_table.setStyle(TableStyle(matrix_cmds))
        story.append(matrix_table)
        story.append(Spacer(1, 8))

        # 4. Detailed Quantum Vulnerability & Resistance Explanations
        story.append(Paragraph("4. Detailed Algorithm Risk Explanations", section_heading_style))
        exp_rows = [
            [
                Paragraph("Algorithm & Origin", header_cell_style),
                Paragraph("Technical Quantum & Conventional Analysis", header_cell_style),
            ]
        ]
        for prof in algorithm_profiles:
            alg_title = (
                f"<b>{escape(str(prof.get('algorithm', '')))}</b><br/>"
                f"<font size='7.5' color='#0e7490'>{escape(str(prof.get('risk_origin', '')))}</font>"
            )
            exp_rows.append(
                [
                    Paragraph(alg_title, cell_style),
                    Paragraph(escape(str(prof.get("explanation", ""))), cell_style),
                ]
            )
        exp_table = Table(
            exp_rows,
            colWidths=[usable_width * 0.26, usable_width * 0.74],
            repeatRows=1,
        )
        exp_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), COLOR_DARK_NAVY),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, COLOR_SURFACE]),
                    ("BOX", (0, 0), (-1, -1), 0.75, COLOR_SLATE_200),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, COLOR_SLATE_200),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                    ("LEFTPADDING", (0, 0), (-1, -1), 7),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(exp_table)

    doc.build(story, onFirstPage=draw_quantum_chrome, onLaterPages=draw_quantum_chrome)
    return buffer.getvalue()
