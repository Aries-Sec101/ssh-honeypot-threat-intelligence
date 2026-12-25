
from html import escape
from datetime import datetime, timezone
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak
)

from .report import build_report


def generate_pdf(path="threat_intelligence_report.pdf"):

    report = build_report()

    document = SimpleDocTemplate(
        path,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=45,
        bottomMargin=45
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        textColor=colors.HexColor("#163A5F"),
        fontSize=19,
        spaceAfter=12
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#163A5F"),
        spaceBefore=14,
        spaceAfter=8
    )

    normal_style = styles["BodyText"]

    story = []

    # Report title
    story.append(Paragraph(
        "CYBER THREAT INTELLIGENCE REPORT",
        title_style
    ))

    story.append(Paragraph(
        "SSH Honeypot-Based Attacker Behaviour Analysis System",
        ParagraphStyle(
            "Subtitle",
            parent=normal_style,
            alignment=TA_CENTER
        )
    ))

    story.append(Spacer(1, 15))

    story.append(Paragraph(
        "Generated: " + datetime.now(timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        ),
        normal_style
    ))

    story.append(Spacer(1, 15))

    # Executive summary
    story.append(Paragraph("1. Executive Summary", heading_style))

    summary = report["summary"]

    summary_data = [
        ["Metric", "Result"],
        ["Total Captured Events", str(summary["total_events"])],
        ["Unique Source IPs", str(summary["unique_source_ips"])],
        ["High/Critical Sources", str(summary["high_or_critical_sources"])]
    ]

    summary_table = Table(
        summary_data,
        colWidths=[3.5 * inch, 2 * inch]
    )

    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#163A5F")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("BACKGROUND", (0, 1), (-1, -1), colors.whitesmoke)
    ]))

    story.append(summary_table)

    # Risk distribution
    story.append(Paragraph("2. Risk Distribution", heading_style))

    risk_data = [["Risk Level", "Number of Sources"]]

    for level, count in report["risk_distribution"].items():
        risk_data.append([level, str(count)])

    risk_table = Table(risk_data, colWidths=[3.5 * inch, 2 * inch])

    risk_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#163A5F")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8)
    ]))

    story.append(risk_table)

    # Event distribution
    story.append(Paragraph("3. Captured Event Distribution", heading_style))

    event_data = [["Event Type", "Count"]]

    for event, count in report["event_distribution"].items():
        event_data.append([event, str(count)])

    event_table = Table(
        event_data,
        colWidths=[4.5 * inch, 1 * inch],
        repeatRows=1
    )

    event_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#163A5F")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 6),
        ("FONTSIZE", (0, 0), (-1, -1), 8)
    ]))

    story.append(event_table)

    # Attacker analysis
    story.append(PageBreak())

    story.append(Paragraph("4. Attacker Risk Analysis", heading_style))

    for index, attacker in enumerate(report["top_attackers"], start=1):

        story.append(Paragraph(
            f"<b>{index}. Source IP:</b> {escape(attacker['source_ip'])}",
            normal_style
        ))

        story.append(Paragraph(
            f"<b>Risk Score:</b> {attacker['risk_score']}/100"
            f" &nbsp;&nbsp; <b>Risk Level:</b> {attacker['risk_level']}",
            normal_style
        ))

        story.append(Paragraph(
            f"<b>Failed Logins:</b> {attacker['failed_logins']}"
            f" &nbsp;&nbsp; <b>Successful Logins:</b> "
            f"{attacker['successful_logins']}",
            normal_style
        ))

        story.append(Paragraph(
            f"<b>Download Events:</b> {attacker['downloads']}",
            normal_style
        ))

        categories = ", ".join(attacker["behaviour_categories"]) or "None"

        story.append(Paragraph(
            f"<b>Behaviour Categories:</b> {categories}",
            normal_style
        ))

        factors = attacker["risk_factors"]

        story.append(Paragraph(
            "<b>Risk Factors:</b> " +
            ("; ".join(factors) if factors else "None"),
            normal_style
        ))

        commands = attacker["suspicious_commands"]

        story.append(Paragraph(
            "<b>Suspicious Commands:</b> " +
            (escape("; ".join(commands)) if commands else "None"),
            normal_style
        ))

        story.append(Spacer(1, 12))

    # Methodology
    story.append(Paragraph("5. Risk Assessment Methodology", heading_style))

    story.append(Paragraph(
        report["methodology"],
        normal_style
    ))

    # Disclaimer
    story.append(Paragraph("6. Disclaimer", heading_style))

    story.append(Paragraph(
        "This report is generated from honeypot observations and "
        "rule-based heuristic analysis. Risk scores are indicators "
        "for further investigation, not definitive proof of malicious "
        "activity or attacker attribution. Documentation-only and "
        "loopback IP addresses in sample or local test data must not "
        "be treated as verified external attackers.",
        normal_style
    ))

    def add_page_number(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.drawRightString(
            A4[0] - 40,
            25,
            f"Page {doc.page}"
        )
        canvas.restoreState()

    document.build(
        story,
        onFirstPage=add_page_number,
        onLaterPages=add_page_number
    )

    return path
