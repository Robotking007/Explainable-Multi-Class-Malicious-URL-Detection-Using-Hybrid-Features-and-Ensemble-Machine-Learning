"""Render report snapshots as PDFs without loading remote assets."""
from html import escape
from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.graphics.shapes import Drawing, Line, Rect, String
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

INK = colors.HexColor("#12213a")
BLUE = colors.HexColor("#2056af")
MUTED = colors.HexColor("#52647d")


def scalar(value):
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return str(value)


def evidence_lines(value, path="", depth=0):
    if depth > 4:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            name = str(key).replace("_", " ").capitalize()
            yield from evidence_lines(item, f"{path} / {name}" if path else name, depth + 1)
    elif isinstance(value, list):
        for index, item in enumerate(value[:20]):
            yield from evidence_lines(item, f"{path} {index + 1}", depth + 1)
    elif value is not None and value != "":
        yield path[:140], scalar(value)[:350]


def attribution_chart(items):
    values = []
    for item in items[:12]:
        value = item.get("impact", item.get("attribution", item.get("shap_value", item.get("attention_weight"))))
        if isinstance(value, (float, int)):
            values.append((str(item.get("feature") or item.get("node") or "Feature")[:26], value))
    if not values:
        return None
    height = 20 + 17 * len(values)
    chart = Drawing(470, height)
    chart.add(Line(270, 4, 270, height - 3, strokeColor=MUTED, strokeWidth=0.5))
    maximum = max(abs(value) for _, value in values) or 1
    for index, (label, value) in enumerate(values):
        y = height - 18 - 17 * index
        width = abs(value) / maximum * 112
        chart.add(String(0, y, label, fontSize=8, fillColor=INK))
        chart.add(Rect(270 if value >= 0 else 270 - width, y - 1, width, 7,
                       fillColor=BLUE if value >= 0 else colors.HexColor("#178575"), strokeColor=None))
        chart.add(String(396, y, f"{value:.5f}", fontSize=8, fillColor=INK))
    return chart


def infrastructure_chart(evidence):
    nodes = evidence.get("nodes", [])[:8]
    if not nodes:
        return None
    width = 465
    step = width / len(nodes)
    chart = Drawing(width, 58)
    positions = {node["id"]: index * step + step / 2 for index, node in enumerate(nodes)}
    for edge in evidence.get("edges", []):
        source, target = positions.get(edge.get("source")), positions.get(edge.get("target"))
        if source is not None and target is not None:
            chart.add(Line(source, 33, target, 33, strokeColor=MUTED, strokeWidth=1))
    for node in nodes:
        x = positions[node["id"]]
        chart.add(Rect(x - 4, 29, 8, 8, fillColor=BLUE, strokeColor=None))
        category = str(node.get("data", {}).get("category") or "Entity")[:18]
        chart.add(String(x, 12, category, textAnchor="middle", fontSize=8, fillColor=INK))
    return chart


def render_pdf(report):
    output = BytesIO()
    doc = SimpleDocTemplate(output, pagesize=A4, leftMargin=48, rightMargin=48,
                            topMargin=62, bottomMargin=54, title=report["title"], author="CyberXAI")
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle("Evidence", fontName="Helvetica", fontSize=9, leading=13,
                              textColor=INK, alignment=TA_LEFT, splitLongWords=True))
    styles.add(ParagraphStyle("Cover", fontName="Helvetica-Bold", fontSize=31, leading=36, textColor=INK))

    def paragraph(value, style="Evidence"):
        return Paragraph(escape(str(value)).replace("\n", "<br/>"), styles[style])

    def rows(values):
        data = [[paragraph(label), paragraph(value)] for label, value in values]
        table = Table(data, colWidths=[155, 343], hAlign="LEFT", repeatRows=0)
        table.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"), ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor("#f1f5fb")]),
        ]))
        return table

    def frame(canvas, document):
        width, height = A4
        canvas.setFillColor(BLUE)
        shield = canvas.beginPath()
        shield.moveTo(54, height - 29)
        shield.lineTo(61, height - 32)
        shield.lineTo(61, height - 38)
        shield.lineTo(54, height - 45)
        shield.lineTo(47, height - 38)
        shield.lineTo(47, height - 32)
        shield.close()
        canvas.drawPath(shield, fill=1, stroke=0)
        canvas.setFillColor(INK)
        canvas.setFont("Helvetica-Bold", 10)
        canvas.drawString(68, height - 40, "CYBERXAI")
        canvas.setStrokeColor(colors.HexColor("#dde5f0"))
        canvas.line(48, height - 51, width - 48, height - 51)
        canvas.setFillColor(MUTED)
        canvas.setFont("Helvetica", 8)
        canvas.drawString(48, 33, "CyberXAI  /  " + report["id"])
        canvas.drawRightString(width - 48, 33, f"Page {document.page}")

    story = [
        Spacer(1, 106), paragraph("INVESTIGATION REPORT", "Heading3"), paragraph(report["title"], "Cover"),
        Spacer(1, 20), paragraph(report["summary"]), Spacer(1, 26),
        rows([("Report ID", report["id"]), ("Investigation ID", report.get("scan_id") or "Activity summary"),
              ("Prepared for", report["account"]), ("Generated (UTC)", report["created_at"])]),
        PageBreak(),
    ]
    for title, contents in report["sections"].items():
        entries = list(evidence_lines(contents))[:90]
        if not entries:
            continue
        story.append(paragraph(title, "Heading2"))
        if title == "Class probabilities":
            for label, value in contents.items():
                if isinstance(value, (float, int)) and 0 <= value <= 1:
                    ratio = max(0.001, value)
                    bar = Table([["", ""]], colWidths=[310 * ratio, 310 * (1 - ratio)], rowHeights=[7])
                    bar.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, 0), BLUE),
                                             ("BACKGROUND", (1, 0), (1, 0), colors.HexColor("#e5ebf4"))]))
                    bar.hAlign = "LEFT"
                    story.extend([paragraph(f"{label}  {value:.1%}"), bar, Spacer(1, 5)])
        elif title in {"Feature attributions", "Graph attention"}:
            chart = attribution_chart(contents)
            if chart:
                story.append(chart)
            story.append(rows(entries))
        elif title == "Observed infrastructure":
            chart = infrastructure_chart(contents)
            if chart:
                story.append(chart)
            story.append(rows(entries))
        else:
            story.append(rows(entries))
        story.append(Spacer(1, 12))
    story.extend([
        paragraph("Methodology and limitations", "Heading2"),
        paragraph(report["methodology"]),
        paragraph("Use the evidence and independent verification to guide decisions. Model scores are estimates."),
    ])
    doc.build(story, onFirstPage=frame, onLaterPages=frame)
    return output.getvalue()
