"""PDF reports (ReportLab) with optional AES-256 password protection (pypdf)."""
from __future__ import annotations

import io
from xml.sax.saxutils import escape

from pypdf import PdfReader, PdfWriter
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (KeepTogether, Paragraph, SimpleDocTemplate, Spacer,
                                Table, TableStyle)

INK = colors.HexColor("#111a2e")
MUTED = colors.HexColor("#5b667d")
LINE = colors.HexColor("#d6dce8")
PANEL = colors.HexColor("#f3f5fa")
BRAND = colors.HexColor("#2f5fe8")
SEVERITY_COLORS = {
    "critical": colors.HexColor("#c8102e"), "high": colors.HexColor("#d9541e"),
    "medium": colors.HexColor("#b98900"), "low": colors.HexColor("#2f7d5b"),
    "info": colors.HexColor("#4a6fa5"),
}
TITLES = {"network": "Network discovery report", "port": "Port scan report",
          "vulnerability": "Vulnerability assessment report"}
CONFIDENCE = {"confirmed": "Confirmed by a check", "exposure": "Reachable service",
              "potential": "Version match - verify"}

STYLES = {
    "title": ParagraphStyle("title", fontName="Helvetica-Bold", fontSize=20, leading=24, textColor=INK),
    "subtitle": ParagraphStyle("subtitle", fontName="Helvetica", fontSize=10, leading=14, textColor=MUTED),
    "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=13, leading=17, textColor=INK,
                         spaceBefore=14, spaceAfter=6),
    "h3": ParagraphStyle("h3", fontName="Helvetica-Bold", fontSize=10.5, leading=14, textColor=INK),
    "body": ParagraphStyle("body", fontName="Helvetica", fontSize=9, leading=12.5, textColor=INK, alignment=TA_LEFT),
    "small": ParagraphStyle("small", fontName="Helvetica", fontSize=8, leading=11, textColor=MUTED),
    "cell": ParagraphStyle("cell", fontName="Helvetica", fontSize=8.5, leading=11, textColor=INK),
    "cellb": ParagraphStyle("cellb", fontName="Helvetica-Bold", fontSize=8.5, leading=11, textColor=INK),
    "mono": ParagraphStyle("mono", fontName="Courier", fontSize=7.5, leading=10, textColor=INK),
}


def _text(value) -> str:
    """Escape untrusted text (banners, hostnames) for ReportLab's mini-markup."""
    cleaned = "".join(ch for ch in str(value if value is not None else "") if ch == "\n" or ord(ch) >= 32)
    return escape(cleaned)


def P(value, style="cell") -> Paragraph:
    return Paragraph(_text(value).replace("\n", "<br/>"), STYLES[style])


def _table(rows, widths, header=True) -> Table:
    table = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
    ]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), PANEL), ("LINEBELOW", (0, 0), (-1, 0), 0.8, INK)]
    table.setStyle(TableStyle(style))
    return table


def _facts(pairs, width) -> Table:
    rows = [[P(label, "small"), P(value, "cell")] for label, value in pairs if value not in (None, "")]
    table = Table(rows, colWidths=[38 * mm, width - 38 * mm])
    table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 3.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
    ]))
    return table


def _severity_strip(counts: dict, width) -> Table:
    order = ["critical", "high", "medium", "low", "info"]
    cells = [[Paragraph(f'<font size="16"><b>{counts.get(level, 0)}</b></font><br/>'
                        f'<font size="8">{level.capitalize()}</font>',
                        ParagraphStyle("sev", fontName="Helvetica", leading=18, textColor=colors.white))
              for level in order]]
    table = Table(cells, colWidths=[width / 5.0] * 5, rowHeights=[16 * mm])
    style = [("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 8)]
    for index, level in enumerate(order):
        style.append(("BACKGROUND", (index, 0), (index, 0), SEVERITY_COLORS[level]))
    table.setStyle(TableStyle(style))
    return table


def _network(result, width):
    flow = [Paragraph("Devices found", STYLES["h2"])]
    if not result["hosts"]:
        return flow + [P("No live hosts answered in this range.", "body")]
    rows = [[P(h, "cellb") for h in ("IP address", "Name", "MAC / vendor", "Type", "Open ports")]]
    for host in result["hosts"]:
        mac = "\n".join(x for x in (host["mac"], host["vendor"]) if x) or "-"
        ports = ", ".join(str(p["port"]) for p in host["ports"][:14]) or "-"
        if len(host["ports"]) > 14:
            ports += f" +{len(host['ports']) - 14}"
        kind = host["device_type"] + (f"\n{host['os']}" if host["os"] else "")
        rows.append([P(host["ip"]), P(host["hostname"] or "-"), P(mac), P(kind), P(ports)])
    flow.append(_table(rows, [width * f for f in (0.17, 0.22, 0.24, 0.20, 0.17)]))
    return flow


def _ports(result, width):
    flow = []
    for host in result["hosts"]:
        title = host["ip"] + (f"  ({host['hostname']})" if host["hostname"] else "")
        flow.append(Paragraph(_text(title), STYLES["h2"]))
        if host.get("os"):
            flow.append(P(f"Operating system guess: {host['os']}", "small"))
        if not host["ports"]:
            flow.append(P("No open ports found.", "body"))
        else:
            rows = [[P(h, "cellb") for h in ("Port", "State", "Service", "Product and version")]]
            for port in host["ports"]:
                product = " ".join(x for x in (port["product"], port["version"]) if x)
                if port["extrainfo"]:
                    product += f" ({port['extrainfo']})"
                rows.append([P(f"{port['port']}/{port['protocol']}"), P(port["state"]),
                             P(port["service"]), P(product or "-")])
            flow.append(_table(rows, [width * f for f in (0.14, 0.14, 0.20, 0.52)]))
        hidden = ", ".join(f"{count} {state}" for state, count in host.get("hidden", {}).items())
        if hidden:
            flow.append(Spacer(1, 3))
            flow.append(P(f"Not shown: {hidden}.", "small"))
    if not result["hosts"]:
        flow.append(P("No host answered.", "body"))
    return flow


def _vulnerability(result, width):
    summary = result["summary"]
    flow = [Paragraph("Findings by severity", STYLES["h2"]), _severity_strip(summary["severity"], width),
            Spacer(1, 6),
            P("Confirmed findings were observed directly by a check. Reachable-service findings flag "
              "risky services that answer from the scanner. Version matches list CVEs recorded for the "
              "detected product version and need to be verified against the host's patch level.", "small")]
    for host in result["hosts"]:
        title = host["ip"] + (f"  ({host['hostname']})" if host["hostname"] else "")
        flow.append(Paragraph(_text(title), STYLES["h2"]))
        if host["ports"]:
            services = ", ".join(f"{p['port']}/{p['protocol']} {p['service']}" for p in host["ports"][:30])
            flow.append(P(f"Open services: {services}", "small"))
            flow.append(Spacer(1, 4))
        if not host["findings"]:
            flow.append(P("No weaknesses were found by the checks that ran.", "body"))
        for finding in host["findings"]:
            colour = SEVERITY_COLORS[finding["severity"]]
            badge = Paragraph(f'<font color="white"><b>{finding["severity"].upper()}</b></font>',
                              ParagraphStyle("badge", fontName="Helvetica-Bold", fontSize=7.5, leading=10))
            where = f"Port {finding['port']}/{finding['protocol']} ({finding['service']})" if finding["port"] else "Host"
            meta = f"{where}  |  {CONFIDENCE.get(finding['confidence'], finding['confidence'])}"
            if finding["cvss"] is not None:
                meta += f"  |  Highest CVSS {finding['cvss']}"
            head = Table([[badge, [P(finding["title"], "h3"), P(meta, "small")]]],
                         colWidths=[20 * mm, width - 20 * mm])
            head.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (0, 0), colour), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("BACKGROUND", (1, 0), (1, 0), PANEL), ("LEFTPADDING", (1, 0), (1, 0), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]))
            body = [[P("What it means", "small"), P(finding["description"])],
                    [P("How to fix it", "small"), P(finding["recommendation"])]]
            if finding["evidence"]:
                body.insert(1, [P("Evidence", "small"), P(finding["evidence"], "mono")])
            if finding["references"]:
                body.append([P("References", "small"), P(", ".join(r["label"] for r in finding["references"]))])
            details = Table(body, colWidths=[26 * mm, width - 26 * mm])
            details.setStyle(TableStyle([
                ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
                ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (0, -1), 0),
            ]))
            flow.append(KeepTogether([head, details, Spacer(1, 10)]))
    return flow


def build_report(scan, result: dict, generated_by: str, generated_at: str) -> bytes:
    kind = result.get("type", scan["scan_type"])
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=20 * mm, bottomMargin=18 * mm,
        title=TITLES[kind], author="NASST Scanner", subject=f"Scan of {scan['target']}")
    width = doc.width

    def decorate(canvas, document):
        canvas.saveState()
        canvas.setFillColor(BRAND)
        canvas.rect(0, A4[1] - 6 * mm, A4[0], 6 * mm, stroke=0, fill=1)
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(18 * mm, 10 * mm, "NASST Scanner  -  Confidential: contains security findings")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {document.page}")
        canvas.restoreState()

    summary = result.get("summary", {})
    facts = [("Target", scan["target"]), ("Scan started", (scan["started_at"] or scan["created_at"]).replace("T", " ").replace("Z", " UTC")),
             ("Duration", f"{result.get('duration', 0)} seconds"), ("Report created", generated_at + " UTC"),
             ("Created by", generated_by)]
    if kind == "network":
        facts += [("Addresses swept", summary.get("addresses_scanned")), ("Live hosts", summary.get("hosts_up")),
                  ("Mode", "Detailed (ports and OS)" if result.get("mode") == "detailed" else "Quick sweep")]
    elif kind == "port":
        facts += [("Scan type", result.get("scan_type")), ("Ports", result.get("options", {}).get("ports_label")),
                  ("Hosts up", summary.get("hosts_up")), ("Open ports", summary.get("open_ports"))]
    else:
        facts += [("Ports", result.get("options", {}).get("ports_label")), ("Hosts assessed", summary.get("hosts_up")),
                  ("Findings", summary.get("findings")), ("Overall rating", summary.get("rating"))]

    flow = [Paragraph(TITLES[kind], STYLES["title"]), Spacer(1, 2),
            Paragraph(_text(scan["target"]), STYLES["subtitle"]), Spacer(1, 10),
            _facts([(label, value) for label, value in facts], width)]
    flow += {"network": _network, "port": _ports, "vulnerability": _vulnerability}[kind](result, width)
    if result.get("notes"):
        flow.append(Paragraph("Notes", STYLES["h2"]))
        flow += [P("- " + note, "body") for note in result["notes"]]
    doc.build(flow, onFirstPage=decorate, onLaterPages=decorate)
    return buffer.getvalue()


def encrypt_pdf(data: bytes, password: str) -> bytes:
    reader = PdfReader(io.BytesIO(data))
    writer = PdfWriter()
    for page in reader.pages:
        writer.add_page(page)
    if reader.metadata:
        writer.add_metadata({k: v for k, v in reader.metadata.items() if isinstance(v, str)})
    writer.encrypt(user_password=password, owner_password=None, algorithm="AES-256")
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def is_encrypted(data: bytes) -> bool:
    return PdfReader(io.BytesIO(data)).is_encrypted
