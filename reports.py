"""
reports.py - downloadable reports of one scan: PDF (for people), JSON (for programs), SARIF (for GitHub / security
tools) and Markdown (for README files and pull requests).
"""
import collections, datetime, io, json

TYPE_NAMES = {"sql": "SQL injection", "cmd": "OS command injection", "path": "Path traversal", "xss": "Cross-site scripting (XSS)",
              "ldap": "LDAP injection", "xpath": "XPath injection", "ssrf": "Server-side request forgery", "redirect": "Open redirect",
              "expr": "Expression injection", "deser": "Unsafe deserialization", "regex": "Regex injection", "xxe": "XML external entities",
              "xxe_t": "XML external entities", "tls": "Insecure TLS", "cipher": "Weak cipher", "hash": "Weak hash", "random": "Weak randomness",
              "secret": "Hard-coded secret", "cookie": "Insecure cookie", "csrf": "CSRF disabled"}


def type_name(f):
    if f.get("kind") == "syntax": return "Syntax error"
    if f.get("kind") == "compile": return "Compile error"
    if f.get("kind") == "library": return "Library not available"
    return TYPE_NAMES.get(f.get("type") or "", (f.get("finding") or "Finding").split(" (")[0][:40])


def stats(summary):
    """Numbers for the dashboard and the PDF."""
    sev, types, cwes = collections.Counter(), collections.Counter(), collections.Counter()
    for r in summary["results"]:
        for f in r["findings"]:
            if f.get("kind") == "library":
                continue
            sev[f.get("severity", "MEDIUM")] += 1
            types[type_name(f)] += 1
            if f.get("cwe"): cwes[f["cwe"]] += 1
    return {"by_severity": {k: sev.get(k, 0) for k in ("ERROR", "HIGH", "MEDIUM", "LOW")},
            "by_type": types.most_common(), "by_cwe": cwes.most_common(),
            "findings": sum(sev.values()), "files_with_findings": sum(1 for r in summary["results"] if any(f.get("kind") != "library" for f in r["findings"]))}


def to_json(scan):
    return json.dumps({"source": scan["label"], "scanned_at": scan["time"], **scan["summary"], "stats": stats(scan["summary"])}, indent=2)


def to_sarif(scan):
    import devsecops_scan
    return json.dumps(devsecops_scan.make_sarif(scan["summary"]["results"], scan["summary"]["model"], relative=False), indent=2)


def to_markdown(scan):
    s, st = scan["summary"], stats(scan["summary"])
    out = [f"# Security scan: {s['status']}", "", f"Source: {scan['label']}  ", f"Scanned: {scan['time']} UTC  ",
           f"Model: {s['model']} | {s['files_scanned']} files | {s['flagged']} failed | {st['findings']} findings", "",
           "| Severity | Count |", "|---|---|"] + [f"| {k} | {v} |" for k, v in st["by_severity"].items()] + [""]
    for r in s["results"]:
        items = [f for f in r["findings"] if f.get("kind") != "library"]
        if not items:
            continue
        out += [f"## {r['file']} ({'FAIL' if r['flagged'] else 'pass'}, risk {r['risk']:.2f})", "",
                "| Line | Severity | Finding | CWE | Fix |", "|---|---|---|---|---|"]
        out += [f"| {f['line']} | {f.get('severity', '')} | {f['finding'].replace('|', '/')} | {f.get('cwe', '')} | {f['fix'].replace('|', '/')} |" for f in items]
        out.append("")
    out.append("The risk score is a model prediction, not proof. Findings need a human review.")
    return "\n".join(out)


def to_pdf(scan):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.graphics.shapes import Drawing, Rect, String
    from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    from xml.sax.saxutils import escape

    s, st = scan["summary"], stats(scan["summary"])
    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9, leading=12)
    small = ParagraphStyle("s", parent=body, fontSize=7.5, leading=9.5)
    code = ParagraphStyle("c", parent=small, fontName="Courier")
    h1, h2 = ss["Title"], ParagraphStyle("h2", parent=ss["Heading2"], spaceBefore=10)
    SEVC = {"ERROR": colors.HexColor("#7c3aed"), "HIGH": colors.HexColor("#dc2626"), "MEDIUM": colors.HexColor("#ea580c"),
            "LOW": colors.HexColor("#ca8a04"), "INFO": colors.HexColor("#64748b")}
    ok = s["status"] == "PASS"
    story = [Paragraph("Software Vulnerability Scan Report", h1),
             Paragraph(f"Source: <b>{escape(scan['label'])}</b> &nbsp; | &nbsp; {scan['time']} UTC &nbsp; | &nbsp; model: {escape(s['model'])}", body),
             Spacer(1, 4 * mm)]
    verdict = Table([[Paragraph(f"<font size=16 color='white'><b>{s['status']}</b></font>", body),
                      Paragraph(f"<font color='white'>{s['files_scanned']} file{'s' if s['files_scanned'] != 1 else ''} scanned, {s['flagged']} failed, {st['findings']} findings, "
                                f"{s.get('syntax_errors', 0)} syntax and {s.get('compile_errors', 0)} compile errors</font>", body)]],
                    colWidths=[30 * mm, 140 * mm])
    verdict.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#16a34a" if ok else "#dc2626")),
                                 ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 8), ("TOPPADDING", (0, 0), (-1, -1), 8),
                                 ("BOTTOMPADDING", (0, 0), (-1, -1), 8)]))
    story += [verdict, Spacer(1, 4 * mm)]

    # severity bar chart
    d = Drawing(170 * mm, 38 * mm)
    mx = max(st["by_severity"].values()) or 1
    for i, (k, v) in enumerate(st["by_severity"].items()):
        y = 30 * mm - i * 8 * mm
        d.add(String(0, y + 1.5 * mm, k, fontSize=8))
        d.add(Rect(18 * mm, y, max(0.5, 120 * mm * v / mx), 5 * mm, fillColor=SEVC[k], strokeColor=None))
        d.add(String(20 * mm + 120 * mm * v / mx, y + 1.5 * mm, str(v), fontSize=8))
    story += [Paragraph("Findings by severity", h2), d]

    cc = s.get("compile_check", {})
    story += [Paragraph("Step 1 - error check (before the security scan)", h2),
              Paragraph(escape(cc.get("note", "")) + f" Syntax errors: {s.get('syntax_errors', 0)}. Compile errors: {s.get('compile_errors', 0)}.", body)]
    if st["by_type"]:
        story.append(Paragraph("Findings by type", h2))
        t = Table([["Type", "Count"]] + [[a, b] for a, b in st["by_type"]], colWidths=[120 * mm, 25 * mm])
        t.setStyle(TableStyle([("FONTSIZE", (0, 0), (-1, -1), 8.5), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
                               ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cbd5e1"))]))
        story.append(t)

    story.append(Paragraph("Files", h2))
    rows = [["Result", "Risk", "File", "Findings"]]
    for r in s["results"]:
        n = sum(1 for f in r["findings"] if f.get("kind") != "library")
        rows.append(["FAIL" if r["flagged"] else ("review" if r["review"] else "pass"), f"{r['risk']:.2f}", Paragraph(escape(r["file"]), small), str(n)])
    t = Table(rows, colWidths=[16 * mm, 14 * mm, 120 * mm, 18 * mm], repeatRows=1)
    style = [("FONTSIZE", (0, 0), (-1, -1), 8), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
             ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cbd5e1")), ("VALIGN", (0, 0), (-1, -1), "TOP")]
    for i, r in enumerate(s["results"], 1):
        style.append(("TEXTCOLOR", (0, i), (0, i), colors.HexColor("#dc2626" if r["flagged"] else "#16a34a")))
    t.setStyle(TableStyle(style))
    story.append(t)

    story.append(Paragraph("Where to look and how to fix", h2))
    for r in s["results"]:
        items = [f for f in r["findings"] if f.get("kind") != "library"]
        if not items:
            continue
        rows = [["Line", "Severity", "Finding", "Fix"]]
        for f in items:
            rows.append([str(f["line"]), Paragraph(f"<font color='{SEVC.get(f.get('severity'), colors.black).hexval()}'><b>{f.get('severity', '')}</b></font>", small),
                         Paragraph(escape(f["finding"]) + (f" <font color='#64748b'>({f['cwe']})</font>" if f.get("cwe") else ""), small),
                         Paragraph(escape(f["fix"]), small)])
        t = Table(rows, colWidths=[11 * mm, 17 * mm, 72 * mm, 70 * mm], repeatRows=1)
        t.setStyle(TableStyle([("FONTSIZE", (0, 0), (-1, -1), 7.5), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                               ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cbd5e1")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story.append(KeepTogether([Paragraph(f"<b>{escape(r['file'])}</b> - risk {r['risk']:.2f}", body), Spacer(1, 1.5 * mm), t, Spacer(1, 3 * mm)]))
    story += [Spacer(1, 4 * mm), Paragraph("The ML risk score is a prediction, not proof. Findings come from the parser-based detector and need a human review. "
                                           "Project 237 - Ch. Sathvick (23ME1A0512), Ramachandra College of Engineering (A), Eluru.", small)]
    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
                      title="Vulnerability scan report", author="ML Vulnerability Scanner").build(story)
    return buf.getvalue()


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M")
