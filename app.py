import os
import sqlite3
import uuid
from datetime import datetime
from io import BytesIO
from xml.sax.saxutils import escape

from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, send_from_directory, abort, Response,
    send_file
)

from werkzeug.utils import secure_filename

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer,
    Table, TableStyle, HRFlowable
)


app = Flask(__name__)
app.secret_key = "vanthex-local-development-key"

DATABASE = os.path.join("instance", "vanthex.db")
UPLOAD_FOLDER = os.path.join("instance", "evidence_uploads")

os.makedirs("instance", exist_ok=True)
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "pdf", "txt"}


# COLORS
OLIVE = colors.HexColor("#414B2B")
DARK_OLIVE = colors.HexColor("#252D1D")
LIGHT_OLIVE = colors.HexColor("#E9EDDF")
MUTED = colors.HexColor("#777F70")
WHITE = colors.white
LIGHT_GREY = colors.HexColor("#F4F5F1")


# DATABASE CONNECTION
def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


# FILE VALIDATION
def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


# DATABASE INITIALISATION
def initialise_database():

    with get_db() as db:

        db.execute("""
            CREATE TABLE IF NOT EXISTS assessments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                app_name TEXT NOT NULL,
                app_url TEXT NOT NULL,
                description TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                assessment_id INTEGER,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT,
                status TEXT DEFAULT 'Open',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (assessment_id)
                REFERENCES assessments(id)
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                assessment_id INTEGER NOT NULL,
                original_name TEXT NOT NULL,
                stored_name TEXT NOT NULL,
                description TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (assessment_id)
                REFERENCES assessments(id)
            )
        """)

        columns = [
            row["name"]
            for row in db.execute(
                "PRAGMA table_info(assessments)"
            ).fetchall()
        ]

        if "created_at" not in columns:
            db.execute(
                "ALTER TABLE assessments ADD COLUMN created_at TEXT"
            )

        db.execute("""
            UPDATE assessments
            SET created_at = CURRENT_TIMESTAMP
            WHERE created_at IS NULL OR created_at = ''
        """)


initialise_database()


# DASHBOARD
@app.route("/")
def dashboard():

    with get_db() as db:

        total_assessments = db.execute(
            "SELECT COUNT(*) FROM assessments"
        ).fetchone()[0]

        total_vulnerabilities = db.execute(
            "SELECT COUNT(*) FROM vulnerabilities"
        ).fetchone()[0]

        severity_rows = db.execute("""
            SELECT LOWER(severity) AS severity, COUNT(*) AS total
            FROM vulnerabilities
            GROUP BY LOWER(severity)
        """).fetchall()

        severity_counts = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0
        }

        for row in severity_rows:
            if row["severity"] in severity_counts:
                severity_counts[row["severity"]] = row["total"]

        recent_assessments = db.execute("""
            SELECT
                assessments.*,
                COUNT(vulnerabilities.id) AS vulnerability_count
            FROM assessments
            LEFT JOIN vulnerabilities
                ON assessments.id = vulnerabilities.assessment_id
            GROUP BY assessments.id
            ORDER BY assessments.id DESC
            LIMIT 5
        """).fetchall()

    return render_template(
        "dashboard.html",
        total_assessments=total_assessments,
        total_vulnerabilities=total_vulnerabilities,
        critical_count=severity_counts["critical"],
        high_count=severity_counts["high"],
        medium_count=severity_counts["medium"],
        low_count=severity_counts["low"],
        recent_assessments=recent_assessments
    )


# ASSESSMENTS
@app.route("/assessments")
def assessments():

    with get_db() as db:
        records = db.execute(
            "SELECT * FROM assessments ORDER BY id DESC"
        ).fetchall()

    return render_template(
        "assessments.html",
        assessments=records
    )


# NEW ASSESSMENT
@app.route("/assessments/new", methods=["GET", "POST"])
def new_assessment():

    if request.method == "POST":

        app_name = request.form.get("app_name", "").strip()
        app_url = request.form.get("app_url", "").strip()
        description = request.form.get("description", "").strip()
        authorization = request.form.get("authorization")

        if not app_name or not app_url or authorization != "yes":
            flash("Please complete all required fields and confirm authorisation.")
            return redirect(url_for("new_assessment"))

        with get_db() as db:
            db.execute("""
                INSERT INTO assessments
                (app_name, app_url, description, created_at)
                VALUES (?, ?, ?, ?)
            """, (
                app_name,
                app_url,
                description,
                datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            ))

        flash("Assessment registered successfully!")
        return redirect(url_for("assessments"))

    return render_template("new_assessment.html")


# VULNERABILITIES
@app.route("/vulnerabilities")
def vulnerabilities():

    with get_db() as db:
        records = db.execute("""
            SELECT vulnerabilities.*, assessments.app_name
            FROM vulnerabilities
            LEFT JOIN assessments
            ON vulnerabilities.assessment_id = assessments.id
            ORDER BY vulnerabilities.id DESC
        """).fetchall()

    return render_template(
        "vulnerabilities.html",
        vulnerabilities=records
    )


# ADD VULNERABILITY
@app.route("/vulnerabilities/new", methods=["GET", "POST"])
def new_vulnerability():

    if request.method == "POST":

        title = request.form.get("title", "").strip()
        severity = request.form.get("severity", "").strip()
        description = request.form.get("description", "").strip()
        assessment_id = request.form.get("assessment_id", "").strip()

        allowed_severities = ["Critical", "High", "Medium", "Low"]

        if not title or severity not in allowed_severities:
            flash("Please provide a title and valid severity.")
            return redirect(url_for("new_vulnerability"))

        try:
            assessment_id = int(assessment_id)
        except (ValueError, TypeError):
            flash("Please select a valid assessment.")
            return redirect(url_for("new_vulnerability"))

        with get_db() as db:

            assessment = db.execute(
                "SELECT id FROM assessments WHERE id = ?",
                (assessment_id,)
            ).fetchone()

            if not assessment:
                flash("Selected assessment does not exist.")
                return redirect(url_for("new_vulnerability"))

            db.execute("""
                INSERT INTO vulnerabilities
                (assessment_id, title, severity, description)
                VALUES (?, ?, ?, ?)
            """, (assessment_id, title, severity, description))

        flash("Vulnerability recorded successfully!")
        return redirect(url_for("vulnerabilities"))

    with get_db() as db:
        assessment_records = db.execute(
            "SELECT * FROM assessments ORDER BY id DESC"
        ).fetchall()

    return render_template(
        "new_vulnerability.html",
        assessments=assessment_records
    )


# UPDATE VULNERABILITY STATUS
@app.route("/vulnerabilities/<int:vulnerability_id>/resolve", methods=["POST"])
def resolve_vulnerability(vulnerability_id):

    with get_db() as db:
        db.execute("""
            UPDATE vulnerabilities
            SET status = 'Resolved'
            WHERE id = ?
        """, (vulnerability_id,))

    flash("Vulnerability marked as resolved.")
    return redirect(url_for("vulnerabilities"))


# EVIDENCE VAULT
@app.route("/evidence-vault", methods=["GET", "POST"])
@app.route("/evidence", methods=["GET", "POST"])
def evidence():

    if request.method == "POST":

        assessment_id = request.form.get("assessment_id", "").strip()
        description = request.form.get("description", "").strip()
        uploaded_file = request.files.get("evidence_file")

        try:
            assessment_id = int(assessment_id)
        except (ValueError, TypeError):
            flash("Please select a valid assessment.")
            return redirect(url_for("evidence"))

        if not uploaded_file or not uploaded_file.filename:
            flash("Please select a file to upload.")
            return redirect(url_for("evidence"))

        if not allowed_file(uploaded_file.filename):
            flash("File type not allowed. Use PNG, JPG, JPEG, PDF or TXT.")
            return redirect(url_for("evidence"))

        original_name = secure_filename(uploaded_file.filename)

        if not original_name:
            flash("Invalid filename.")
            return redirect(url_for("evidence"))

        stored_name = (
            str(uuid.uuid4())
            + "."
            + original_name.rsplit(".", 1)[1].lower()
        )

        with get_db() as db:

            assessment = db.execute(
                "SELECT id FROM assessments WHERE id = ?",
                (assessment_id,)
            ).fetchone()

            if not assessment:
                flash("Selected assessment does not exist.")
                return redirect(url_for("evidence"))

            file_path = os.path.join(UPLOAD_FOLDER, stored_name)

            uploaded_file.save(file_path)

            try:
                db.execute("""
                    INSERT INTO evidence
                    (assessment_id, original_name, stored_name, description)
                    VALUES (?, ?, ?, ?)
                """, (
                    assessment_id,
                    original_name,
                    stored_name,
                    description
                ))

            except Exception:
                if os.path.exists(file_path):
                    os.remove(file_path)
                raise

        flash("Evidence uploaded successfully!")
        return redirect(url_for("evidence"))

    with get_db() as db:

        evidence_records = db.execute("""
            SELECT evidence.*, assessments.app_name
            FROM evidence
            LEFT JOIN assessments
            ON evidence.assessment_id = assessments.id
            ORDER BY evidence.id DESC
        """).fetchall()

        assessment_records = db.execute(
            "SELECT * FROM assessments ORDER BY id DESC"
        ).fetchall()

    return render_template(
        "evidence.html",
        evidence=evidence_records,
        assessments=assessment_records
    )


# DOWNLOAD EVIDENCE
@app.route("/evidence/download/<int:evidence_id>")
def download_evidence(evidence_id):

    with get_db() as db:
        record = db.execute(
            "SELECT * FROM evidence WHERE id = ?",
            (evidence_id,)
        ).fetchone()

    if not record:
        abort(404)

    return send_from_directory(
        UPLOAD_FOLDER,
        record["stored_name"],
        as_attachment=True,
        download_name=record["original_name"]
    )


# REPORT DATA
def get_report_data(assessment_id):

    with get_db() as db:

        assessment = db.execute(
            "SELECT * FROM assessments WHERE id = ?",
            (assessment_id,)
        ).fetchone()

        if not assessment:
            return None, None, None

        vulnerabilities = db.execute("""
            SELECT title, severity, description, status, created_at
            FROM vulnerabilities
            WHERE assessment_id = ?
            ORDER BY id ASC
        """, (assessment_id,)).fetchall()

        evidence_records = db.execute("""
            SELECT original_name, description, created_at
            FROM evidence
            WHERE assessment_id = ?
            ORDER BY id ASC
        """, (assessment_id,)).fetchall()

    return assessment, vulnerabilities, evidence_records


# REPORTS
@app.route("/reports")
def reports():

    with get_db() as db:
        records = db.execute("""
            SELECT
                assessments.*,
                COUNT(DISTINCT vulnerabilities.id) AS vulnerability_count,
                COUNT(DISTINCT evidence.id) AS evidence_count
            FROM assessments
            LEFT JOIN vulnerabilities
                ON assessments.id = vulnerabilities.assessment_id
            LEFT JOIN evidence
                ON assessments.id = evidence.assessment_id
            GROUP BY assessments.id
            ORDER BY assessments.id DESC
        """).fetchall()

    return render_template(
        "reports.html",
        assessments=records
    )


# VIEW HTML REPORT
@app.route("/reports/view/<int:assessment_id>")
def view_report(assessment_id):

    assessment, vulnerabilities, evidence_records = get_report_data(
        assessment_id
    )

    if not assessment:
        abort(404)

    severity_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    for item in vulnerabilities:
        severity = item["severity"]

        if severity in severity_counts:
            severity_counts[severity] += 1

    open_count = sum(
        1 for item in vulnerabilities
        if (item["status"] or "").lower() == "open"
    )

    resolved_count = sum(
        1 for item in vulnerabilities
        if (item["status"] or "").lower() == "resolved"
    )

    return render_template(
        "report_view.html",
        assessment=assessment,
        vulnerabilities=vulnerabilities,
        evidence_records=evidence_records,
        severity_counts=severity_counts,
        open_count=open_count,
        resolved_count=resolved_count,
        generated_at=datetime.now().strftime("%d %B %Y, %H:%M:%S")
    )


# DOWNLOAD TXT REPORT
@app.route("/reports/download/<int:assessment_id>")
def download_report(assessment_id):

    assessment, vulnerabilities, evidence_records = get_report_data(
        assessment_id
    )

    if not assessment:
        abort(404)

    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    report = f"""
VANTHEX SECURITY ASSESSMENT REPORT
==================================

REPORT INFORMATION

Report ID: VANTHEX-{assessment_id}
Generated: {generated_at}

ASSESSMENT DETAILS
==================

Application: {assessment['app_name']}
URL: {assessment['app_url']}
Description: {assessment['description'] or 'Not provided'}
Created: {assessment['created_at'] or 'Date not recorded'}

VULNERABILITY SUMMARY
=====================

Total Findings: {len(vulnerabilities)}

"""

    for index, item in enumerate(vulnerabilities, start=1):

        report += f"""
Finding {index}
--------------
Title: {item['title']}
Severity: {item['severity']}
Status: {item['status']}
Description: {item['description'] or 'Not provided'}
Date: {item['created_at'] or 'Not recorded'}

"""

    report += f"""
EVIDENCE SUMMARY
================

Total Evidence Files: {len(evidence_records)}

"""

    for index, item in enumerate(evidence_records, start=1):

        report += f"""
Evidence {index}
---------------
File: {item['original_name']}
Description: {item['description'] or 'Not provided'}
Uploaded: {item['created_at'] or 'Not recorded'}

"""

    report += f"""
ASSESSMENT CONCLUSION
=====================

This report documents {len(vulnerabilities)} recorded security finding(s)
and {len(evidence_records)} evidence file(s).

All findings are based on the assessment information
recorded within VANTHEX.

==================================
Generated by VANTHEX Security Intelligence
Confidential Assessment Document
==================================
"""

    filename = f"VANTHEX_Assessment_{assessment_id}_Report.txt"

    return Response(
        report,
        mimetype="text/plain",
        headers={
            "Content-Disposition": f"attachment; filename={filename}"
        }
    )


# PDF REPORT GENERATION
@app.route("/reports/download/<int:assessment_id>/pdf")
def download_pdf_report(assessment_id):

    assessment, vulnerabilities, evidence_records = get_report_data(
        assessment_id
    )

    if not assessment:
        abort(404)

    buffer = BytesIO()

    generated_at = datetime.now().strftime("%d %B %Y, %H:%M:%S")

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=20 * mm,
        leftMargin=20 * mm,
        topMargin=22 * mm,
        bottomMargin=22 * mm,
        title=f"VANTHEX Assessment Report {assessment_id}",
        author="VANTHEX Security Intelligence"
    )

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="VanthexTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=23,
        leading=29,
        textColor=OLIVE,
        alignment=TA_LEFT,
        spaceAfter=8
    ))

    styles.add(ParagraphStyle(
        name="VanthexSubtitle",
        parent=styles["Normal"],
        fontSize=9,
        textColor=MUTED,
        spaceAfter=18
    ))

    styles.add(ParagraphStyle(
        name="VanthexHeading",
        parent=styles["Heading2"],
        fontSize=13,
        leading=17,
        textColor=OLIVE,
        spaceBefore=17,
        spaceAfter=9
    ))

    styles.add(ParagraphStyle(
        name="VanthexBody",
        parent=styles["BodyText"],
        fontSize=9,
        leading=14,
        textColor=DARK_OLIVE
    ))

    styles.add(ParagraphStyle(
        name="VanthexSmall",
        parent=styles["BodyText"],
        fontSize=8,
        leading=11,
        textColor=MUTED
    ))

    styles.add(ParagraphStyle(
        name="VanthexWhite",
        parent=styles["Normal"],
        fontSize=9,
        textColor=WHITE,
        leading=13
    ))

    story = []

    def safe(value):
        return escape(str(value if value is not None else "Not provided"))

    def section(title):
        story.append(Paragraph(title.upper(), styles["VanthexHeading"]))
        story.append(HRFlowable(
            width="100%",
            thickness=1,
            color=LIGHT_OLIVE,
            spaceAfter=10
        ))

    def make_table(data, widths=None):

        table = Table(
            data,
            colWidths=widths,
            repeatRows=1,
            hAlign="LEFT"
        )

        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), OLIVE),
            ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("LEADING", (0, 0), (-1, -1), 12),
            ("GRID", (0, 0), (-1, -1), 0.4, LIGHT_OLIVE),
            ("BACKGROUND", (0, 1), (-1, -1), LIGHT_GREY),
            ("TEXTCOLOR", (0, 1), (-1, -1), DARK_OLIVE),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ]))

        return table

    # HEADER
    story.append(Paragraph("VANTHEX", styles["VanthexTitle"]))

    story.append(Paragraph(
        "SECURITY INTELLIGENCE  /  ASSESSMENT REPORT",
        styles["VanthexSubtitle"]
    ))

    story.append(HRFlowable(
        width="100%",
        thickness=3,
        color=OLIVE,
        spaceAfter=15
    ))

    story.append(Paragraph(
        "SECURITY ASSESSMENT REPORT",
        styles["Heading1"]
    ))

    story.append(Paragraph(
        f"Report ID: VANTHEX-{assessment_id}<br/>"
        f"Generated: {generated_at}",
        styles["VanthexSmall"]
    ))

    # ASSESSMENT DETAILS
    section("Assessment Details")

    assessment_data = [
        [
            Paragraph("<b>Application</b>", styles["VanthexBody"]),
            Paragraph(safe(assessment["app_name"]), styles["VanthexBody"])
        ],
        [
            Paragraph("<b>Application URL</b>", styles["VanthexBody"]),
            Paragraph(safe(assessment["app_url"]), styles["VanthexBody"])
        ],
        [
            Paragraph("<b>Description</b>", styles["VanthexBody"]),
            Paragraph(safe(assessment["description"]), styles["VanthexBody"])
        ],
        [
            Paragraph("<b>Created</b>", styles["VanthexBody"]),
            Paragraph(
                safe(assessment["created_at"] or "Date not recorded"),
                styles["VanthexBody"]
            )
        ]
    ]

    story.append(make_table(
        assessment_data,
        [42 * mm, 128 * mm]
    ))

    # EXECUTIVE SUMMARY
    section("Executive Summary")

    summary_data = [
        [
            Paragraph("<b>Total Findings</b>", styles["VanthexWhite"]),
            Paragraph("<b>Evidence Files</b>", styles["VanthexWhite"]),
            Paragraph("<b>Open Findings</b>", styles["VanthexWhite"])
        ],
        [
            Paragraph(
                f"<font size='20'><b>{len(vulnerabilities)}</b></font>",
                styles["VanthexBody"]
            ),
            Paragraph(
                f"<font size='20'><b>{len(evidence_records)}</b></font>",
                styles["VanthexBody"]
            ),
            Paragraph(
                f"<font size='20'><b>{sum(1 for v in vulnerabilities if (v['status'] or '').lower() == 'open')}</b></font>",
                styles["VanthexBody"]
            )
        ]
    ]

    summary_table = Table(
        summary_data,
        colWidths=[56 * mm, 56 * mm, 58 * mm]
    )

    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), OLIVE),
        ("BACKGROUND", (0, 1), (-1, 1), LIGHT_OLIVE),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("BOX", (0, 0), (-1, -1), 0.5, LIGHT_OLIVE),
        ("TOPPADDING", (0, 0), (-1, -1), 12),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
    ]))

    story.append(summary_table)

    # SEVERITY OVERVIEW
    section("Severity Overview")

    severity_counts = {}

    for item in vulnerabilities:
        severity = item["severity"]
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

    severity_order = ["Critical", "High", "Medium", "Low"]

    severity_data = [
        ["Severity", "Number of Findings"]
    ]

    for severity in severity_order:
        severity_data.append([
            severity,
            str(severity_counts.get(severity, 0))
        ])

    story.append(make_table(
        severity_data,
        [85 * mm, 85 * mm]
    ))

    # VULNERABILITY DETAILS
    section("Vulnerability Findings")

    if not vulnerabilities:

        story.append(Paragraph(
            "No vulnerabilities have been recorded for this assessment.",
            styles["VanthexBody"]
        ))

    else:

        for index, item in enumerate(vulnerabilities, start=1):

            story.append(Paragraph(
                f"<b>Finding {index}: {safe(item['title'])}</b>",
                styles["VanthexBody"]
            ))

            finding_data = [
                ["Attribute", "Details"],
                ["Severity", safe(item["severity"])],
                ["Status", safe(item["status"])],
                ["Description", safe(item["description"])],
                ["Recorded Date", safe(item["created_at"] or "Not recorded")]
            ]

            story.append(make_table(
                finding_data,
                [42 * mm, 128 * mm]
            ))

            story.append(Spacer(1, 12))

    # EVIDENCE
    section("Evidence Documentation")

    if not evidence_records:

        story.append(Paragraph(
            "No evidence files have been recorded.",
            styles["VanthexBody"]
        ))

    else:

        evidence_data = [
            ["File Name", "Description", "Uploaded"]
        ]

        for item in evidence_records:

            evidence_data.append([
                Paragraph(safe(item["original_name"]), styles["VanthexSmall"]),
                Paragraph(safe(item["description"]), styles["VanthexSmall"]),
                Paragraph(
                    safe(item["created_at"] or "Not recorded"),
                    styles["VanthexSmall"]
                )
            ])

        story.append(make_table(
            evidence_data,
            [55 * mm, 75 * mm, 40 * mm]
        ))

    # CONCLUSION
    section("Assessment Conclusion")

    story.append(Paragraph(
        f"This report documents <b>{len(vulnerabilities)}</b> "
        f"recorded security finding(s) and "
        f"<b>{len(evidence_records)}</b> evidence file(s). "
        "All findings are based on information recorded within "
        "the VANTHEX Security Intelligence platform.",
        styles["VanthexBody"]
    ))

    story.append(Spacer(1, 25))

    story.append(HRFlowable(
        width="100%",
        thickness=1,
        color=OLIVE
    ))

    story.append(Spacer(1, 10))

    story.append(Paragraph(
        "<b>VANTHEX SECURITY INTELLIGENCE</b><br/>"
        "Confidential Assessment Document<br/>"
        "This report contains recorded assessment information.",
        ParagraphStyle(
            "FooterText",
            parent=styles["VanthexSmall"],
            alignment=TA_CENTER,
            leading=14
        )
    ))

    # PAGE HEADER AND FOOTER
    def page_design(canvas, doc):

        canvas.saveState()

        width, height = A4

        canvas.setFillColor(OLIVE)
        canvas.rect(0, height - 7 * mm, width, 7 * mm, fill=1, stroke=0)

        canvas.setStrokeColor(LIGHT_OLIVE)
        canvas.line(
            20 * mm,
            15 * mm,
            width - 20 * mm,
            15 * mm
        )

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(MUTED)

        canvas.drawString(
            20 * mm,
            10 * mm,
            "VANTHEX SECURITY INTELLIGENCE"
        )

        canvas.drawRightString(
            width - 20 * mm,
            10 * mm,
            f"Page {doc.page}"
        )

        canvas.restoreState()

    document.build(
        story,
        onFirstPage=page_design,
        onLaterPages=page_design
    )

    buffer.seek(0)

    filename = f"VANTHEX_Assessment_{assessment_id}_Report.pdf"

    return send_file(
        buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename
    )


# FILE SIZE ERROR
@app.errorhandler(413)
def file_too_large(error):
    flash("File is too large. Maximum allowed size is 5 MB.")
    return redirect(url_for("evidence"))


if __name__ == "__main__":
    app.run(debug=True)