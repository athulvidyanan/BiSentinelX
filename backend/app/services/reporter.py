import csv
import io
from datetime import datetime, timezone
from typing import Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models.models import Alert, Incident, SecurityEvent


def generate_csv_report(
    db: Session,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
) -> bytes:
    output = io.StringIO()
    writer = csv.writer(output)
    generated_at = datetime.now(timezone.utc).isoformat()
    period_label = f"{start_date.isoformat() if start_date else 'ALL'} to {end_date.isoformat() if end_date else 'NOW'}"

    writer.writerow(["SentinelX Security Audit Report"])
    writer.writerow(["Generated At (UTC)", generated_at])
    writer.writerow(["Reporting Period", period_label])
    writer.writerow([])
    writer.writerow([
        "Incident UID",
        "Title",
        "Severity",
        "Risk Score",
        "Status",
        "Category",
        "Source IP",
        "Affected User",
        "Simulated",
        "Created At (UTC)",
        "Resolved At (UTC)",
        "Remediation Actions",
    ])

    query = db.query(Incident).order_by(Incident.created_at.desc())
    if start_date:
        query = query.filter(Incident.created_at >= start_date)
    if end_date:
        query = query.filter(Incident.created_at <= end_date)

    for inc in query.all():
        writer.writerow([
            inc.incident_uid,
            inc.title,
            inc.severity,
            inc.risk_score,
            inc.status,
            inc.category,
            inc.source_ip or "-",
            inc.affected_user or "-",
            "Yes" if inc.is_simulated else "No",
            inc.created_at.isoformat(),
            inc.resolved_at.isoformat() if inc.resolved_at else "-",
            inc.remediation_actions or "-",
        ])

    return output.getvalue().encode("utf-8")


def generate_pdf_report(
    db: Session,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
) -> bytes:
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, title="SentinelX Security Audit Report")
    styles = getSampleStyleSheet()
    elements = []

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    period_str = (
        f"{start_date.strftime('%Y-%m-%d %H:%M UTC') if start_date else 'Beginning'} "
        f"to {end_date.strftime('%Y-%m-%d %H:%M UTC') if end_date else 'Present'}"
    )

    elements.append(Paragraph("SENTINELX SIEM — SECURITY AUDIT REPORT", styles["Title"]))
    elements.append(Spacer(1, 6))
    elements.append(Paragraph(f"<b>Generated At:</b> {generated_at}", styles["Normal"]))
    elements.append(Paragraph(f"<b>Reporting Period:</b> {period_str}", styles["Normal"]))
    elements.append(Spacer(1, 14))

    ev_q = db.query(SecurityEvent)
    al_q = db.query(Alert)
    inc_q = db.query(Incident)
    if start_date:
        ev_q = ev_q.filter(SecurityEvent.timestamp >= start_date)
        al_q = al_q.filter(Alert.created_at >= start_date)
        inc_q = inc_q.filter(Incident.created_at >= start_date)
    if end_date:
        ev_q = ev_q.filter(SecurityEvent.timestamp <= end_date)
        al_q = al_q.filter(Alert.created_at <= end_date)
        inc_q = inc_q.filter(Incident.created_at <= end_date)

    total_events = ev_q.count()
    total_alerts = al_q.count()
    total_incidents = inc_q.count()
    resolved_incidents = inc_q.filter(Incident.status == "Resolved").count()
    critical_alerts = al_q.filter(Alert.severity == "critical").count()

    summary_data = [
        ["Metric", "Value"],
        ["Total Security Events", str(total_events)],
        ["Total Alerts Generated", str(total_alerts)],
        ["Critical Severity Alerts", str(critical_alerts)],
        ["Total Incidents", str(total_incidents)],
        ["Resolved Incidents", str(resolved_incidents)],
    ]
    summary_table = Table(summary_data, colWidths=[260, 180])
    summary_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#94a3b8")),
            ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f8fafc")),
            ("PADDING", (0, 0), (-1, -1), 6),
        ])
    )
    elements.append(Paragraph("Executive Summary", styles["Heading2"]))
    elements.append(summary_table)
    elements.append(Spacer(1, 16))

    # Top Suspicious IPs
    top_ips = (
        ev_q.with_entities(SecurityEvent.source_ip, func.count(SecurityEvent.id).label("cnt"), func.max(SecurityEvent.risk_score))
        .filter(SecurityEvent.source_ip.isnot(None), SecurityEvent.risk_score >= 40)
        .group_by(SecurityEvent.source_ip)
        .order_by(func.count(SecurityEvent.id).desc())
        .limit(8)
        .all()
    )
    elements.append(Paragraph("Top Suspicious Source IPs", styles["Heading2"]))
    ip_rows = [["Source IP", "Suspicious Events", "Peak Risk Score"]]
    for ip, cnt, max_score in top_ips:
        ip_rows.append([ip or "-", str(cnt), str(max_score or 0)])
    if len(ip_rows) == 1:
        ip_rows.append(["No suspicious IPs in selected period", "-", "-"])
    ip_table = Table(ip_rows, colWidths=[180, 130, 130])
    ip_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("PADDING", (0, 0), (-1, -1), 5),
        ])
    )
    elements.append(ip_table)
    elements.append(Spacer(1, 16))

    # Recent Incidents
    elements.append(Paragraph("Recent Security Incidents", styles["Heading2"]))
    inc_rows = [["UID", "Title", "Severity", "Score", "Status", "Source IP"]]
    for inc in inc_q.order_by(Incident.created_at.desc()).limit(15).all():
        inc_rows.append([
            inc.incident_uid,
            (inc.title[:34] + "...") if len(inc.title) > 37 else inc.title,
            inc.severity.upper(),
            str(inc.risk_score),
            inc.status,
            inc.source_ip or "-",
        ])
    if len(inc_rows) == 1:
        inc_rows.append(["-", "No incidents recorded", "-", "-", "-", "-"])
    inc_table = Table(inc_rows, colWidths=[72, 168, 65, 45, 78, 88])
    inc_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("PADDING", (0, 0), (-1, -1), 4),
        ])
    )
    elements.append(inc_table)

    doc.build(elements)
    return buffer.getvalue()
