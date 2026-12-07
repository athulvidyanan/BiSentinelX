from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import get_current_user
from app.models.models import Alert, Incident, IncidentStatus, SecurityEvent, User
from app.schemas.schemas import AnalyticsSeriesResponse, DashboardSummaryResponse

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard & Analytics"])


@router.get("/summary", response_model=DashboardSummaryResponse)
def get_dashboard_summary(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    total_events = db.query(SecurityEvent).count()
    total_incidents = db.query(Incident).count()
    resolved_incidents = db.query(Incident).filter(Incident.status == IncidentStatus.RESOLVED.value).count()
    active_incidents = total_incidents - resolved_incidents
    critical_alerts = db.query(Alert).filter(Alert.severity == "critical", Alert.status != IncidentStatus.RESOLVED.value).count()
    high_risk_activities = db.query(SecurityEvent).filter(SecurityEvent.risk_score >= 70).count()
    failed_logins = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.category == "authentication", SecurityEvent.outcome.in_(["failure", "blocked"]))
        .count()
    )
    suspicious_ips = (
        db.query(func.count(func.distinct(SecurityEvent.source_ip)))
        .filter(SecurityEvent.source_ip.isnot(None), SecurityEvent.risk_score >= 40)
        .scalar()
        or 0
    )
    db_violations = (
        db.query(SecurityEvent)
        .filter(
            SecurityEvent.category == "database",
            (SecurityEvent.risk_score >= 70) | (SecurityEvent.outcome.in_(["failure", "blocked"])),
        )
        .count()
    )
    simulated_events = db.query(SecurityEvent).filter(SecurityEvent.is_simulated.is_(True)).count()
    avg_score = db.query(func.avg(SecurityEvent.risk_score)).scalar() or 0.0

    return DashboardSummaryResponse(
        total_security_events=total_events,
        total_incidents=total_incidents,
        active_incidents=active_incidents,
        critical_alerts=critical_alerts,
        high_risk_activities=high_risk_activities,
        failed_login_attempts=failed_logins,
        suspicious_ip_count=int(suspicious_ips),
        database_access_violations=db_violations,
        resolved_incidents=resolved_incidents,
        simulated_events=simulated_events,
        mean_risk_score=round(float(avg_score), 1),
    )


@router.get("/analytics", response_model=AnalyticsSeriesResponse)
def get_dashboard_analytics(
    hours: int = Query(default=24, ge=1, le=720),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=hours)

    events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.timestamp >= cutoff)
        .order_by(SecurityEvent.timestamp.asc())
        .all()
    )
    all_incidents = db.query(Incident).order_by(Incident.created_at.asc()).all()

    # 1. Security event timeline (bucketed by hour)
    timeline_buckets = defaultdict(lambda: {"total": 0, "high_risk": 0, "critical": 0})
    for ev in events:
        bucket = ev.timestamp.astimezone(timezone.utc).strftime("%m-%d %H:00")
        timeline_buckets[bucket]["total"] += 1
        if ev.risk_score >= 70:
            timeline_buckets[bucket]["high_risk"] += 1
        if ev.risk_score >= 90:
            timeline_buckets[bucket]["critical"] += 1
    event_timeline = [
        {"time": k, "total": v["total"], "high_risk": v["high_risk"], "critical": v["critical"]}
        for k, v in sorted(timeline_buckets.items())
    ]

    # 2. Threat severity distribution
    sev_counts = Counter((ev.risk_level or "Low") for ev in events)
    severity_distribution = [
        {"name": level, "value": sev_counts.get(level, 0)}
        for level in ["Critical", "High", "Medium", "Low"]
    ]

    # 3. Attack / Event category distribution
    cat_counts = Counter(ev.category for ev in events)
    category_distribution = [
        {"category": cat, "count": cnt}
        for cat, cnt in cat_counts.most_common()
    ]

    # 4. Login success/failure comparison
    auth_buckets = defaultdict(lambda: {"success": 0, "failure": 0})
    for ev in events:
        if ev.category == "authentication":
            bucket = ev.timestamp.astimezone(timezone.utc).strftime("%m-%d %H:00")
            if ev.outcome == "success":
                auth_buckets[bucket]["success"] += 1
            elif ev.outcome in {"failure", "blocked"}:
                auth_buckets[bucket]["failure"] += 1
    login_comparison = [
        {"time": k, "success": v["success"], "failure": v["failure"]}
        for k, v in sorted(auth_buckets.items())
    ]

    # 5. Top suspicious IP addresses
    ip_stats = defaultdict(lambda: {"events": 0, "max_risk": 0, "alerts": 0})
    for ev in events:
        if ev.source_ip and ev.risk_score >= 40:
            ip_stats[ev.source_ip]["events"] += 1
            ip_stats[ev.source_ip]["max_risk"] = max(ip_stats[ev.source_ip]["max_risk"], ev.risk_score)
            if ev.matched_rules:
                ip_stats[ev.source_ip]["alerts"] += len(ev.matched_rules)
    top_suspicious_ips = [
        {"ip": ip, "events": d["events"], "max_risk": d["max_risk"], "alerts": d["alerts"]}
        for ip, d in sorted(ip_stats.items(), key=lambda x: (x[1]["max_risk"], x[1]["events"]), reverse=True)[:8]
    ]

    # 6. Most targeted user accounts
    user_stats = defaultdict(lambda: {"events": 0, "failed": 0, "max_risk": 0})
    for ev in events:
        if ev.username:
            user_stats[ev.username]["events"] += 1
            if ev.outcome in {"failure", "blocked"} or ev.risk_score >= 70:
                user_stats[ev.username]["failed"] += 1
            user_stats[ev.username]["max_risk"] = max(user_stats[ev.username]["max_risk"], ev.risk_score)
    targeted_users = [
        {"username": u, "events": d["events"], "risk_events": d["failed"], "max_risk": d["max_risk"]}
        for u, d in sorted(user_stats.items(), key=lambda x: (x[1]["failed"], x[1]["max_risk"]), reverse=True)[:8]
    ]

    # 7. Incident resolution trends
    inc_buckets = defaultdict(lambda: {"opened": 0, "resolved": 0})
    resolution_minutes = []
    for inc in all_incidents:
        day = inc.created_at.astimezone(timezone.utc).strftime("%Y-%m-%d")
        inc_buckets[day]["opened"] += 1
        if inc.resolved_at:
            rday = inc.resolved_at.astimezone(timezone.utc).strftime("%Y-%m-%d")
            inc_buckets[rday]["resolved"] += 1
            created_aware = inc.created_at if inc.created_at.tzinfo else inc.created_at.replace(tzinfo=timezone.utc)
            resolved_aware = inc.resolved_at if inc.resolved_at.tzinfo else inc.resolved_at.replace(tzinfo=timezone.utc)
            delta_m = max(0.1, (resolved_aware - created_aware).total_seconds() / 60.0)
            resolution_minutes.append(delta_m)
    incident_resolution_trends = [
        {"date": d, "opened": v["opened"], "resolved": v["resolved"]}
        for d, v in sorted(inc_buckets.items())
    ]

    # 8. Database activity analysis
    db_buckets = defaultdict(lambda: {"queries": 0, "violations": 0, "mb_transferred": 0.0})
    for ev in events:
        if ev.category == "database" or ev.table_name or ev.database_name:
            tbl = ev.table_name or ev.database_name or "general_db"
            db_buckets[tbl]["queries"] += 1
            if ev.risk_score >= 70 or ev.outcome in {"failure", "blocked"}:
                db_buckets[tbl]["violations"] += 1
            db_buckets[tbl]["mb_transferred"] += round((ev.bytes_transferred or 0) / (1024 * 1024), 2)
    database_activity = [
        {
            "target": k,
            "queries": v["queries"],
            "violations": v["violations"],
            "mb_transferred": round(v["mb_transferred"], 2),
        }
        for k, v in sorted(db_buckets.items(), key=lambda x: (x[1]["violations"], x[1]["queries"]), reverse=True)[:8]
    ]

    resolution_time_stats = {
        "resolved_count": len(resolution_minutes),
        "avg_minutes": round(sum(resolution_minutes) / len(resolution_minutes), 1) if resolution_minutes else 0.0,
        "min_minutes": round(min(resolution_minutes), 1) if resolution_minutes else 0.0,
        "max_minutes": round(max(resolution_minutes), 1) if resolution_minutes else 0.0,
    }

    return AnalyticsSeriesResponse(
        event_timeline=event_timeline,
        severity_distribution=severity_distribution,
        category_distribution=category_distribution,
        login_comparison=login_comparison,
        top_suspicious_ips=top_suspicious_ips,
        targeted_users=targeted_users,
        incident_resolution_trends=incident_resolution_trends,
        database_activity=database_activity,
        resolution_time_stats=resolution_time_stats,
    )
