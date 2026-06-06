from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from sqlalchemy import func
from datetime import datetime, timedelta
from ..database import get_db
from ..models import User, LogEntry, ThreatAlert
from ..schemas import ThreatAlertOut, AnalyzeResponse, StatsResponse
from ..services.detector import detect_brute_force, detect_suspicious_ip, detect_port_scan, detect_ddos, detect_malware
from ..services.classifier import classify_entries, classify_entries_detailed
from ..services.explainer import generate_explanation, get_threat_severity
from ..services.reporter import generate_report_html
from ..services.geoip import enrich_alerts_with_geo
from .auth import get_current_user, get_current_user_optional
from fastapi.responses import HTMLResponse

router = APIRouter(prefix="/analysis", tags=["Analysis"])


@router.post("/analyze/{log_id}", response_model=AnalyzeResponse)
async def analyze_log(
    log_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    entry = db.query(LogEntry).filter(LogEntry.id == log_id, LogEntry.user_id == user.id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Log not found")

    parsed = entry.parsed_data if isinstance(entry.parsed_data, list) else []

    brute_alerts = detect_brute_force(parsed)
    ip_alerts = detect_suspicious_ip(parsed)
    scan_alerts = detect_port_scan(parsed)
    ddos_alerts = detect_ddos(parsed)
    malware_alerts = detect_malware(parsed)
    ml_alerts = classify_entries(parsed)

    all_raw = brute_alerts + ip_alerts + scan_alerts + ddos_alerts + malware_alerts + ml_alerts
    deduped = {}
    for a in all_raw:
        key = (a.get("source_ip", ""), a.get("threat_type", ""))
        if key not in deduped:
            deduped[key] = a

    # Enrich each entry with per-entry analysis
    ml_details = classify_entries_detailed(parsed)
    enriched = []
    for i, p_entry in enumerate(parsed):
        ml = ml_details[i] if i < len(ml_details) else {"threat_type": "normal", "confidence": 0.5, "verdict": "normal"}
        detectors = _get_matched_detectors(p_entry)
        new_entry = dict(p_entry)
        new_entry["_analysis"] = {
            "threat_type": ml["threat_type"] if ml["verdict"] == "threat" else (detectors[0] if detectors else "normal"),
            "confidence": ml["confidence"],
            "verdict": "threat" if (ml["verdict"] == "threat" or len(detectors) > 0) else ml["verdict"],
            "matched_detectors": detectors,
        }
        enriched.append(new_entry)
    entry.parsed_data = enriched

    threats_found = []
    for a in deduped.values():
        explanation, recommendation = generate_explanation(
            a.get("threat_type", "suspicious"),
            a.get("log_line", ""),
            a.get("source_ip", ""),
            a.get("details"),
        )
        severity = get_threat_severity(a.get("threat_type", "suspicious"))
        a.setdefault("details", {})
        alert = ThreatAlert(
            log_entry_id=log_id,
            source_ip=a.get("source_ip", ""),
            threat_type=a.get("threat_type", "suspicious"),
            confidence_score=a.get("confidence_score", 0.5),
            severity=severity,
            log_line=a.get("log_line", ""),
            explanation=explanation,
            recommendation=recommendation,
            details=a.get("details", {}),
            timestamp=a.get("timestamp", ""),
        )
        db.add(alert)
        threats_found.append(a.get("threat_type", "unknown"))

    db.commit()
    return AnalyzeResponse(
        total_entries=len(parsed),
        alerts_created=len(deduped),
        threats_found=list(set(threats_found)),
    )


@router.get("/alerts", response_model=list[ThreatAlertOut])
async def list_alerts(
    search: str = Query("", description="Filter by threat_type, source_ip, or severity"),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    log_ids = [l.id for l in db.query(LogEntry.id).filter(LogEntry.user_id == user.id).all()]
    if not log_ids:
        return []

    query = db.query(ThreatAlert).filter(ThreatAlert.log_entry_id.in_(log_ids))
    if search:
        like = f"%{search}%"
        query = query.filter(
            ThreatAlert.threat_type.ilike(like) |
            ThreatAlert.source_ip.ilike(like) |
            ThreatAlert.severity.ilike(like)
        )
    alerts = query.order_by(ThreatAlert.created_at.desc()).all()
    alert_list = [vars(a) for a in alerts]
    enriched = await enrich_alerts_with_geo(
        [{"source_ip": a.source_ip} for a in alerts]
    )
    result = []
    for alert, geo in zip(alerts, enriched):
        alert_dict = {
            "id": alert.id,
            "log_entry_id": alert.log_entry_id,
            "source_ip": alert.source_ip,
            "threat_type": alert.threat_type,
            "confidence_score": alert.confidence_score,
            "severity": alert.severity,
            "log_line": alert.log_line,
            "explanation": alert.explanation,
            "recommendation": alert.recommendation,
            "details": alert.details or {},
            "geo": geo.get("geo", {}) if isinstance(geo, dict) else {},
            "timestamp": alert.timestamp,
            "created_at": alert.created_at,
        }
        result.append(alert_dict)
    return result


@router.get("/alerts/{alert_id}", response_model=ThreatAlertOut)
async def get_alert(
    alert_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    alert = db.query(ThreatAlert).filter(ThreatAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    log_entry = db.query(LogEntry).filter(LogEntry.id == alert.log_entry_id).first()
    if not log_entry or log_entry.user_id != user.id:
        raise HTTPException(status_code=403, detail="Access denied")
    enriched = await enrich_alerts_with_geo([{"source_ip": alert.source_ip}])
    alert_dict = {
        "id": alert.id,
        "log_entry_id": alert.log_entry_id,
        "source_ip": alert.source_ip,
        "threat_type": alert.threat_type,
        "confidence_score": alert.confidence_score,
        "severity": alert.severity,
        "log_line": alert.log_line,
        "explanation": alert.explanation,
        "recommendation": alert.recommendation,
        "details": alert.details or {},
        "geo": enriched[0].get("geo", {}) if enriched else {},
        "timestamp": alert.timestamp,
        "created_at": alert.created_at,
    }
    return alert_dict


def _get_matched_detectors(entry: dict) -> list[str]:
    matched = []
    msg = entry.get("message", "").lower()
    ip = entry.get("source_ip", "")
    action = entry.get("action", "")
    if action == "failed_login":
        matched.append("brute_force")
    if ip and not ip.startswith(("192.168.", "10.", "172.16.")) and action in ("failed_login", "http_request"):
        matched.append("suspicious_ip")
    if any(x in msg for x in ["nmap", "nikto", "sqlmap", "scan"]):
        matched.append("reconnaissance")
    c2_keywords = ["backdoor", "shell", "c2", "c&c", "malware", "payload", "webshell"]
    if any(kw in msg for kw in c2_keywords):
        matched.append("malware")
    return matched


@router.get("/detail/{log_id}")
async def get_analysis_detail(
    log_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    entry = db.query(LogEntry).filter(LogEntry.id == log_id, LogEntry.user_id == user.id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Log not found")
    parsed = entry.parsed_data if isinstance(entry.parsed_data, list) else []
    result_entries = []
    for idx, p_entry in enumerate(parsed):
        analysis = p_entry.get("_analysis", {})
        geo = {}
        ip = p_entry.get("source_ip", "")
        if ip:
            try:
                from ..services.geoip import enrich_alerts_with_geo
                enriched = await enrich_alerts_with_geo([{"source_ip": ip}])
                if enriched:
                    geo = enriched[0].get("geo", {}) or {}
            except Exception:
                pass
        result_entries.append({
            "entry_index": idx,
            "raw": p_entry.get("raw", ""),
            "timestamp": p_entry.get("timestamp", ""),
            "source_ip": ip,
            "message": p_entry.get("message", ""),
            "action": p_entry.get("action", ""),
            "threat_type": analysis.get("threat_type", "unknown"),
            "confidence": analysis.get("confidence", 0.5),
            "verdict": analysis.get("verdict", "normal"),
            "matched_detectors": analysis.get("matched_detectors", []),
            "geo": geo,
        })
    return {
        "log_id": log_id,
        "filename": entry.filename,
        "total_entries": len(result_entries),
        "entries": result_entries,
    }


@router.get("/stats", response_model=StatsResponse)
def get_stats(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    log_ids = [l.id for l in db.query(LogEntry.id).filter(LogEntry.user_id == user.id).all()]
    if not log_ids:
        return StatsResponse(
            total_logs=0, total_alerts=0, threat_breakdown={},
            severity_breakdown={}, unique_ips=0, alerts_today=0, risk_score=0,
        )

    alerts = db.query(ThreatAlert).filter(ThreatAlert.log_entry_id.in_(log_ids)).all()
    total_alerts = len(alerts)

    threat_breakdown = {}
    severity_breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    unique_ips = set()
    alerts_today = 0
    today = datetime.utcnow().date()

    for a in alerts:
        threat_breakdown[a.threat_type] = threat_breakdown.get(a.threat_type, 0) + 1
        severity_breakdown[a.severity] = severity_breakdown.get(a.severity, 0) + 1
        if a.source_ip:
            unique_ips.add(a.source_ip)
        if a.created_at and a.created_at.date() == today:
            alerts_today += 1

    severity_weight = {"critical": 40, "high": 25, "medium": 10, "low": 3, "info": 0}
    risk_score = min(100, sum(
        severity_weight.get(s, 0) * c for s, c in severity_breakdown.items()
    ))

    return StatsResponse(
        total_logs=len(log_ids),
        total_alerts=total_alerts,
        threat_breakdown=threat_breakdown,
        severity_breakdown=severity_breakdown,
        unique_ips=len(unique_ips),
        alerts_today=alerts_today,
        risk_score=risk_score,
    )


@router.get("/report/{log_id}")
def generate_report(
    log_id: str,
    user: User = Depends(get_current_user_optional),
    db: Session = Depends(get_db),
):
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    entry = db.query(LogEntry).filter(LogEntry.id == log_id, LogEntry.user_id == user.id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Log not found")
    parsed = entry.parsed_data if isinstance(entry.parsed_data, list) else []
    alerts = db.query(ThreatAlert).filter(ThreatAlert.log_entry_id == log_id).all()
    alert_dicts = [
        {
            "threat_type": a.threat_type,
            "source_ip": a.source_ip,
            "confidence_score": a.confidence_score,
            "severity": a.severity,
            "explanation": a.explanation,
            "recommendation": a.recommendation,
        }
        for a in alerts
    ]
    html = generate_report_html(entry.filename, parsed, alert_dicts)
    return HTMLResponse(content=html, status_code=200)
