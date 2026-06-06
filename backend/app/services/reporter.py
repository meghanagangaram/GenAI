from datetime import datetime
from .explainer import THREAT_INTEL, SEVERITY_ORDER


def _esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


THREAT_SEVERITY_RECS = {
    "critical": {
        "block_ip": "Block the source IP(s) at the perimeter firewall immediately",
        "isolate": "Isolate affected systems from the network pending forensic analysis",
        "investigate": "Investigate critical alerts for signs of successful compromise",
        "rotate_creds": "Rotate ALL credentials on affected systems (passwords, API keys, certificates)",
        "forensics": "Preserve forensic evidence (memory dump, disk image, logs) before remediation",
    },
    "high": {
        "block_ip": "Block identified malicious IPs at the firewall or WAF",
        "rate_limit": "Implement rate limiting and account lockout policies on authentication endpoints",
        "scan": "Run full vulnerability scan on exposed services",
        "review_logs": "Review application and system logs for related activity from the same timeframe",
        "update": "Apply security patches for any identified vulnerable software versions",
    },
    "medium": {
        "monitor": "Increase monitoring and logging verbosity for affected services",
        "harden": "Harden service configurations and disable unnecessary features",
        "geo_block": "Consider geo-blocking traffic from unexpected regions",
        "waf": "Review and tighten WAF rules to block scanning / enumeration patterns",
        "audit": "Audit access controls and review user permissions",
    },
    "low": {
        "baseline": "Establish baseline behavior metrics for anomaly detection tuning",
        "log_retention": "Ensure adequate log retention and centralized logging is configured",
        "review": "Periodically review firewall and security group rules",
    },
}


LONG_TERM_RECS = {
    "block_ip": {"label": "IP Reputation Blocking", "desc": "Maintain an automated blocklist of known-bad IPs using threat intelligence feeds (AlienVault OTX, AbuseIPDB, MISP)"},
    "ids_ips": {"label": "IDS / IPS Deployment", "desc": "Deploy intrusion detection/prevention system (e.g., Suricata, Snort, Zeek) to detect threats in real time"},
    "siem": {"label": "SIEM Implementation", "desc": "Implement a Security Information and Event Management solution (e.g., Wazuh, Splunk, ELK) for centralized log analysis"},
    "mfa": {"label": "Multi-Factor Authentication", "desc": "Enforce MFA on all external-facing services, VPNs, and administrative interfaces"},
    "patching": {"label": "Patch Management Program", "desc": "Establish a formal patch management program with regular vulnerability scanning and SLAs for critical CVEs"},
    "zero_trust": {"label": "Zero Trust Architecture", "desc": "Adopt Zero Trust principles: verify every request, least-privilege access, micro-segmentation"},
    "bacp": {"label": "Backup & Recovery Plan", "desc": "Maintain encrypted off-site backups with tested restoration procedures for all critical systems"},
    "training": {"label": "Security Awareness Training", "desc": "Provide regular security training to staff covering phishing, password hygiene, and incident reporting"},
}


def _render_threat_recommendations(threat_summary: dict, severity_counts: dict) -> str:
    """Generate dynamic recommendations based on actual threats detected."""
    parts = []

    crit_count = severity_counts.get("critical", 0)
    high_count = severity_counts.get("high", 0)
    med_count = severity_counts.get("medium", 0)
    low_count = severity_counts.get("low", 0)

    if crit_count > 0:
        items = THREAT_SEVERITY_RECS["critical"]
        parts.append(f"""<div class="recommendations" style="border-left-color:#e94560;background:#fff5f5;">
<strong style="color:#e94560;">Critical - Immediate Action Required ({crit_count} alert{'s' if crit_count != 1 else ''})</strong>
<ul>{"".join(f'<li>{v}</li>' for v in items.values())}</ul>
</div>""")

    if high_count > 0:
        items = THREAT_SEVERITY_RECS["high"]
        parts.append(f"""<div class="recommendations" style="border-left-color:#ff6b35;background:#fff8f0;">
<strong style="color:#ff6b35;">High Priority ({high_count} alert{'s' if high_count != 1 else ''})</strong>
<ul>{"".join(f'<li>{v}</li>' for v in items.values())}</ul>
</div>""")

    if med_count > 0:
        items = THREAT_SEVERITY_RECS["medium"]
        parts.append(f"""<div class="recommendations" style="border-left-color:#ffd700;background:#fffff0;">
<strong style="color:#b8960f;">Medium Priority ({med_count} alert{'s' if med_count != 1 else ''})</strong>
<ul>{"".join(f'<li>{v}</li>' for v in items.values())}</ul>
</div>""")

    if low_count > 0:
        items = THREAT_SEVERITY_RECS["low"]
        parts.append(f"""<div class="recommendations" style="border-left-color:#4ecdc4;background:#f0fafa;">
<strong style="color:#4ecdc4;">Low Priority ({low_count} alert{'s' if low_count != 1 else ''})</strong>
<ul>{"".join(f'<li>{v}</li>' for v in items.values())}</ul>
</div>""")

    # Threat-specific recommendations from THREAT_INTEL
    intel_items = []
    for tt in sorted(threat_summary, key=lambda t: THREAT_INTEL.get(t, {}).get("severity", "medium") == "critical", reverse=True):
        info = THREAT_INTEL.get(tt)
        if info and info.get("recommendation"):
            intel_items.append(f"""<div class="recommendations" style="border-left-color:#1a1a2e;background:#f8f9fa;">
<strong>{_esc(tt).replace('_', ' ').title()}{' (' + info.get('mitre_id', '') + ')' if info.get('mitre_id') else ''}</strong>
<p style="margin-top:6px;color:#555;font-size:13px;">{_esc(info['recommendation'])}</p>
</div>""")

    if intel_items:
        parts.append(f"""<div class="recommendations" style="border-left-color:#1a1a2e;background:#f0f0ff;">
<strong>Threat-Specific Guidance ({len(intel_items)} type{'s' if len(intel_items) != 1 else ''})</strong>
{''.join(intel_items)}
</div>""")

    # Long-term improvements - pick relevant ones based on threat mix
    has_exploit = any(tt in ("exploitation", "malware") for tt in threat_summary)
    has_auth = any(tt in ("brute_force", "suspicious") for tt in threat_summary)
    has_scan = any(tt in ("scanning", "reconnaissance", "suspicious_ip") for tt in threat_summary)
    has_dos = any(tt in ("dos_ddos",) for tt in threat_summary)

    lt_keys = []
    if has_auth:
        lt_keys.extend(["mfa", "training"])
    if has_scan:
        lt_keys.extend(["ids_ips", "patching"])
    if has_exploit:
        lt_keys.extend(["bacp", "zero_trust", "patching"])
    if has_dos:
        lt_keys.extend(["siem"])
    lt_keys.extend(["block_ip", "siem", "training"])
    # Deduplicate while preserving order
    seen = set()
    lt_keys_dedup = [k for k in lt_keys if not (k in seen or seen.add(k))]

    lt_rows = "".join(
        f'<tr><td style="font-weight:600;white-space:nowrap;">{LONG_TERM_RECS[k]["label"]}</td><td style="color:#555;">{LONG_TERM_RECS[k]["desc"]}</td></tr>'
        for k in lt_keys_dedup[:8]
    )

    parts.append(f"""<div class="recommendations" style="border-left-color:#4ecdc4;background:#f0fafa;">
<strong style="color:#1a1a2e;">Long-term Security Improvements</strong>
<table style="margin-top:8px;"><tr><th style="background:#1a1a2e;">Measure</th><th style="background:#1a1a2e;">Description</th></tr>{lt_rows}</table>
</div>""")

    return "".join(parts)


def generate_report_html(log_filename: str, entries: list[dict], alerts: list[dict], stats: dict = None) -> str:
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    total_alerts = len(alerts)

    threat_summary = {}
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for a in alerts:
        t = a.get("threat_type", "unknown")
        threat_summary[t] = threat_summary.get(t, 0) + 1
        sev = THREAT_INTEL.get(t, {}).get("severity", "medium")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    severity_colors = {"critical": "#e94560", "high": "#ff6b35", "medium": "#ffd700", "low": "#4ecdc4", "info": "#95a5a6"}

    summary_rows = "".join(
        f"<tr><td>{_esc(k).replace('_', ' ').title()}</td><td>{v}</td></tr>"
        for k, v in sorted(threat_summary.items(), key=lambda x: -x[1])
    )

    alert_rows = "".join(
        f"""
        <tr>
            <td><span class="severity-{a.get('severity', 'medium')}">{_esc(a.get('threat_type', 'N/A')).replace('_', ' ').title()}</span></td>
            <td>{_esc(a.get('source_ip', 'N/A'))}</td>
            <td>{_esc(a.get('geo', {}).get('country', ''))}</td>
            <td>{round(a.get('confidence_score', 0) * 100)}%</td>
            <td>{_esc(a.get('explanation', 'N/A'))}</td>
            <td>{_esc(a.get('recommendation', 'N/A'))}</td>
        </tr>"""
        for a in alerts
    )

    per_entry_rows = ""
    for idx, p_entry in enumerate(entries):
        analysis = p_entry.get("_analysis", {})
        tt = analysis.get("threat_type", "unknown")
        conf = analysis.get("confidence", 0.5)
        verdict = analysis.get("verdict", "normal")
        detectors = analysis.get("matched_detectors", [])
        detector_badges = "".join(
            f'<span class="detector-badge">{_esc(d).replace("_", " ").title()}</span>'
            for d in detectors
        )
        raw = _esc(p_entry.get("raw", ""))
        msg = _esc(p_entry.get("message", ""))
        ts = _esc(p_entry.get("timestamp", ""))
        ip = _esc(p_entry.get("source_ip", ""))
        user = _esc(p_entry.get("user", ""))
        action = _esc(p_entry.get("action", ""))
        status = _esc(p_entry.get("status", ""))

        per_entry_rows += f"""
        <tr class="{'row-threat' if verdict == 'threat' else 'row-normal'}">
            <td class="num">{idx + 1}</td>
            <td class="mono">{ts}</td>
            <td class="mono">{ip}</td>
            <td>
                <div class="field"><span class="field-label">User:</span> {user}</div>
                <div class="field"><span class="field-label">Action:</span> {action}</div>
                <div class="field"><span class="field-label">Status:</span> {status}</div>
                <div class="field"><span class="field-label">Message:</span> <span class="mono">{msg}</span></div>
                <details class="raw-toggle">
                    <summary>View Full Raw Log Line</summary>
                    <pre class="raw-line">{raw}</pre>
                </details>
            </td>
            <td><span class="{'verdict-threat' if verdict == 'threat' else 'verdict-normal'}">{_esc(tt).replace('_', ' ').title()}</span></td>
            <td>{round(conf * 100)}%</td>
            <td><span class="{'verdict-threat' if verdict == 'threat' else 'verdict-normal'}">{_esc(verdict).title()}</span></td>
            <td>{detector_badges}</td>
        </tr>"""

    risk_score = min(100, sum(SEVERITY_ORDER.get(THREAT_INTEL.get(a.get("threat_type", ""), {}).get("severity", "medium"), 2) * 25 for a in alerts))
    risk_color = "#e94560" if risk_score > 66 else "#ffd700" if risk_score > 33 else "#4ecdc4"

    ip_list = list(set(a.get("source_ip", "") for a in alerts if a.get("source_ip")))
    total_normal = sum(1 for e in entries if e.get("_analysis", {}).get("verdict", "normal") == "normal")
    total_threats_in_entries = sum(1 for e in entries if e.get("_analysis", {}).get("verdict", "normal") == "threat")
    total_matched_detectors = sum(len(e.get("_analysis", {}).get("matched_detectors", [])) for e in entries)

    # ----- Dynamic content derived from log data -----
    top_threats = sorted(threat_summary.items(), key=lambda x: -x[1])[:3]
    threat_names_formatted = ", ".join(f"{_esc(t).replace('_', ' ').title()} ({c})" for t, c in top_threats)

    has_exploit = any(t in ("exploitation", "malware") for t in threat_summary)
    has_brute = "brute_force" in threat_summary
    has_scan = any(t in ("scanning", "reconnaissance", "suspicious_ip") for t in threat_summary)
    has_dos = "dos_ddos" in threat_summary

    if risk_score > 66:
        risk_label_text = "CRITICAL - Immediate Action Required"
        report_type = "Critical Security Incident Report"
        exec_conclusion = "This represents a severe security threat requiring immediate investigation and remediation. Active exploitation or malware indicators suggest the environment may already be compromised."
    elif risk_score > 33:
        risk_label_text = "ELEVATED - Investigation Recommended"
        report_type = "Security Analysis Report"
        exec_conclusion = "While active exploitation was not confirmed, the elevated risk score indicates a significant reconnaissance or brute-force campaign in progress that warrants thorough investigation."
    else:
        risk_label_text = "LOW - Routine Monitoring"
        report_type = "Informational Security Report"
        exec_conclusion = "No immediate threat indicators were detected. Continue routine monitoring and maintain current security posture."

    # Build a dynamic narrative for the exec summary
    threat_narrative_parts = []
    if has_exploit:
        threat_narrative_parts.append("active exploitation or malware activity was detected, indicating a likely compromise in progress")
    if has_brute:
        threat_narrative_parts.append("automated brute-force attacks against authentication services were observed")
    if has_scan:
        threat_narrative_parts.append("reconnaissance and scanning activity was detected, suggesting pre-attack preparation")
    if has_dos:
        threat_narrative_parts.append("denial-of-service activity was identified, potentially impacting service availability")
    if not threat_narrative_parts and total_alerts > 0:
        threat_narrative_parts.append(f"{total_alerts} security alert(s) were triggered by the analysis engine")
    elif not threat_narrative_parts:
        threat_narrative_parts.append("no security threats were identified in the analyzed log data")

    threat_narrative = "; ".join(threat_narrative_parts) + "."

    total_unique_ips_total = len(set(e.get("source_ip", "") for e in entries if e.get("source_ip")))

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>{report_type} - {_esc(log_filename)}</title>
<style>
    * {{ margin: 0; padding: 0; box-sizing: border-box; }}
    body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 0; padding: 40px; color: #2c3e50; background: #f8f9fa; }}
    .container {{ max-width: 1200px; margin: 0 auto; background: white; border-radius: 12px; box-shadow: 0 4px 24px rgba(0,0,0,0.1); overflow: hidden; }}
    .header {{ background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%); color: white; padding: 40px; }}
    .header h1 {{ font-size: 28px; margin-bottom: 8px; }}
    .header .subtitle {{ color: #e94560; font-size: 14px; text-transform: uppercase; letter-spacing: 2px; }}
    .header .meta {{ margin-top: 16px; font-size: 13px; color: #a0a0b0; }}
    .risk-meter {{ background: #1a1a2e; padding: 30px 40px; text-align: center; border-bottom: 1px solid #eee; }}
    .risk-score {{ font-size: 64px; font-weight: 800; color: {risk_color}; }}
    .risk-label {{ font-size: 14px; text-transform: uppercase; letter-spacing: 3px; color: #666; margin-top: 4px; }}
    .stats-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; padding: 30px 40px; background: #f8f9fa; }}
    .stat-card {{ background: white; padding: 20px; border-radius: 8px; text-align: center; box-shadow: 0 2px 8px rgba(0,0,0,0.05); }}
    .stat-card .num {{ font-size: 32px; font-weight: 700; color: #1a1a2e; }}
    .stat-card .label {{ font-size: 12px; color: #666; text-transform: uppercase; letter-spacing: 1px; margin-top: 4px; }}
    .section {{ padding: 30px 40px; }}
    .section h2 {{ font-size: 18px; color: #1a1a2e; margin-bottom: 16px; padding-bottom: 8px; border-bottom: 2px solid #e94560; }}
    table {{ width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 13px; }}
    th, td {{ border: 1px solid #e0e0e0; padding: 10px 12px; text-align: left; vertical-align: top; }}
    th {{ background: #1a1a2e; color: white; font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: 1px; }}
    tr:nth-child(even) {{ background: #f8f9fa; }}
    .row-threat {{ background: #fff5f5 !important; }}
    .row-normal {{  }}
    .num {{ text-align: center; font-weight: 600; color: #555; }}
    .mono {{ font-family: 'Consolas', 'Courier New', monospace; font-size: 12px; }}
    .field {{ margin: 2px 0; font-size: 12px; line-height: 1.5; }}
    .field-label {{ color: #888; font-weight: 600; }}
    .raw-toggle {{ margin-top: 4px; }}
    .raw-toggle summary {{ cursor: pointer; color: #e94560; font-size: 11px; }}
    .raw-line {{ background: #f0f0f0; padding: 8px; border-radius: 4px; font-family: 'Consolas', 'Courier New', monospace; font-size: 11px; white-space: pre-wrap; word-break: break-all; max-height: 100px; overflow-y: auto; margin-top: 4px; }}
    .severity-critical {{ color: #e94560; font-weight: 700; }}
    .severity-high {{ color: #ff6b35; font-weight: 600; }}
    .severity-medium {{ color: #d4a017; }}
    .severity-low {{ color: #4ecdc4; }}
    .recommendations {{ background: #fff8f0; border-left: 4px solid #ff6b35; padding: 16px 20px; margin: 16px 0; border-radius: 0 8px 8px 0; }}
    .recommendations ul {{ margin-left: 20px; margin-top: 8px; }}
    .recommendations li {{ margin: 6px 0; line-height: 1.5; }}
    .footer {{ padding: 20px 40px; background: #1a1a2e; color: #666; font-size: 11px; text-align: center; }}
    .tag {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; }}
    .verdict-threat {{ color: #e94560; font-weight: 600; }}
    .verdict-normal {{ color: #4ecdc4; font-weight: 500; }}
    .detector-badge {{ display:inline-block; padding:1px 6px; margin:1px; border-radius:3px; font-size:10px; background:#2a2a4a; color:#a0a0c0; }}
    .tag-critical {{ background: #ffe0e0; color: #e94560; }}
    .tag-high {{ background: #ffe8d6; color: #ff6b35; }}
    .tag-medium {{ background: #fff8d6; color: #b8960f; }}
    .top-threats {{ display: flex; gap: 12px; flex-wrap: wrap; margin: 12px 0; }}
    .threat-badge {{ padding: 8px 16px; border-radius: 20px; font-size: 12px; font-weight: 600; }}
</style>
</head>
<body>
<div class="container">
    <div class="header">
        <div class="subtitle">{report_type}</div>
        <h1>Security Analysis: {_esc(log_filename)}</h1>
        <div class="meta">
            Generated: {now} | Total Log Entries: {len(entries)} | Source IPs: {len(ip_list)} | File: {_esc(log_filename)}
        </div>
    </div>

    <div class="risk-meter">
        <div class="risk-score">{risk_score}</div>
        <div class="risk-label">{risk_label_text}</div>
    </div>

    <div class="stats-grid">
        <div class="stat-card"><div class="num">{total_alerts}</div><div class="label">Total Alerts</div></div>
        <div class="stat-card"><div class="num">{severity_counts.get('critical', 0)}</div><div class="label">Critical</div></div>
        <div class="stat-card"><div class="num">{severity_counts.get('high', 0)}</div><div class="label">High</div></div>
        <div class="stat-card"><div class="num">{len(ip_list)}</div><div class="label">Unique IPs</div></div>
    </div>

    <div class="stats-grid" style="grid-template-columns:repeat(4,1fr);">
        <div class="stat-card"><div class="num">{len(entries)}</div><div class="label">Log Entries</div></div>
        <div class="stat-card"><div class="num">{total_threats_in_entries}</div><div class="label">Flagged Entries</div></div>
        <div class="stat-card"><div class="num">{total_normal}</div><div class="label">Normal Entries</div></div>
        <div class="stat-card"><div class="num">{total_matched_detectors}</div><div class="label">Detector Matches</div></div>
    </div>

    <div class="section">
        <h2>Executive Summary</h2>
        <p style="line-height:1.8; color:#555;">
            Analysis of <strong>{_esc(log_filename)}</strong> identified <strong>{total_alerts}</strong> security alerts across <strong>{len(ip_list)}</strong> unique source IPs from <strong>{len(entries)}</strong> total log entries (<strong>{total_unique_ips_total}</strong> unique IPs overall). The overall risk score is <strong>{risk_score}/100</strong>, indicating a <strong>{'Critical' if risk_score > 66 else 'Elevated' if risk_score > 33 else 'Low'}</strong> risk posture.
        </p>
        <p style="line-height:1.8; color:#555; margin-top:10px;">
            <strong>Key Finding:</strong> {threat_narrative} {severity_counts.get('critical', 0)} critical and {severity_counts.get('high', 0)} high-severity alerts were generated, primarily involving <strong>{threat_names_formatted if threat_names_formatted else "none"}</strong>.
        </p>
        <p style="line-height:1.8; color:#555; margin-top:10px;">
            <strong>Assessment:</strong> {exec_conclusion}
        </p>

    <div class="section">
        <h2>Threat Breakdown</h2>
        <p style="font-size:13px;color:#666;margin-bottom:8px;">Distribution of {total_alerts} alert(s) across {len(threat_summary)} threat type(s):</p>
        <table>
            <tr><th>Threat Type</th><th>Count</th><th>Severity</th><th>MITRE ID</th><th>Tactic</th></tr>
            {''.join(f'<tr><td><span class="severity-{THREAT_INTEL.get(t, {}).get("severity", "medium")}">{_esc(t).replace("_", " ").title()}</span></td><td>{c}</td><td><span class="tag-{THREAT_INTEL.get(t, {}).get("severity", "medium")}">{THREAT_INTEL.get(t, {}).get("severity", "medium").title()}</span></td><td><code>{THREAT_INTEL.get(t, {}).get("mitre_id", "N/A")}</code></td><td>{THREAT_INTEL.get(t, {}).get("tactic", "N/A")}</td></tr>' for t, c in sorted(threat_summary.items(), key=lambda x: -x[1])) if threat_summary else '<tr><td colspan="5" style="text-align:center;color:#999;">No threats detected</td></tr>'}
        </table>
        <div class="top-threats">
            {''.join(f'<span class="threat-badge" style="background:{severity_colors.get(THREAT_INTEL.get(t, {}).get("severity", "medium"), "#95a5a6")}20;color:{severity_colors.get(THREAT_INTEL.get(t, {}).get("severity", "medium"), "#95a5a6")}">{_esc(t).replace("_", " ").title()} ({c})</span>' for t, c in sorted(threat_summary.items(), key=lambda x: -x[1])[:6])}
        </div>
    </div>

    <div class="section">
        <h2>MITRE ATT&CK Mapping</h2>
        <p style="font-size:13px;color:#666;margin-bottom:8px;">Techniques identified from the <strong>{len(threat_summary)}</strong> threat type(s) mapped to the MITRE ATT&CK framework:</p>
        <table>
            <tr><th>Technique ID</th><th>Name</th><th>Tactic</th><th>Associated Threat</th></tr>
            {''.join(f'<tr><td><code>{THREAT_INTEL.get(t, {}).get("mitre_id", "")}</code></td><td>{THREAT_INTEL.get(t, {}).get("mitre_name", "")}</td><td>{THREAT_INTEL.get(t, {}).get("tactic", "")}</td><td>{_esc(t).replace("_", " ").title()}</td></tr>' for t in threat_summary if THREAT_INTEL.get(t, {}).get("mitre_id")) or '<tr><td colspan="4" style="text-align:center;color:#999;">No MITRE mappings available</td></tr>'}
        </table>
    </div>

    <div class="section">
        <h2>Detailed Alert List</h2>
        <p style="font-size:13px;color:#666;margin-bottom:8px;">All {total_alerts} generated alert(s) with explanations and remediation steps:</p>
        <table>
            <tr>
                <th>Threat Type</th>
                <th>Source IP</th>
                <th>Origin</th>
                <th>Confidence</th>
                <th>Explanation</th>
                <th>Recommendation</th>
            </tr>
            {alert_rows if alert_rows else '<tr><td colspan="6" style="text-align:center;color:#999;">No alerts generated</td></tr>'}
        </table>
    </div>

    <div class="section">
        <h2>Per-Entry Analysis</h2>
        <p style="font-size:13px;color:#666;margin-bottom:12px;">Every parsed log entry classified by ML model. <strong>{total_threats_in_entries}</strong> of <strong>{len(entries)}</strong> entries flagged as threats ({total_normal} normal). <strong>{total_matched_detectors}</strong> total detector rule matches across all entries.</p>
        <table>
            <tr>
                <th>#</th>
                <th>Timestamp</th>
                <th>Source IP</th>
                <th>Parsed Fields &amp; Full Raw Log</th>
                <th>Threat Type</th>
                <th>Conf.</th>
                <th>Verdict</th>
                <th>Detectors</th>
            </tr>
            {per_entry_rows}
        </table>
    </div>

    <div class="section">
        <h2>Comprehensive Security Recommendations</h2>
        <p style="font-size:13px;color:#666;margin-bottom:12px;">Recommendations tailored to the <strong>{len(threat_summary)}</strong> threat type(s) detected: <strong>{threat_names_formatted if threat_names_formatted else "none"}</strong>. Actions are prioritized by severity.</p>
        {_render_threat_recommendations(threat_summary, severity_counts)}
    </div>

    <div class="footer">
        <p>AI Cybersecurity Log Analyzer v1.0 | Report for {_esc(log_filename)} | Generated {now}</p>
        <p style="margin-top:4px;">{total_alerts} alert(s) from {len(threat_summary)} threat type(s) | Risk Score: {risk_score}/100 | {severity_counts.get('critical', 0)} critical, {severity_counts.get('high', 0)} high, {severity_counts.get('medium', 0)} medium, {severity_counts.get('low', 0)} low</p>
        <p style="margin-top:4px;">This report is automatically generated and should be reviewed by a qualified security professional.</p>
    </div>
</div>
</body>
</html>"""
    return html
