from collections import defaultdict, Counter
from datetime import datetime


def detect_brute_force(entries: list[dict], max_attempts: int = 5, window_seconds: int = 60) -> list[dict]:
    alerts = []
    ip_failures = defaultdict(list)

    for entry in entries:
        if entry.get("action") == "failed_login":
            ip = entry.get("source_ip", "unknown")
            ts_str = entry.get("timestamp", "")
            ip_failures[ip].append({"ts": ts_str, "entry": entry})

    for ip, attempts in ip_failures.items():
        if len(attempts) < max_attempts:
            continue
        timestamps = []
        for a in attempts:
            try:
                ts = datetime.strptime(a["ts"], "%b %d %H:%M:%S")
                timestamps.append(ts)
            except (ValueError, IndexError):
                continue
        timestamps.sort()
        for i in range(len(timestamps) - max_attempts + 1):
            window = timestamps[i + max_attempts - 1] - timestamps[i]
            if window.total_seconds() <= window_seconds:
                users = list(set(a["entry"].get("user", "?") for a in attempts))
                alerts.append({
                    "source_ip": ip,
                    "threat_type": "brute_force",
                    "confidence_score": min(0.99, 0.85 + len(attempts) * 0.02),
                    "log_line": attempts[-1]["entry"]["raw"],
                    "timestamp": attempts[-1]["ts"],
                    "details": {
                        "total_attempts": len(attempts),
                        "target_users": users,
                        "time_window_seconds": window_seconds,
                    },
                    "severity": "critical" if len(attempts) > 20 else "high",
                })
                break
    return alerts


def detect_suspicious_ip(entries: list[dict]) -> list[dict]:
    alerts = []
    seen_ips = set()
    for entry in entries:
        ip = entry.get("source_ip", "")
        if not ip or ip in seen_ips:
            continue
        seen_ips.add(ip)
        if ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172.16."):
            continue
        if entry.get("action") in ("failed_login", "http_request"):
            alerts.append({
                "source_ip": ip,
                "threat_type": "suspicious_ip",
                "confidence_score": 0.7,
                "log_line": entry["raw"],
                "timestamp": entry.get("timestamp", ""),
                "details": {"reason": "External IP accessing internal services"},
                "severity": "medium",
            })
    return alerts


def detect_port_scan(entries: list[dict]) -> list[dict]:
    alerts = []
    ip_ports = defaultdict(set)
    for entry in entries:
        ip = entry.get("source_ip", "")
        if not ip:
            continue
        msg = entry.get("message", "").lower()
        if "ufw block" in msg or "connection refused" in msg:
            ip_ports[ip].add(entry.get("timestamp", ""))
        if "scan" in msg or "nmap" in msg or "nikto" in msg:
            alerts.append({
                "source_ip": ip,
                "threat_type": "reconnaissance",
                "confidence_score": 0.85,
                "log_line": entry.get("raw", ""),
                "timestamp": entry.get("timestamp", ""),
                "details": {"pattern": "Scan tool signature detected"},
                "severity": "high",
            })
    for ip, ts_set in ip_ports.items():
        if len(ts_set) >= 5:
            alerts.append({
                "source_ip": ip,
                "threat_type": "reconnaissance",
                "confidence_score": 0.8,
                "log_line": f"Multiple blocked connection attempts from {ip}",
                "timestamp": "",
                "details": {"blocked_count": len(ts_set), "pattern": "Port scan behavior"},
                "severity": "high",
            })
    return alerts


def detect_ddos(entries: list[dict]) -> list[dict]:
    alerts = []
    ip_counts = Counter(e.get("source_ip", "") for e in entries if e.get("source_ip"))
    total_unique_ips = len(ip_counts)
    if total_unique_ips > 5:
        alerts.append({
            "source_ip": "MULTIPLE",
            "threat_type": "dos_ddos",
            "confidence_score": 0.75,
            "log_line": f"High volume of connections from {total_unique_ips} unique IPs",
            "timestamp": "",
            "details": {"unique_ips": total_unique_ips, "total_requests": sum(ip_counts.values())},
            "severity": "high",
        })
    return alerts


def detect_malware(entries: list[dict]) -> list[dict]:
    alerts = []
    c2_keywords = ["backdoor", "shell", "c2", "c&c", "malware", "payload", "webshell"]
    for entry in entries:
        msg = entry.get("message", "").lower()
        for kw in c2_keywords:
            if kw in msg:
                alerts.append({
                    "source_ip": entry.get("source_ip", ""),
                    "threat_type": "malware",
                    "confidence_score": 0.9,
                    "log_line": entry.get("raw", ""),
                    "timestamp": entry.get("timestamp", ""),
                    "details": {"keyword_match": kw, "indicator": "C2 communication pattern"},
                    "severity": "critical",
                })
                break
    return alerts
