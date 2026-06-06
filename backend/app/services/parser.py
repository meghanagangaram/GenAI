import re
from datetime import datetime


def parse_logs(raw_text: str) -> list[dict]:
    lines = raw_text.strip().split("\n")
    entries = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        entry = _parse_single_line(line)
        if entry:
            entries.append(entry)
    return entries


def _parse_single_line(line: str) -> dict | None:
    entry = {
        "raw": line,
        "timestamp": "",
        "source_ip": "",
        "user": "",
        "action": "",
        "status": "",
        "message": line,
    }

    ts_match = re.search(
        r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b", line
    )
    if ts_match:
        entry["timestamp"] = ts_match.group(0)

    ip_match = re.search(r"\b(\d{1,3}\.){3}\d{1,3}\b", line)
    if ip_match:
        entry["source_ip"] = ip_match.group(0)

    user_match = re.search(r"(?:for|user)\s+(\w+)", line, re.IGNORECASE)
    if user_match:
        entry["user"] = user_match.group(1)

    if "failed password" in line.lower():
        entry["action"] = "failed_login"
        entry["status"] = "failure"
    elif "accepted" in line.lower():
        entry["action"] = "successful_login"
        entry["status"] = "success"
    elif "get " in line.lower() or "post " in line.lower():
        entry["action"] = "http_request"
        entry["status"] = "success" if " 200 " in line else "failure"
    elif "error" in line.lower():
        entry["action"] = "error"
        entry["status"] = "failure"

    return entry
