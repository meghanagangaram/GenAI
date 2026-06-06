import os
import joblib
from ..config import get_settings

_model = None
_vectorizer = None


def _load_model():
    global _model, _vectorizer
    if _model is not None:
        return _model, _vectorizer
    settings = get_settings()
    model_path = settings.MODEL_PATH
    vec_path = settings.VECTORIZER_PATH
    if os.path.exists(model_path) and os.path.exists(vec_path):
        _model = joblib.load(model_path)
        _vectorizer = joblib.load(vec_path)
    return _model, _vectorizer


def _classify_single(model, vectorizer, entry: dict) -> dict:
    msg = entry.get("message", "")
    threat_type = "normal"
    confidence = 0.5
    if model and vectorizer:
        try:
            vec = vectorizer.transform([msg])
            pred = model.predict(vec)[0]
            proba = model.predict_proba(vec).max()
            threat_type = pred
            confidence = round(float(proba), 2)
        except Exception:
            pass
    else:
        threat_type, confidence = _rule_based_classify(msg)
    verdict = "threat" if threat_type != "normal" and confidence >= 0.5 else "normal"
    return {"threat_type": threat_type, "confidence": confidence, "verdict": verdict}


def classify_entries(entries: list[dict]) -> list[dict]:
    model, vectorizer = _load_model()
    alerts = []
    for entry in entries:
        result = _classify_single(model, vectorizer, entry)
        if result["verdict"] == "threat":
            details = {}
            tt = result["threat_type"]
            if tt == "malware":
                details["indicator"] = "ML classification match"
            elif tt == "dos_ddos":
                details["pattern"] = "Traffic anomaly detected"
            elif tt == "reconnaissance":
                details["pattern"] = "Probe pattern detected"
            alerts.append({
                "source_ip": entry.get("source_ip", ""),
                "threat_type": tt,
                "confidence_score": result["confidence"],
                "log_line": entry["raw"],
                "timestamp": entry.get("timestamp", ""),
                "explanation": "",
                "recommendation": "",
                "details": details,
                "severity": "medium",
            })
    return alerts


def classify_entries_detailed(entries: list[dict]) -> list[dict]:
    model, vectorizer = _load_model()
    return [_classify_single(model, vectorizer, e) for e in entries]


def _rule_based_classify(msg: str) -> tuple[str, float]:
    msg_lower = msg.lower()
    if "failed password" in msg_lower:
        return "brute_force", 0.85
    if "accepted" in msg_lower and ("publickey" in msg_lower or "password" in msg_lower):
        return "normal", 0.95
    if "404" in msg and ("wp-" in msg_lower or "xmlrpc" in msg_lower or "phpmyadmin" in msg_lower):
        return "scanning", 0.75
    if "cmd=" in msg_lower or "exec" in msg_lower or "id" in msg_lower or "passthru" in msg_lower:
        return "exploitation", 0.9
    if "backdoor" in msg_lower or "webshell" in msg_lower or "c2" in msg_lower:
        return "malware", 0.92
    if "nmap" in msg_lower or "scan" in msg_lower or "nikto" in msg_lower or "sqlmap" in msg_lower:
        return "reconnaissance", 0.85
    if "syn flooding" in msg_lower or "maxconn" in msg_lower or "ddos" in msg_lower:
        return "dos_ddos", 0.88
    if "error" in msg_lower or "failed" in msg_lower:
        return "suspicious", 0.6
    return "normal", 0.5
