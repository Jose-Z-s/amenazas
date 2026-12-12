"""Turn raw provider data into a simple, explainable verdict."""


def verdict(data: dict) -> tuple:
    """Return (verdict, reason). Thresholds are deliberately simple and documented in the README."""
    vt = data.get("vt_malicious", 0)
    sus = data.get("vt_suspicious", 0)
    abuse = data.get("abuse_score", 0)
    reasons = []
    if vt:
        reasons.append(f"{vt} VT engines flag it malicious")
    if abuse:
        reasons.append(f"AbuseIPDB confidence {abuse}%")

    if vt >= 5 or abuse >= 75:
        return "malicious", "; ".join(reasons)
    if vt >= 1 or sus >= 3 or abuse >= 25:
        return "suspicious", "; ".join(reasons) or f"{sus} VT engines flag it suspicious"
    if data.get("vt_found") or "abuse_score" in data:
        return "clean", "no significant detections"
    return "unknown", "not found in the providers queried"
