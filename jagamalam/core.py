"""Priority, redaction, dedup and quiet hours. Finding text is data, never instructions."""
import re

SECRET_PATTERNS = [
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)",
    r"\bAKIA[0-9A-Z]{16}\b",
    r"\bgh[pousr]_[A-Za-z0-9]{20,}\b",
    r"\bxox[baprs]-[A-Za-z0-9-]{10,}",
    r"\beyJ[\w-]+\.[\w-]+\.[\w-]+",
    r"\b\d{8,10}:[A-Za-z0-9_-]{35}",
    r"https://(discord(app)?\.com/api/webhooks|hooks\.slack\.com/services)/\S+",
    r"(?i)\b(password|passwd|secret|token|api[_-]?key)\b\s*[:=]\s*\S+",
    r"(?i)\bbearer\s+[\w.~+/=-]{8,}",
    r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)",
]


def redact(text):
    for pattern in SECRET_PATTERNS:
        text = re.sub(pattern, "[REDACTED]", text, flags=re.S)
    return text


def priority(finding):
    severity = str(finding.get("severity", "")).lower()
    if finding.get("kev"):
        return "P1"
    if severity == "critical" or float(finding.get("epss") or 0) >= 0.5:
        return "P2"
    return "P3" if severity == "high" else "P4"


def key(finding):
    """A finding that becomes actively exploited gets a new priority, so it alerts again."""
    return f"{finding['id']}|{finding.get('fingerprint') or finding.get('target', '')}|{priority(finding)}"


def is_quiet(hour, start, end):
    if start == end:
        return False
    return start <= hour < end if start < end else hour >= start or hour < end


def render(finding):
    line = f"[{priority(finding)}] {finding['id']} {finding.get('title', '')}"
    if finding.get("target"):
        line += f" ({finding['target']})"
    # Redact before cutting, so a secret cannot survive by being truncated.
    return " ".join(redact(line).split())[:300]
