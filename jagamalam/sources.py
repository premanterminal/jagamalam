"""Turn the output of cve-monitor and the OWASP scanner into jagamalam findings."""
import datetime
import json
import os
import subprocess
import sys
import tempfile
import urllib.request

from .notify import ROOT

CVEWATCH = os.path.join(ROOT, "vendor", "cve-monitor", "scripts", "cvewatch.py")
SCANNER = os.path.join(ROOT, "skills", "owasp-security-audit", "scripts", "loophole_scanner.py")


def cve_home():
    return os.path.expanduser(os.environ.get("JAGAMALAM_CVE_HOME", "~/.cve-monitor"))


def cves(record):
    return [i for i in [record["advisory"]] + record.get("aliases", []) if i.startswith("CVE-")]


def from_cve_state(state):
    findings = []
    for record in state.get("findings", {}).values():
        if record.get("status") != "open":
            continue
        ids = cves(record)
        level = record.get("level", "")
        findings.append({
            "id": ids[0] if ids else record["advisory"],
            "severity": level if level in ("critical", "high", "medium", "low") else "high",
            "kev": bool(record.get("kev")),
            "target": f"{record['target']}: {record['package']} {record['version']}",
            "title": f"{record.get('summary', '')} Fix: {record.get('fixed') or 'none yet'}"})
    return findings


def add_epss(findings):
    ids = sorted({f["id"] for f in findings if f["id"].startswith("CVE-")})
    scores = {}
    try:
        for i in range(0, len(ids), 80):
            url = "https://api.first.org/data/v1/epss?cve=" + ",".join(ids[i:i + 80])
            with urllib.request.urlopen(url, timeout=20) as response:
                scores.update({r["cve"]: float(r["epss"]) for r in json.load(response)["data"]})
    except Exception as error:
        print(f"EPSS unavailable ({type(error).__name__}); priority uses KEV and severity", file=sys.stderr)
    for finding in findings:
        finding["epss"] = scores.get(finding["id"], 0)
    return findings


def patrol():
    """Returns (findings, complete). An incomplete patrol is never reported as clean."""
    result = subprocess.run([sys.executable, CVEWATCH, "--home", cve_home(), "scan"],
                            capture_output=True, text=True, timeout=3600)
    complete = result.returncode in (0, 10) and "may be missing this run" not in result.stdout
    findings = []
    try:
        with open(os.path.join(cve_home(), "state.json")) as handle:
            findings = [{**f, "source": "cve"} for f in add_epss(from_cve_state(json.load(handle)))]
    except (OSError, ValueError):
        complete = False
    if not complete:
        print(result.stdout[-3000:], file=sys.stderr)
        findings.append({"id": f"PATROL-INCOMPLETE-{datetime.date.today()}", "severity": "critical",
                         "title": "CVE patrol incomplete. Do not treat this as all clear; run doctor."})
    return findings, complete


def from_audit(report, name):
    return [{"id": f["rule_id"], "severity": f["severity"].lower(), "title": f["title"],
             "target": f"{name}/{f['file']}:{f['line']}", "fingerprint": f"{name}:{f['fingerprint']}"}
            for f in report["findings"] if f.get("context") != "non-production"]


def audit(path):
    path = os.path.abspath(path)
    if not os.path.isdir(path):
        sys.exit("audit target must be a folder")
    with tempfile.TemporaryDirectory() as folder:
        out = os.path.join(folder, "report.json")
        subprocess.run([sys.executable, SCANNER, "--target", path, "--format", "json", "--output", out],
                       check=True, capture_output=True, timeout=3600)
        with open(out) as handle:
            return from_audit(json.load(handle), os.path.basename(path))
