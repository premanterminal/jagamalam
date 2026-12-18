"""Optional: upload findings to Vigil (POST /api/ingest/upload). Actions stay behind Vigil's approvals."""
import hashlib
import json
import os
import time
import urllib.parse
import urllib.request

from . import core


def configured():
    return bool(os.environ.get("VIGIL_URL") and os.environ.get("VIGIL_TOKEN"))


def convert(finding):
    ident = "jm-" + hashlib.sha256(core.key(finding).encode()).hexdigest()[:20]
    return {"finding_id": ident, "external_id": ident, "data_source": "jagamalam",
            "severity": str(finding.get("severity", "low")).lower(), "title": core.render(finding),
            "description": core.redact(f"{finding.get('title', '')} target={finding.get('target', '')}")}


def _call(url, data=None, content_type=None):
    headers = {"Authorization": f"Bearer {os.environ['VIGIL_TOKEN']}"}
    if content_type:
        headers["Content-Type"] = content_type
    with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=headers), timeout=30) as response:
        return json.load(response)


def push(findings, state):
    done = state.setdefault("vigil", [])
    new = [f for f in findings if core.key(f) not in done]
    if not new:
        return
    base = os.environ["VIGIL_URL"].rstrip("/")
    parts = urllib.parse.urlsplit(base)
    if parts.scheme != "https" and parts.hostname not in ("localhost", "127.0.0.1"):
        raise ValueError("VIGIL_URL must use https")
    mark = "jagamalamboundary"
    fields = "".join(f'--{mark}\r\nContent-Disposition: form-data; name="{n}"\r\n\r\n{v}\r\n'
                     for n, v in (("data_type", "finding"), ("source_system", "jagamalam")))
    body = (fields + f'--{mark}\r\nContent-Disposition: form-data; name="file"; filename="jagamalam.json"\r\n'
            "Content-Type: application/json\r\n\r\n"
            + json.dumps({"findings": [convert(f) for f in new]}) + f"\r\n--{mark}--\r\n").encode()
    job = _call(base + "/api/ingest/upload", body, f"multipart/form-data; boundary={mark}")
    for _ in range(30):
        if job["status"] != "running":
            break
        time.sleep(1)
        job = _call(f"{base}/api/ingest/jobs/{job['job_id']}")
    if job["status"] != "succeeded":
        raise RuntimeError("Vigil ingestion did not succeed")
    done.extend(core.key(f) for f in new)
