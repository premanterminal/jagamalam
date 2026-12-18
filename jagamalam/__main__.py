"""jagamalam
  patrol [--baseline]   scan CVEs and alert
  audit <folder>        static security audit and alert
  notify <file.json>    deliver findings from a file
  digest                send everything still waiting
  test                  send a test message to every configured channel
  doctor                check the setup"""
import json
import os
import subprocess
import sys

from . import channels, notify, sources, vigil


def load_env():
    path = os.environ.get("JAGAMALAM_ENV") or os.path.join(notify.ROOT, ".env")
    if os.path.exists(path):
        with open(path) as handle:
            for line in handle:
                name, sep, value = line.strip().partition("=")
                if sep and value and not name.startswith("#"):
                    os.environ.setdefault(name, value.strip("\"'"))


def main(argv=None):
    load_env()
    args = argv if argv is not None else sys.argv[1:]
    command, rest = (args[0], args[1:]) if args else ("", [])
    ok = True
    if command == "patrol" and rest == ["--baseline"]:
        return subprocess.call([sys.executable, sources.CVEWATCH, "--home", sources.cve_home(), "scan", "--baseline"])
    if command == "patrol" and not rest:
        findings, complete = sources.patrol()
        ok = notify.deliver(findings, source="cve" if complete else None) and complete
    elif command == "audit" and len(rest) == 1:
        ok = notify.deliver(sources.audit(rest[0]), source="audit:" + os.path.abspath(rest[0]))
    elif command == "notify" and len(rest) == 1:
        with open(rest[0]) as handle:
            ok = notify.deliver(json.load(handle))
    elif command == "digest" and not rest:
        ok = notify.deliver([], digest=True)
    elif command == "test" and not rest:
        for name, send in channels.configured().items():
            try:
                send("Tes jagamalam / jagamalam test")
                print(name, "OK")
            except Exception as error:
                print(name, "FAILED", type(error).__name__)
                ok = False
        ok = ok and bool(channels.configured())
    elif command == "doctor" and not rest:
        print("channels:", ", ".join(channels.configured()) or "NONE")
        print("vigil:", "configured" if vigil.configured() else "off")
        print("heartbeat:", "on" if os.environ.get("HEARTBEAT_URL") else "off")
        return subprocess.call([sys.executable, sources.CVEWATCH, "--home", sources.cve_home(), "doctor"])
    else:
        sys.exit(__doc__)
    # A heartbeat only after a scheduled patrol that fully worked.
    if ok and command == "patrol":
        notify.heartbeat()
    return 0 if ok else 1


sys.exit(main()) if __name__ == "__main__" else None
