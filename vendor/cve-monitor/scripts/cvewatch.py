#!/usr/bin/env python3
"""cvewatch: security watch helper for the cve-monitor skill.

Single file, Python 3.8+ standard library only. Read-only on everything it scans.
State lives in ~/.cve-monitor/ (or --home / $CVEWATCH_HOME, or ./.cve-monitor/ if set up there). It stores package names, versions,
advisory ids and statuses only: never file contents, never tokens or webhook URLs.

Commands: doctor | scan [--baseline] | verify | status | mark | ack | notify | example-config
Exit codes: 0 nothing new, 10 something to report, 20 partial (some checks failed),
            30 failed / not configured, 40 another run is in progress.
"""
import argparse, hashlib, html, json, math, os, platform, re, shutil, smtplib, ssl, subprocess, sys, time
import posixpath, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage

VERSION = "1.11.0"
OSV_API = os.environ.get("CVEWATCH_OSV_API", "https://api.osv.dev")
KEV_URL = os.environ.get("CVEWATCH_KEV_URL",
                         "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
NVD_API = os.environ.get("CVEWATCH_NVD_API", "https://services.nvd.nist.gov/rest/json/cves/2.0")
GH_API = os.environ.get("CVEWATCH_GITHUB_API", "https://api.github.com")
UA = "cve-monitor-skill/" + VERSION
EXIT_OK, EXIT_NEW, EXIT_PARTIAL, EXIT_FAILED, EXIT_BUSY = 0, 10, 20, 30, 40

LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "bun.lock", "yarn.lock", "go.mod"}
UNSUPPORTED_FALLBACK = {"bun.lockb", "poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock", "Cargo.lock",
                        "Gemfile.lock", "composer.lock", "gradle.lockfile", "pom.xml", "packages.lock.json",
                        "mix.lock", "pubspec.lock", "conan.lock", "renv.lock"}
SKIP_DIRS = {"node_modules", ".git", "vendor", "dist", "build", ".next", ".nuxt", "venv", ".venv", "__pycache__",
             "target", ".cve-monitor", ".turbo", ".cache", "coverage", ".terraform"}
IMPACT_RE = re.compile(r"remote code execution|\brce\b|arbitrary code|code injection|command injection|"
                       r"authentication bypass|auth(?:orization|entication)? bypass|bypass (?:of )?auth|"
                       r"privilege escalation|sandbox escape|unauthori[sz]ed access|account takeover|"
                       r"credential|token leak|secret leak|sensitive (?:data|information) (?:leak|exposure)|"
                       r"remote takeover", re.I)
SEV_RANK = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
DAY = 86400
DEV_HINTS = set()  # (eco, name, version) seen as a development dependency in the current collection
PROD_HINTS = set()  # ... and as a production one somewhere (monorepo): production wins


def now():
    return datetime.now(timezone.utc).astimezone()


def iso(dt=None):
    return (dt or now()).isoformat(timespec="seconds")


def parse_iso(s):
    try:
        return datetime.fromisoformat(s)
    except Exception:
        return None


def home():
    """--home / $CVEWATCH_HOME, else ./.cve-monitor if a setup already lives there, else ~/.cve-monitor
    (one state for the whole computer, whatever folder the agent happens to run in)."""
    if os.environ.get("CVEWATCH_HOME"):
        return os.path.abspath(os.environ["CVEWATCH_HOME"])
    local = os.path.join(os.getcwd(), ".cve-monitor")
    if os.path.exists(os.path.join(local, "config.json")):
        return os.path.abspath(local)
    return os.path.join(os.path.expanduser("~"), ".cve-monitor")


def ensure_home():
    h = home()
    os.makedirs(os.path.join(h, "cache"), exist_ok=True)
    gi = os.path.join(h, ".gitignore")
    if not os.path.exists(gi):  # never let state get committed by accident
        with open(gi, "w") as f:
            f.write("*\n")
    return h


def load_json(path, default):
    try:
        return json.loads(read_text(path))
    except FileNotFoundError:
        return default


def save_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1, sort_keys=True)
    replace(tmp, path)


def replace(tmp, path):
    """Atomic, so a crash never leaves half a file. Windows refuses while a reader or antivirus has the target
    open for a moment, so retry briefly."""
    for i in range(20):
        try:
            return os.replace(tmp, path)
        except PermissionError:
            if i == 19:
                raise
            time.sleep(0.25)


OUTPUT = []  # everything printed this run, for scan --notify


def out(line=""):
    OUTPUT.append(line)
    print(line, flush=True)


def short_id(*parts):
    return "F-" + hashlib.sha1("|".join(parts).encode()).hexdigest()[:7]


class Lock:
    """One run at a time across processes; re-entrant inside one process (scan --notify holds it from the
    pre-scan snapshot to the end of delivery, so a mark made meanwhile cannot be undone by a rollback)."""
    depth = 0

    def __init__(self, h):
        self.path = os.path.join(h, ".lock")

    def __enter__(self):
        if Lock.depth:
            Lock.depth += 1
            return self
        for _ in range(3):
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(fd, str(os.getpid()).encode())
                os.close(fd)
                Lock.depth = 1
                return self
            except FileExistsError:
                try:
                    if time.time() - os.path.getmtime(self.path) > 2 * 3600:
                        os.remove(self.path)  # stale lock from a crashed run
                        continue
                except FileNotFoundError:
                    continue
                out("STATUS BUSY another cvewatch run is in progress (a scheduled check can take a few minutes "
                    "while it retries delivery). A scan has nothing to do: that run reports. For mark or ack, "
                    "try again in a few minutes.")
                sys.exit(EXIT_BUSY)
        sys.exit(EXIT_BUSY)

    def __exit__(self, *a):
        Lock.depth -= 1
        if Lock.depth:
            return
        try:
            os.remove(self.path)
        except FileNotFoundError:
            pass


class NetError(Exception):
    pass


class TargetError(Exception):
    def __init__(self, reason, fix):
        super().__init__(reason)
        self.reason, self.fix = reason, fix


class SameHostAuth(urllib.request.HTTPRedirectHandler):
    """Drop the GitHub token / NVD key when a redirect leaves the host they were meant for."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and host_of(newurl) != host_of(req.full_url):
            for h in ("Authorization", "Apikey"):
                new.headers.pop(h, None)
        return new


OPENER = urllib.request.build_opener(SameHostAuth)


def http(url, data=None, headers=None, timeout=40, retries=3, method=None):
    """GET/POST with retries. Error text never contains the URL (webhook URLs are secrets)."""
    h = {"User-Agent": UA}
    h.update(headers or {})
    body = None
    if data is not None:
        body = data if isinstance(data, bytes) else json.dumps(data).encode()
        h.setdefault("Content-Type", "application/json")
    last = ""
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, data=body, headers=h, method=method)
            with OPENER.open(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            last = "HTTP %s" % e.code
            if e.code in (400, 401, 403, 404, 410, 422):
                raise NetError(last)
        except Exception as e:  # URLError, timeouts, IncompleteRead, resets
            reason = getattr(e, "reason", "")
            last = type(e).__name__ + (": %s" % type(reason).__name__ if reason and not isinstance(reason, str)
                                       else (": " + reason[:80] if reason else ""))
        if attempt < retries - 1:
            time.sleep(min(2 * (attempt + 1), 6))
    raise NetError(last or "network error")


def host_of(url):
    try:
        return urllib.parse.urlparse(url).netloc.rsplit("@", 1)[-1] or "?"  # never user:password@
    except Exception:
        return "?"


def vkey(v):
    """dpkg-like version key: epoch first, numbers compare as numbers (r10 > r9, deb12u10 > deb12u9), '~' sorts
    before the end (1.0~rc1 < 1.0), letters after it (1.0a > 1.0).
    ponytail: one ordering for every ecosystem; semver/PEP 440 pre-releases (1.0.0-rc1) sort after the release.
    Only distro fixes depend on it being exact; upgrade to per-ecosystem rules if that changes."""
    v = re.sub(r"^[vV]", "", str(v))
    m = re.match(r"^(\d+):(.*)$", v)
    epoch, v = (int(m.group(1)), m.group(2)) if m else (0, v)
    return [(3, epoch)] + [(0,) if x == "~" else (3, int(x)) if x.isdigit() else (2, x)
                           for x in re.findall(r"~|\d+|[A-Za-z]+", v)] + [(1,)]


def safe_cmp(a, b):
    ka, kb = vkey(a), vkey(b)
    return (ka > kb) - (ka < kb)


def expand(p):
    return os.path.abspath(os.path.expanduser(os.path.expandvars(str(p))))


# ---------------------------------------------------------------- config
EXAMPLE_CONFIG = {
    "version": 1,
    "watch": [
        {"id": "shop", "kind": "code", "path": "~/code/shop", "runs_in": "production on Vercel"},
        {"id": "api", "kind": "code", "github": "org/api", "auth_env": "GH_TOKEN"},
        {"id": "server", "kind": "os"},
        {"id": "deps", "kind": "packages", "file": "~/cve-monitor/packages.json"},
        {"id": "firewall", "kind": "product", "name": "FortiOS 7.4.1",
         "cpe": "cpe:2.3:o:fortinet:fortios:7.4.1:*:*:*:*:*:*:*"},
        {"id": "jellyfin", "kind": "image", "image": "jellyfin/jellyfin:latest"},
        {"id": "vendor-news", "kind": "bulletin", "url": "https://example.com/security.rss"}
    ],
    "notify": [{"type": "chat"}, {"type": "webhook", "format": "slack", "url_env": "CVE_WEBHOOK_URL"}],
    "policy": {"alert": "critical"}
}
KINDS = {"code", "os", "packages", "product", "image", "bulletin"}


def env_name_errors(item, where):
    """*_env must hold a variable NAME. A pasted secret would otherwise be printed in every label.
    The message never repeats the value."""
    errs = []
    for k in ("url_env", "password_env", "auth_env"):  # upper case only: a lower-case app password is not a name
        v = item.get(k)
        if v is not None and (not isinstance(v, str) or not re.match(r"^[A-Z_][A-Z0-9_]{0,63}$", v)):
            errs.append("BAD_CONFIG: %s %s must be the NAME of an environment variable in capitals (like "
                        "CVE_TELEGRAM_URL), not the secret itself. If you pasted a secret there, replace it and "
                        "rotate that secret." % (where, k))
    for k in ("url_file", "password_file"):
        v = item.get(k)
        if v is not None and (not isinstance(v, str) or "://" in v or not re.search(r"[/\\]|^~", v)):
            errs.append("BAD_CONFIG: %s %s must be the PATH of a file holding the secret (like "
                        "~/.config/cve-monitor/telegram.url), not the secret itself. If you pasted a secret there, "
                        "replace it and rotate that secret." % (where, k))
    return errs


def load_config():
    path = os.path.join(home(), "config.json")
    if not os.path.exists(path):
        return None, ["NO_CONFIG: %s does not exist. Run the cve-monitor setup interview first." % path]
    try:
        cfg = load_json(path, None)
    except Exception as e:
        return None, ["BAD_CONFIG: config.json is not valid JSON (%s)." % type(e).__name__]
    errs = []
    if not isinstance(cfg, dict) or not isinstance(cfg.get("watch"), list) or not cfg["watch"]:
        return None, ["BAD_CONFIG: config.json needs a non-empty 'watch' list."]
    ids = set()
    for i, t in enumerate(cfg["watch"]):
        tid = t.get("id") if isinstance(t, dict) else None
        if not tid or not re.match(r"^[A-Za-z0-9_.-]{1,40}$", str(tid)):
            errs.append("BAD_CONFIG: watch[%d] needs an 'id' (letters, digits, - _ .)." % i)
            continue
        if tid in ids:
            errs.append("BAD_CONFIG: duplicate id %s." % tid)
        ids.add(tid)
        k = t.get("kind")
        cpe_ver = str(t.get("cpe", "")).split(":")[5:6]
        if k not in KINDS:
            errs.append("BAD_CONFIG: %s has kind %r; use one of %s." % (tid, k, sorted(KINDS)))
        elif k == "code" and not (t.get("path") or t.get("github")):
            errs.append("BAD_CONFIG: %s (code) needs 'path' or 'github'." % tid)
        elif k == "packages" and not t.get("file"):
            errs.append("BAD_CONFIG: %s (packages) needs 'file'." % tid)
        elif k == "product" and not str(t.get("cpe", "")).startswith("cpe:2.3:"):
            errs.append("BAD_CONFIG: %s (product) needs an exact 'cpe' (cpe:2.3:...). Without an exact version "
                        "use kind 'bulletin' instead." % tid)
        elif k == "product" and cpe_ver in (["*"], ["-"], [""], []):
            errs.append("BAD_CONFIG: %s (product) cpe has no version; matching would be guesswork. "
                        "Use kind 'bulletin' or ask for the exact version." % tid)
        elif k == "code" and t.get("engine", "auto") not in ("auto", "osv-scanner", "python"):
            errs.append("BAD_CONFIG: %s engine must be auto, osv-scanner or python." % tid)
        elif k == "image" and not (t.get("image") or t.get("archive")):
            errs.append("BAD_CONFIG: %s (image) needs 'image' or 'archive'." % tid)
        elif k == "bulletin" and not str(t.get("url", "")).startswith("https://"):
            errs.append("BAD_CONFIG: %s (bulletin) needs an https 'url'." % tid)
        elif k == "bulletin" and "@" in urllib.parse.urlparse(t["url"]).netloc:
            errs.append("BAD_CONFIG: %s (bulletin) url contains a user name or password; secrets do not belong "
                        "in config.json. Use a public feed URL." % tid)
        elif k == "os" and t.get("list_file") and not t.get("distro"):
            errs.append("BAD_CONFIG: %s (os) with list_file needs 'distro' (e.g. Debian:12, Ubuntu:24.04:LTS, "
                        "Alpine:v3.20): the list comes from another machine." % tid)
        errs += env_name_errors(t, tid)
    notify = cfg.get("notify", [{"type": "chat"}])
    if not isinstance(notify, list) or not all(isinstance(n, dict) for n in notify):
        errs.append('BAD_CONFIG: notify must be a list of objects like {"type": "chat"}.')
        notify = []
    for i, n in enumerate(notify):
        errs += env_name_errors(n, "notify[%d]" % i)
        if n.get("type") not in ("chat", "webhook", "email"):
            errs.append("BAD_CONFIG: notify type %r is unknown; use chat, webhook (with a format) or email."
                        % n.get("type"))
        elif n.get("type") == "webhook":
            if n.get("format", "json") not in ("slack", "discord", "teams", "telegram", "json"):
                errs.append("BAD_CONFIG: webhook format must be slack, discord, teams, telegram or json.")
            if n.get("format") == "telegram" and not n.get("chat_id"):
                errs.append("BAD_CONFIG: telegram webhook needs 'chat_id'.")
            if n.get("url"):
                errs.append("BAD_CONFIG: never put a webhook URL in config.json; use url_env or url_file.")
            elif not (n.get("url_env") or n.get("url_file")):
                errs.append("BAD_CONFIG: webhook needs 'url_env' (env var name) or 'url_file' (path).")
        elif n.get("type") == "email":
            missing = [k for k in ("smtp_host", "from", "to") if not n.get(k)]
            if missing:
                errs.append("BAD_CONFIG: email needs %s." % ", ".join(missing))
            if n.get("password"):
                errs.append("BAD_CONFIG: never put an SMTP password in config.json; use password_env or password_file.")
            port, to = n.get("smtp_port", 587), n.get("to")
            if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
                errs.append("BAD_CONFIG: email smtp_port must be a number such as 587 or 465.")
            if to and not (isinstance(to, str) or isinstance(to, list) and all(isinstance(x, str) for x in to)):
                errs.append("BAD_CONFIG: email 'to' must be an address or a list of addresses.")
            if any("\n" in str(n.get(k, "")) or "\r" in str(n.get(k, "")) for k in ("from", "subject", "user")):
                errs.append("BAD_CONFIG: email from/subject/user must be a single line.")
    pol = cfg.get("policy", {})
    if not isinstance(pol, dict):
        return cfg, errs + ['BAD_CONFIG: policy must be an object like {"alert": "critical"}.']
    if pol.get("alert", "critical") not in ("critical", "high"):
        errs.append("BAD_CONFIG: policy.alert must be 'critical' or 'high'.")
    if not isinstance(pol.get("include_dev", False), bool):
        errs.append("BAD_CONFIG: policy.include_dev must be true or false.")
    if not isinstance(pol.get("notify_hostname", True), bool):
        errs.append("BAD_CONFIG: policy.notify_hostname must be true or false.")
    return cfg, errs


# ---------------------------------------------------------------- lockfile parsers (fallback engine)
def _split_at(spec):
    spec = spec.strip().strip("'\"")
    i = spec.rfind("@")
    if i <= 0:
        return None, None
    return spec[:i], spec[i + 1:]


def parse_package_lock(text):
    d = json.loads(text)
    pk = []
    if isinstance(d.get("packages"), dict):
        for path, info in d["packages"].items():
            if not path or info.get("link") or "version" not in info or "node_modules/" not in path:
                continue
            name = info.get("name") or path.split("node_modules/")[-1]
            pk.append(("npm", name, info["version"]))
            (DEV_HINTS if info.get("dev") else PROD_HINTS).add(pk[-1])  # devOptional: optional dep of a prod package
    else:
        def walk(deps):
            for name, info in (deps or {}).items():
                if isinstance(info, dict) and info.get("version") and re.match(r"^\d", str(info["version"])):
                    pk.append(("npm", name, info["version"]))
                    (DEV_HINTS if info.get("dev") else PROD_HINTS).add(pk[-1])
                    walk(info.get("dependencies"))
        walk(d.get("dependencies"))
    return pk


def direct_dev_names(text, fmt):
    """Names listed only under devDependencies of the project(s): approximate dev-only marker."""
    dev, prod = set(), set()
    if fmt == "bun":
        for m in re.finditer(r'"(devDependencies|dependencies|optionalDependencies|peerDependencies)"\s*:\s*\{([^}]*)\}', text):
            names = set(re.findall(r'"([^"]+)"\s*:', m.group(2)))
            (dev if m.group(1) == "devDependencies" else prod).update(names)
    else:  # pnpm importers section
        sect, grp = None, None
        for line in text.splitlines():
            if line and not line.startswith(" "):
                sect = line.rstrip(":").strip()
                continue
            if sect != "importers":
                continue
            g = re.match(r"^    (devDependencies|dependencies|optionalDependencies):\s*$", line)
            if g:
                grp = g.group(1)
                continue
            n = re.match(r"^      (['\"]?)([^'\"\s][^'\"]*?)\1:\s*$", line)
            if n and grp:
                (dev if grp == "devDependencies" else prod).add(n.group(2))
            elif re.match(r"^    \S", line):
                grp = None
    return dev - prod


def mark_direct_dev(pk, devn):
    """pnpm/bun know dev status by name only: trust it only when that name resolves to a single version
    (a second copy may be a production dependency's transitive one)."""
    vers = {}
    for _, n, v in pk:
        vers.setdefault(n, set()).add(v)
    for p in pk:
        (DEV_HINTS if p[1] in devn and len(vers[p[1]]) == 1 else PROD_HINTS).add(p)
    return pk


def parse_pnpm(text):
    pk, section = [], None
    devn = direct_dev_names(text, "pnpm")
    for line in text.splitlines():
        if line and not line.startswith(" "):
            section = line.rstrip(":").strip()
            continue
        if section not in ("packages", "snapshots"):
            continue
        m = re.match(r"^  (['\"]?)(/?[^'\"\s][^'\"]*?)\1:\s*$", line)
        if not m:
            continue
        key = re.sub(r"\(.*$", "", m.group(2)).lstrip("/")
        v5 = re.match(r"^(@?[^@/]+(?:/[^@/]+)?)/(\d[^/_]*)(?:_.*)?$", key)  # pnpm v5: name/1.2.3_peer@4.5.6
        name, ver = (v5.group(1), v5.group(2)) if v5 else _split_at(key)
        if not name or not ver:
            continue
        ver = ver.split("_")[0]
        if re.match(r"^\d", ver):
            pk.append(("npm", name, ver))
    return mark_direct_dev(sorted(set(pk)), devn)


def parse_bun(text):
    pk = []
    i = text.find('"packages"')
    devn = direct_dev_names(text[:i] if i > 0 else text, "bun")
    for m in re.finditer(r'"[^"]+":\s*\[\s*"((?:@[^@"/]+/)?[^@"]+)@([^"]+)"', text[max(i, 0):]):
        if re.match(r"^\d", m.group(2)):
            pk.append(("npm", m.group(1), m.group(2)))
    return mark_direct_dev(sorted(set(pk)), devn)


def parse_yarn(text):
    pk, name = [], None
    for line in text.splitlines():
        if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
            first = line.rstrip()[:-1].split(",")[0].strip().strip('"')
            if "@npm:" in first:  # "alias@npm:real-name@^1" checks real-name; "name@npm:^1" checks name
                alias, target = first.split("@npm:", 1)
                name = _split_at(target)[0] or alias
            else:
                name = _split_at(first)[0]
            if any(x in first for x in ("@workspace:", "@patch:", "@link:", "@file:", "@portal:")):
                name = None
            continue
        m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?\s*$', line)
        if m and name:
            if re.match(r"^\d", m.group(1)):
                pk.append(("npm", name, m.group(1)))
            name = None
    return sorted(set(pk))


def parse_requirements(text):
    pk, unpinned = [], 0
    for raw in text.splitlines():
        line = raw.split("#")[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            continue
        line = line.split(";")[0].strip()
        m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9_.\-+!]+)", line)
        if m and "*" not in line and not m.group(2).endswith("."):  # django==2.* is a range, not a pin
            pk.append(("PyPI", m.group(1), m.group(2)))
        elif re.match(r"^[A-Za-z0-9_.\-]+", line):
            unpinned += 1
    return pk, unpinned


def parse_gomod(text):
    pk, block = [], False
    for raw in text.splitlines():
        line = raw.split("//")[0].strip()
        if line.startswith("require ("):
            block = True
            continue
        if block and line == ")":
            block = False
            continue
        m = None
        if block:
            m = re.match(r"^(\S+)\s+(v\S+)$", line)
        elif line.startswith("require "):
            m = re.match(r"^require\s+(\S+)\s+(v\S+)$", line)
        if m:
            pk.append(("Go", m.group(1), m.group(2).lstrip("v").replace("+incompatible", "")))
    return pk


def is_inside(root, path):
    """True if path, with symlinks resolved, is within root (a realpath): files elsewhere are never read."""
    try:
        return os.path.commonpath([root, os.path.realpath(path)]) == root
    except ValueError:  # another drive
        return False


def req_includes(path, text, root=None):
    """Files pulled in with -r (e.g. requirements.txt -> requirements/production.txt), as (follow, skipped).
    Only .txt files inside the watched folder (root, a realpath) or, for GitHub (root None), inside the repo are
    followed: anything else could be a private file whose lines would be sent to OSV. A missing included file
    is reported as unreadable by the caller."""
    follow, skipped = [], []
    for i in re.findall(r"(?m)^\s*(?:-r|--requirement)(?:\s+|=)(\S+)", text) if path.endswith(".txt") else []:
        if root is None:
            p = posixpath.normpath(posixpath.join(posixpath.dirname(path), i))
            inside = not p.startswith(("..", "/"))
        else:
            p = os.path.realpath(os.path.join(os.path.dirname(path), i))
            inside = is_inside(root, p)
        if inside and p.endswith(".txt"):
            follow.append(p)
        else:
            skipped.append("include outside the watched folder or not a .txt file, not read: %s" % i)
    return follow, skipped


def is_lockfile(name):
    return name in LOCKFILES or bool(re.match(r"^requirements.*\.txt$", name))


def parse_lockfile(name, text):
    """Returns (packages, unpinned_count). The caller drops the text right after."""
    if name in ("package-lock.json", "npm-shrinkwrap.json"):
        return parse_package_lock(text), 0
    if name == "pnpm-lock.yaml":
        return parse_pnpm(text), 0
    if name == "bun.lock":
        return parse_bun(text), 0
    if name == "yarn.lock":
        return parse_yarn(text), 0
    if name == "go.mod":
        return parse_gomod(text), 0
    if name.endswith(".txt"):  # requirements*.txt or a file it includes with -r
        return parse_requirements(text)
    return [], 0


# ---------------------------------------------------------------- inventory collectors
def walk_lockfiles(root):
    found, gaps, real = [], [], os.path.realpath(root)
    for dirpath, dirnames, filenames in os.walk(root):
        depth = dirpath[len(root):].count(os.sep)
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".") and depth < 8]
        for fn in filenames:
            if is_lockfile(fn) and not is_inside(real, os.path.join(dirpath, fn)):
                gaps.append("symlink to a file outside the watched folder, not read: %s"
                            % os.path.relpath(os.path.join(dirpath, fn), root))
            elif is_lockfile(fn):
                found.append(os.path.join(dirpath, fn))
            elif fn in UNSUPPORTED_FALLBACK:
                gaps.append(os.path.relpath(os.path.join(dirpath, fn), root))
    return found, gaps


def osv_scanner_bin():
    if os.environ.get("CVEWATCH_NO_OSV_SCANNER"):
        return None
    v = os.environ.get("CVEWATCH_OSV_SCANNER") or "osv-scanner"
    return shutil.which(v) or (os.name == "nt" and shutil.which(v + ".exe")) or None  # 3.8-3.11 skip PATHEXT on full paths


def check_folder(root):
    if not os.path.isdir(root):
        raise TargetError("folder %s does not exist" % root, "check the path, or remove this item")
    if not os.access(root, os.R_OK | os.X_OK):
        raise TargetError("cannot read folder %s" % root,
                          "grant this agent access to the folder (in the agent app's settings) or fix its "
                          "permissions. Do not copy files into the workspace.")


def collect_local_code(t):
    root = expand(t["path"])
    check_folder(root)
    engine = t.get("engine", "auto")
    sc = osv_scanner_bin()
    if engine in ("auto", "osv-scanner") and sc:
        return run_osv_scanner(["scan", "source", "-r", root], root)
    if engine == "osv-scanner":
        raise TargetError("osv-scanner requested but not found", "set CVEWATCH_OSV_SCANNER to its full path (scheduled "
                          "jobs often have a shorter PATH), or set \"engine\": \"python\" for this item")
    files, gaps = walk_lockfiles(root)
    pkgs, unpinned, bad = [], 0, []
    DEV_HINTS.clear()
    PROD_HINTS.clear()
    for f in files:
        rel = os.path.relpath(f, root)
        try:
            text = read_text(f)  # pip freeze > in Windows PowerShell 5 writes UTF-16
        except (OSError, UnicodeError):
            bad.append("unreadable: " + rel)
            continue
        try:
            p, u = parse_lockfile(os.path.basename(f), text)
            follow, skipped = req_includes(f, text, os.path.realpath(root))
            known = {os.path.realpath(x) for x in files}
            files += [x for x in follow if x not in known]
            gaps += [g for g in skipped if g not in gaps]
        except Exception:
            bad.append("could not parse: " + rel)
            continue
        finally:
            text = None
        pkgs += [(e, n, v, rel) for e, n, v in p]
        unpinned += u
    gaps += bad
    if unpinned:
        gaps.append("%d unpinned requirement lines (no exact version, not checked)" % unpinned)
    if not files and not gaps:
        raise TargetError("no supported lockfile found under %s" % root,
                          "point to the folder with package-lock.json, pnpm-lock.yaml, bun.lock, yarn.lock, "
                          "requirements.txt or go.mod, or install osv-scanner for other ecosystems")
    if not pkgs:
        raise TargetError("no packages could be read under %s (%s)" % (root, "; ".join(gaps[:3])),
                          "install osv-scanner for these file types, or check the files")
    return {"packages": pkgs, "gaps": gaps, "engine": "python", "vulns": None, "partial": bool(bad),
            "dev": DEV_HINTS - PROD_HINTS}


def run_osv_scanner(args, root):
    sc = osv_scanner_bin()
    try:
        p = subprocess.run([sc] + args + ["--format", "json"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
    except subprocess.TimeoutExpired:
        raise TargetError("osv-scanner timed out", "retry later; check network")
    if p.returncode == 128:
        raise TargetError("osv-scanner found no packages", "check the path holds lockfiles or the image exists")
    if p.returncode not in (0, 1):
        tail = (p.stderr or "").strip().splitlines()[-1:] or ["no output"]
        raise TargetError("osv-scanner failed (exit %d): %s" % (p.returncode, tail[0][:160]),
                          "retry; if it keeps failing set \"engine\": \"python\" for this item" if root else
                          "check that Docker is running and can pull the image (or use an image .tar archive), then retry")
    try:
        d = json.loads(p.stdout or "{}")
    except ValueError:
        raise TargetError("osv-scanner output was not JSON", "update osv-scanner to v2")
    pkgs, vulns, seen_keys, devs = [], {}, set(), set()
    for r in d.get("results", []):
        src = r.get("source", {}).get("path", "")
        rel = os.path.relpath(src, root) if root and os.path.isabs(src) else src
        for pe in r.get("packages", []):
            pkg = pe.get("package", {})
            key = (pkg.get("ecosystem", "?"), pkg.get("name", "?"), pkg.get("version", "?"), rel)
            dk = (key[0], norm_name(key[0], key[1]), re.sub(r"(\.0)+$", "", key[2]), rel)
            if dk in seen_keys:  # osv-scanner can report one pin twice (e.g. 5.3 and 5.3.0)
                continue
            seen_keys.add(dk)
            pkgs.append(key)
            if pe.get("dependency_groups") == ["dev"]:
                devs.add(key[:3])
            vulns[key] = [trim_adv(v) for v in pe.get("vulnerabilities", []) or []]
    if not pkgs:
        raise TargetError("osv-scanner returned no packages", "check the path or image")
    return {"packages": pkgs, "gaps": [], "engine": "osv-scanner", "vulns": vulns, "dev": devs}


def gh_fetch(t, path, raw=False):
    repo, env = t["github"], t.get("auth_env")
    accept = "application/vnd.github.raw" if raw else "application/vnd.github+json"
    if env and os.environ.get(env):
        b = http(GH_API + "/repos/%s/%s" % (repo, path) if path else GH_API + "/repos/%s" % repo,
                 headers={"Authorization": "Bearer " + os.environ[env], "Accept": accept,
                          "X-GitHub-Api-Version": "2022-11-28"}, timeout=120)
        return b if raw else json.loads(b)
    if env:
        raise TargetError("environment variable %s is not set in this run" % env,
                          "make %s visible to the agent app (apps started from the Dock or Start menu do not "
                          "read shell profiles) and fully restart it, or use the gh CLI or a local folder" % env)
    if shutil.which("gh"):
        p = subprocess.run(["gh", "api", "-H", "Accept: " + accept, "repos/%s%s" % (repo, "/" + path if path else "")],
                           capture_output=True, timeout=180)
        if p.returncode != 0:
            raise NetError("gh api failed: " + p.stderr.decode(errors="replace").strip()[:120])
        return p.stdout if raw else json.loads(p.stdout)
    raise TargetError("no GitHub access: no auth_env and the gh CLI is not installed",
                      "run 'gh auth login', or name a read-only token env var in auth_env, or use a local folder")


def collect_github(t):
    try:
        info = gh_fetch(t, "")
        branch = t.get("branch") or info.get("default_branch", "main")
        tree = gh_fetch(t, "git/trees/%s?recursive=1" % urllib.parse.quote(branch))
        tree.get("tree")
    except (NetError, ValueError, AttributeError) as e:  # AttributeError/ValueError: a proxy or login page, not JSON
        raise TargetError("cannot read GitHub repo %s (%s)" % (t["github"], e if isinstance(e, NetError) else
                                                               "reply was not GitHub JSON"),
                          "check the repo name and that the token can read it (404 usually means no access)")
    gaps = ["GitHub file list was truncated; some lockfiles may be missing (findings there are not marked fixed)"] \
        if tree.get("truncated") else []
    paths = []
    for e in tree.get("tree", []):
        parts = e.get("path", "").split("/")
        if e.get("type") != "blob" or any(p in SKIP_DIRS for p in parts[:-1]):
            continue
        if is_lockfile(parts[-1]):
            paths.append(e["path"])
        elif parts[-1] in UNSUPPORTED_FALLBACK:
            gaps.append(e["path"])
    if not paths:
        raise TargetError("no supported lockfile in %s@%s" % (t["github"], branch), "check the repo or branch")
    pkgs, unpinned, bad = [], 0, []
    DEV_HINTS.clear()
    PROD_HINTS.clear()
    for pth in paths:
        try:
            text = gh_fetch(t, "contents/%s?ref=%s" % (urllib.parse.quote(pth), urllib.parse.quote(branch)),
                            raw=True)
            text = decode_text(text)
            p, u = parse_lockfile(pth.split("/")[-1], text)
            follow, skipped = req_includes(pth, text)
            paths += [x for x in follow if x not in paths]
            gaps += [g for g in skipped if g not in gaps]
            text = None  # in memory only, for parsing
        except (NetError, ValueError) as e:  # UnicodeError is a ValueError
            bad.append("could not fetch %s (%s)" % (pth, e))
            continue
        pkgs += [(eco, n, v, pth) for eco, n, v in p]
        unpinned += u
    if unpinned:
        gaps.append("%d unpinned requirement lines (not checked)" % unpinned)
    if len(bad) == len(paths):
        raise TargetError("could not fetch any lockfile from %s" % t["github"], "retry later; check token access")
    return {"packages": pkgs, "gaps": gaps + bad, "engine": "python", "vulns": None,
            "partial": bool(bad), "complete": not tree.get("truncated"),
            "where": "GitHub %s@%s" % (t["github"], branch), "dev": DEV_HINTS - PROD_HINTS}


def os_release():
    d = {}
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if "=" in line:
                    k, v = line.rstrip().split("=", 1)
                    d[k] = v.strip('"')
    except OSError:
        pass
    return d


def detect_distro():
    d = os_release()
    i, ver = d.get("ID", ""), d.get("VERSION_ID", "")
    if i == "ubuntu" and ver:
        return "Ubuntu:%s%s" % (ver, ":LTS" if "LTS" in d.get("VERSION", "") else "")
    if i == "debian" and ver:
        return "Debian:%s" % ver.split(".")[0]
    if i == "alpine" and ver:
        return "Alpine:v%s" % ".".join(ver.split(".")[:2])
    return None


def collect_os(t):
    distro = t.get("distro") or detect_distro()
    if not distro:
        raise TargetError("OS package watch supports Debian, Ubuntu and Alpine; this system is %s"
                          % (os_release().get("PRETTY_NAME") or sys.platform),
                          "for macOS, Windows or other systems add a 'product' item with an exact version "
                          "or a 'bulletin' item for the vendor's security page")
    pkgs = []
    if t.get("list_file"):  # exported elsewhere: "source<TAB>version" per line
        try:
            lines = read_text(expand(t["list_file"])).splitlines()
        except (OSError, UnicodeError):
            raise TargetError("cannot read %s" % t["list_file"], "re-export the package list")
        for ln in lines:
            parts = ln.split("\t")
            if len(parts) >= 2 and parts[0] and parts[1]:
                pkgs.append((distro, parts[0], parts[1], "list_file"))
    elif distro.startswith(("Debian", "Ubuntu")):
        if not shutil.which("dpkg-query"):
            raise TargetError("dpkg-query not found", "run on the Debian/Ubuntu machine, or use list_file")
        p = subprocess.run(["dpkg-query", "-W", "-f", "${source:Package}\t${source:Version}\t${db:Status-Abbrev}\n"],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        for ln in p.stdout.splitlines():
            s = ln.split("\t")
            if len(s) >= 3 and s[2].startswith("ii"):
                pkgs.append((distro, s[0], s[1], "dpkg"))
    elif distro.startswith("Alpine"):
        p = subprocess.run(["apk", "list", "--installed"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        for ln in p.stdout.splitlines():
            m = re.match(r"^(\S+)-(\d[^-\s]*-r\d+)\s+\S+\s+\{([^}]+)\}", ln)
            if m:
                pkgs.append((distro, m.group(3), m.group(2), "apk"))
    if not pkgs:
        raise TargetError("no installed packages found for %s" % distro, "check the package manager works")
    return {"packages": sorted(set(pkgs)), "gaps": [], "engine": "python", "vulns": None, "where": distro}


def collect_packages_file(t):
    path = expand(t["file"])
    try:
        data = load_json(path, None)
    except ValueError:
        raise TargetError("%s is not valid JSON" % path, "fix the package list file")
    if data is None:
        raise TargetError("cannot read %s" % path, "create the package list file or fix the path")
    pkgs, skipped = [], []
    for row in data if isinstance(data, list) else data.get("packages", []):
        if not isinstance(row, dict):
            skipped.append(str(row)[:40])
            continue
        vers = row.get("version")
        for v in (vers if isinstance(vers, list) else re.split(r"\s*\|\s*", str(vers or ""))):
            v = re.sub(r"^v(?=\d)", "", str(v))  # Go style v1.2.3
            if row.get("ecosystem") and row.get("name") and re.match(r"^\d", v):
                pkgs.append((row["ecosystem"], row["name"], v, row.get("source", "list")))
            else:
                skipped.append("%s %s" % (row.get("name"), v))
    if not pkgs:
        raise TargetError("package list %s has no usable entries" % path,
                          "each entry needs ecosystem, name and an exact version")
    gaps = ["%d package list entries without ecosystem, name or exact version (not checked): %s"
            % (len(skipped), ", ".join(skipped[:5]))] if skipped else []
    return {"packages": pkgs, "gaps": gaps, "engine": "python", "vulns": None, "where": "package list"}


def collect_image(t):
    if not osv_scanner_bin():
        raise TargetError("container image watch needs osv-scanner (plus docker, or an image .tar)",
                          "install osv-scanner, or remove this item")
    args = ["scan", "image"] + (["--archive", expand(t["archive"])] if t.get("archive") else [t["image"]])
    r = run_osv_scanner(args, None)
    r["where"] = "image " + str(t.get("image") or t.get("archive"))
    return r


# ---------------------------------------------------------------- advisories
def trim_adv(v):
    aff = []
    for a in v.get("affected", []) or []:
        fixed = [ev["fixed"] for r in a.get("ranges", []) or [] for ev in r.get("events", []) if "fixed" in ev]
        es, ds = (a.get("ecosystem_specific") or {}), (a.get("database_specific") or {})
        aff.append({"eco": a.get("package", {}).get("ecosystem", ""), "name": a.get("package", {}).get("name", ""),
                    "fixed": fixed, "eco_sev": es.get("severity") if isinstance(es.get("severity"), str) else None,
                    "db_sev": ds.get("severity") if isinstance(ds.get("severity"), str) else None})
    return {"id": v.get("id"), "aliases": v.get("aliases", []) or [],
            "summary": (v.get("summary") or (v.get("details") or "")[:160]).strip().replace("\n", " "),
            "severity": [{"type": s.get("type"), "score": s.get("score")} for s in v.get("severity", []) or []],
            "db_severity": (v.get("database_specific") or {}).get("severity"),
            "modified": v.get("modified"), "withdrawn": v.get("withdrawn"), "affected": aff,
            "refs": [r.get("url") for r in (v.get("references") or [])[:3]]}


def cvss3_score(vector):
    try:
        m = dict(p.split(":") for p in vector.split("/")[1:])
        W = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44},
             "UI": {"N": .85, "R": .62}, "CIA": {"H": .56, "L": .22, "N": 0}}
        changed = m["S"] == "C"
        pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
        iss = 1 - (1 - W["CIA"][m["C"]]) * (1 - W["CIA"][m["I"]]) * (1 - W["CIA"][m["A"]])
        imp = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
        ex = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * pr * W["UI"][m["UI"]]
        if imp <= 0:
            return 0.0
        raw = min(1.08 * (imp + ex), 10) if changed else min(imp + ex, 10)
        return math.ceil(round(raw * 100000) / 10000) / 10
    except Exception:
        return None


def score_to_level(s):
    if s is None:
        return "unknown"
    return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low" if s > 0 else "unknown"


def cvss4_level(vector):
    """Conservative approximation for CVSS v4 vectors (no full calculator in stdlib)."""
    m = dict(p.split(":") for p in vector.split("/")[1:] if ":" in p)
    hi = sum(m.get(k) == "H" for k in ("VC", "VI", "VA"))
    easy = m.get("AV") == "N" and m.get("AC") == "L" and m.get("PR") == "N" and m.get("UI") == "N"
    if hi >= 2 and easy and m.get("AT", "N") == "N":
        return "critical"
    if hi >= 1:
        return "high"
    return "medium" if any(m.get(k) == "L" for k in ("VC", "VI", "VA")) else "low"


def adv_level(a):
    levels = []
    db = (a.get("db_severity") or "")
    if isinstance(db, str) and db:
        levels.append({"moderate": "medium"}.get(db.lower(), db.lower()))
    for s in a.get("severity", []):
        sc = str(s.get("score") or "")
        if sc.startswith("CVSS:3"):
            levels.append(score_to_level(cvss3_score(sc)))
        elif sc.startswith("CVSS:4"):
            levels.append(cvss4_level(sc))
        elif sc.lower() in SEV_RANK:
            levels.append(sc.lower())
    for af in a.get("affected", []):
        for x in (af.get("eco_sev"), af.get("db_sev")):
            if x and x.lower() in SEV_RANK:
                levels.append(x.lower())
    levels = [l for l in levels if l in SEV_RANK]
    return max(levels, key=lambda l: SEV_RANK[l]) if levels else "unknown"


def norm_name(eco, name):
    return re.sub(r"[-_.]+", "-", name.lower()) if eco.split(":")[0] == "PyPI" else name


def fixed_for(a, eco, name, installed):
    def same_eco(x):  # distro releases must match exactly (Debian:13 is not Debian:14)
        return x == eco if ":" in eco else x.split(":")[0] == eco
    fx = sorted({f for af in a.get("affected", []) if norm_name(eco, af["name"]) == norm_name(eco, name)
                 and same_eco(af["eco"]) for f in af["fixed"]}, key=vkey)
    above = [f for f in fx if safe_cmp(f, installed) > 0]
    if ":" in eco:  # for distro packages only a fix in the user's own release counts
        return (above[0] if above else None), fx
    return (above[0] if above else (fx[-1] if fx else None)), fx


class AdvCache:
    def __init__(self, h):
        self.path = os.path.join(h, "cache", "advisories.json")
        self.data = load_json(self.path, {})

    def fresh(self, vid, modified):
        c = self.data.get(vid)  # OSV reports 'modified' with different precision in batch vs detail
        return bool(c) and (modified is None or str(c.get("modified"))[:19] == str(modified)[:19])

    def get(self, vid, modified=None):
        if self.fresh(vid, modified):
            return self.data[vid]
        rec = trim_adv(json.loads(http(OSV_API + "/v1/vulns/" + urllib.parse.quote(vid))))
        self.data[vid] = rec
        return rec

    def put(self, rec):
        if rec.get("id"):
            self.data[rec["id"]] = rec

    def save(self):
        save_json(self.path, self.data)


def osv_query(pkgs, cache):
    """pkgs: (eco,name,version,src). Returns {(eco,name,version): [adv]}. Raises NetError on any failure."""
    uniq = sorted({(e, n, v) for e, n, v, _ in pkgs})
    ids_for = {}
    for i in range(0, len(uniq), 500):
        chunk = uniq[i:i + 500]
        queries = [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in chunk]
        pending, tokens = list(range(len(chunk))), {}
        for _page in range(30):
            body = {"queries": [dict(queries[j], **({"page_token": tokens[j]} if j in tokens else {}))
                                for j in pending]}
            try:
                res = json.loads(http(OSV_API + "/v1/querybatch", data=body, timeout=120)).get("results")
            except ValueError:
                raise NetError("OSV returned invalid JSON")
            if not isinstance(res, list) or len(res) != len(pending):
                raise NetError("OSV returned an incomplete batch")
            nxt = []
            for j, r in zip(pending, res):
                for v in (r or {}).get("vulns", []) or []:
                    ids_for.setdefault(chunk[j], {})[v["id"]] = v.get("modified")
                if (r or {}).get("next_page_token"):
                    tokens[j] = r["next_page_token"]
                    nxt.append(j)
            if not nxt:
                break
            pending = nxt
        else:
            raise NetError("OSV pagination did not finish")
    wanted = {}
    for ids in ids_for.values():
        wanted.update(ids)
    todo = [(vid, mod) for vid, mod in wanted.items() if not cache.fresh(vid, mod)]
    if todo:
        from concurrent.futures import ThreadPoolExecutor
        def one(item):
            return trim_adv(json.loads(http(OSV_API + "/v1/vulns/" + urllib.parse.quote(item[0]))))
        try:
            with ThreadPoolExecutor(max_workers=12) as ex:
                for rec in ex.map(one, todo):
                    cache.put(rec)
        except ValueError:
            raise NetError("OSV advisory detail was invalid JSON")
    return {key: [cache.data[vid] for vid in ids if vid in cache.data] for key, ids in ids_for.items()}


def load_kev(h):
    path = os.path.join(h, "cache", "kev.json")
    try:
        c = load_json(path, {})
    except ValueError:  # emptied by a crash: download again
        c = {}
    c = c if isinstance(c, dict) else {}
    if c.get("cves") and time.time() - c.get("ts", 0) < 6 * 3600:
        return set(c["cves"]), None
    try:
        d = json.loads(http(KEV_URL, timeout=90))
        cves = sorted(v["cveID"] for v in d.get("vulnerabilities", []))
        if len(cves) < 500:
            raise NetError("KEV list looks truncated")
        save_json(path, {"fetched": iso(), "ts": time.time(), "cves": cves})
        return set(cves), None
    except (NetError, ValueError, KeyError, TypeError) as e:
        if c.get("cves") and time.time() - c.get("ts", 0) < 3 * DAY:
            return set(c["cves"]), None  # a cached copy under 3 days old is fine
        return set(c.get("cves", [])), "CISA KEV list unavailable (%s)" % e


NVD_LAST = [0.0]


def nvd_product(t):
    key = os.environ.get("NVD_API_KEY")
    headers = {"apiKey": key} if key else {}
    gap = 0.7 if key else 6.5  # NVD: 50 calls per 30 s with a key, 5 without; counted across product items
    res, start = [], 0
    while True:
        q = "cpeName=%s&isVulnerable&resultsPerPage=2000&startIndex=%d" % (urllib.parse.quote(t["cpe"]), start)
        time.sleep(max(0, NVD_LAST[0] + gap - time.time()))
        NVD_LAST[0] = time.time()
        try:
            d = json.loads(http(NVD_API + "?" + q, headers=headers, timeout=120))
        except (NetError, ValueError) as e:
            raise TargetError("NVD lookup failed (%s)" % e, "retry later; NVD allows 5 anonymous calls per 30 s")
        for item in d.get("vulnerabilities", []):
            c = item.get("cve", {})
            score = None
            for mk in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
                for mt in c.get("metrics", {}).get(mk, []):
                    sc = mt.get("cvssData", {}).get("baseScore")
                    if sc is not None and (score is None or sc > score):
                        score = sc
            lvl = score_to_level(score)
            desc = next((x["value"] for x in c.get("descriptions", []) if x.get("lang") == "en"), "")
            res.append({"id": c.get("id"), "aliases": [], "summary": desc[:160].replace("\n", " "), "severity": [],
                        "db_severity": None if lvl == "unknown" else lvl.upper(), "affected": [],
                        "refs": ["https://nvd.nist.gov/vuln/detail/%s" % c.get("id")],
                        "modified": c.get("lastModified")})
        start += d.get("resultsPerPage") or 2000
        if start >= d.get("totalResults", 0):
            break
    return res


def fetch_bulletin(t, st):
    try:
        raw = http(t["url"], timeout=60, headers={"Accept": "application/rss+xml, application/atom+xml, text/html"})
    except NetError as e:
        raise TargetError("cannot fetch bulletin from %s (%s)" % (host_of(t["url"]), e), "check the URL or remove it")
    text = raw.decode("utf-8", "replace")
    entries = list(re.finditer(r"<(item|entry)\b(.*?)</\1>", text, re.S | re.I))
    if entries:
        seen, cur, new = set(st.get("seen", [])), [], []
        for m in entries[:150]:
            chunk = m.group(2)
            title = re.search(r"<title[^>]*>(.*?)</title>", chunk, re.S)
            link = re.search(r"<link[^>]*?(?:href=\"([^\"]+)\"[^>]*/?>|>(.*?)</link>)", chunk, re.S)
            guid = re.search(r"<(?:guid|id)\b[^>]*>(.*?)</(?:guid|id)>", chunk, re.S)
            ttl = html.unescape(re.sub(r"<!\[CDATA\[|\]\]>|<[^>]+>", "", title.group(1) if title else "")).strip()
            lk = ((link.group(1) or link.group(2) or "") if link else "").strip()
            ident = (guid.group(1).strip() if guid else "") or lk or ttl
            cur.append(ident)
            if ident not in seen:
                new.append((ttl[:140], lk))
        return {"mode": "feed", "seen": (cur + [s for s in st.get("seen", []) if s not in cur])[:500], "new": new}
    vis = re.sub(r"<script.*?</script>|<style.*?</style>|<[^>]+>", " ", text, flags=re.S | re.I)
    vis = re.sub(r"\s+", " ", html.unescape(vis))
    hsh = hashlib.sha256(vis.encode()).hexdigest()
    changed = st.get("hash") not in (None, hsh)
    return {"mode": "page", "hash": hsh, "changed": changed,
            "change_streak": st.get("change_streak", 0) + 1 if changed else 0, "new": []}


# ---------------------------------------------------------------- scan core
def alert_reason(level, kev, summary, policy):
    if kev:
        return "actively exploited (CISA KEV)"
    if level == "critical":
        return "critical severity"
    if level == "high" and policy == "high":
        return "high severity"
    m = IMPACT_RE.search(summary or "")
    if level == "high" and m:
        return "high severity with critical impact (%s)" % m.group(0).lower()
    if level == "unknown" and m:
        return "severity not rated but impact sounds critical (%s); triage it" % m.group(0).lower()
    return None


def group_aliases(advs):
    """Collapse advisories that describe the same issue (shared ids or aliases)."""
    groups = []
    for a in advs:
        g = {"ids": {a["id"]} | set(a.get("aliases", [])), "advs": [a]}
        for other in [x for x in groups if x["ids"] & g["ids"]]:  # merge every group it links (A~B, C~B, A+C)
            g["ids"] |= other["ids"]
            g["advs"] += other["advs"]
            groups.remove(other)
        groups.append(g)
    res = []
    for g in groups:
        pref = sorted(g["advs"], key=lambda a: (not a["id"].startswith(("GHSA", "CVE")), a["id"]))[0]
        merged = dict(pref, aliases=sorted(g["ids"] - {pref["id"]}), _all=g["advs"])
        res.append(merged)
    return res


def scan_target(t, cache):
    k = t["kind"]
    if k == "product":
        ver = t["cpe"].split(":")[5]
        prod = re.sub(r"\s*v?" + re.escape(ver) + r"$", "", t.get("name") or t["cpe"].split(":")[4]) or t["cpe"].split(":")[4]
        return {"matches": {("NVD", prod, ver, "cpe"): nvd_product(t)}, "gaps": [], "engine": "nvd",
                "npackages": 1, "confidence": "possible", "where": "NVD product match " + t["cpe"]}
    if k == "code":
        inv = collect_github(t) if t.get("github") else collect_local_code(t)
        inv.setdefault("where", "GitHub" if t.get("github") else "local folder " + expand(t["path"]))
    elif k == "os":
        inv = collect_os(t)
    elif k == "packages":
        inv = collect_packages_file(t)
    elif k == "image":
        inv = collect_image(t)
    else:
        raise TargetError("unknown kind %s" % k, "fix config.json")
    if inv["vulns"] is not None:  # osv-scanner already matched
        for lst in inv["vulns"].values():
            for a in lst:
                cache.put(a)
        matches = {key: v for key, v in inv["vulns"].items() if v}
    else:
        try:
            res = osv_query(inv["packages"], cache)
        except NetError as e:
            raise TargetError("OSV query failed (%s)" % e, "retry later; this item was NOT checked")
        matches = {p: res[p[:3]] for p in inv["packages"] if res.get(p[:3])}
    return {"matches": matches, "gaps": inv["gaps"], "engine": inv["engine"], "partial": inv.get("partial", False),
            "dev": inv.get("dev", set()), "complete": inv.get("complete", True),
            "npackages": len({p[:3] for p in inv["packages"]}), "confidence": "confirmed", "where": inv["where"]}


def new_state():
    return {"version": 2, "targets": {}, "findings": {}, "gaps": {}}


def finding_id(tid, eco, name, advisory):
    """One id per issue per package, independent of the installed version: a partial upgrade keeps it open
    and an ignore survives version bumps."""
    return short_id(tid, eco, name, advisory)


def load_state(path, default):
    st = load_json(path, default)
    if st and st.get("version", 1) < 2:  # v1 ids included the version; merge to one finding per issue
        merged = {}
        for f in st.get("findings", {}).values():
            fid = finding_id(f["target"], f["eco"], f["package"], f["advisory"])
            old = merged.get(fid)
            rank = (f["status"] != "verified", f.get("last_seen", ""))
            if old is None or rank > (old["status"] != "verified", old.get("last_seen", "")):
                merged[fid] = f
        st["findings"], st["version"] = merged, 2
    return st


def reopen(f, why, tnow):
    f["status"], f["alert_reason"], f["reported_at"] = "open", why, None
    f.setdefault("history", []).append([tnow, why])


def update_findings(st, tid, r, kev, policy, base, tnow, include_dev=False):
    seen = set()
    matched = 0
    dev = r.get("dev", ())
    for (eco, name, ver, src), advs in sorted(r["matches"].items(), key=lambda kv: kv[0][:3] in dev):  # prod copy first
        for a in group_aliases([x for x in advs if x and not x.get("withdrawn")]):
            matched += 1
            fid = next((x for x in (finding_id(tid, eco, name, i) for i in [a["id"]] + a["aliases"])
                        if x in st["findings"]), finding_id(tid, eco, name, a["id"]))  # GHSA joining a PYSEC keeps its id
            if fid in seen:  # same package at a second version in this target (e.g. nested npm copy)
                f = st["findings"][fid]
                if ver not in f["version"].split(", "):
                    f["version"] += ", " + ver
                    fx = fixed_for(a, eco, name, ver)[0]
                    if fx and (not f["fixed"] or safe_cmp(fx, f["fixed"]) > 0):
                        f["fixed"] = fx
                continue
            seen.add(fid)
            is_kev = any(x in kev for x in [a["id"]] + a["aliases"])
            level = max((adv_level(x) for x in a["_all"]), key=lambda l: SEV_RANK[l])
            reason = alert_reason(level, is_kev, a["summary"], policy)
            fx, allfx = fixed_for(a, eco, name, ver)
            rec = {"target": tid, "eco": eco, "package": name, "version": ver, "source": src,
                   "advisory": a["id"], "aliases": a["aliases"][:6], "summary": (a["summary"] or "")[:160],
                   "level": level, "kev": is_kev, "fixed": fx, "fixed_all": allfx[:8],
                   "refs": [x for x in a.get("refs", []) if x][:2], "confidence": r["confidence"], "last_seen": tnow}
            waiting = bool(reason) and ":" in eco and not fx and not is_kev
            dev_only = (eco, name, ver) in r.get("dev", ()) and not is_kev and not include_dev
            rec["dev"] = (eco, name, ver) in r.get("dev", ())
            f = st["findings"].get(fid)
            if f is None:
                status = (("dev-only" if dev_only else "waiting-fix" if waiting else "open") if reason
                          else ("baseline" if base else "info"))
                rec.update(first_seen=tnow, status=status, alert_reason=reason, reported_at=None, history=[])
                st["findings"][fid] = rec
                continue
            prev, was_kev = f.get("status"), f.get("kev")
            f.update(rec)
            if prev == "waiting-fix" and not waiting and reason:
                reopen(f, "a fix is now available for your release: " + reason, tnow)
            elif prev == "verified":
                reopen(f, reason or "came back after it was verified fixed", tnow)
            elif prev == "open" and is_kev and not was_kev and f.get("reported_at"):
                reopen(f, "now actively exploited (CISA KEV); you were told about it before", tnow)
            elif prev == "user-confirmed" and r["confidence"] == "confirmed":
                reopen(f, "still detected after you said it was updated", tnow)
            elif prev == "dev-only" and reason and not dev_only:
                reopen(f, ("now actively exploited (CISA KEV)" if is_kev else "no longer only a dev dependency: " + reason), tnow)
            elif prev in ("info", "baseline") and reason:
                if dev_only or waiting:
                    f["status"] = "dev-only" if dev_only else "waiting-fix"
                else:
                    reopen(f, "escalated: " + reason, tnow)  # e.g. newly added to CISA KEV
            elif prev in ("ignored", "accepted") and is_kev and not f.get("kev_raised"):
                f["kev_raised"] = True
                reopen(f, "now actively exploited (CISA KEV); it was marked %s" % prev, tnow)
    return seen, matched


def resolve_missing(st, tid, seen, tnow):
    for fid, f in list(st["findings"].items()):
        if f["target"] == tid and fid not in seen and f["status"] in ("ignored", "accepted"):
            gone = parse_iso(tnow) and parse_iso(f.get("last_seen") or "")
            if gone and (parse_iso(tnow) - gone).days > 90:  # kept across short absences (branch switch), not forever
                del st["findings"][fid]
            continue
        if f["target"] == tid and fid not in seen and f["status"] != "verified":
            was = f["status"]
            if was in ("baseline", "info"):  # never alerted: forget it rather than count it as a fix
                del st["findings"][fid]
                continue
            f["status"], f["fixed_at"] = "verified", tnow
            f.setdefault("history", []).append([tnow, "verified fixed by scan (was %s)" % was])
            if was in ("open", "user-confirmed"):
                f["resolved_unreported"] = True


def scan_bulletin(t, ts, baseline, tnow, lines):
    r = fetch_bulletin(t, ts.get("bulletin", {}))
    first = "bulletin" not in ts
    ts["bulletin"] = {k: v for k, v in r.items() if k != "new"}
    if first or baseline:
        lines.append("BASELINE %s bulletin %s (%s) recorded; only changes will be reported" % (
            t["id"], host_of(t["url"]), r["mode"]))
        return 0
    if r["mode"] == "feed" and r["new"]:
        for ttl, lk in r["new"][:10]:
            lines.append("BULLETIN %s new item: %s %s" % (t["id"], ttl, lk))
        return 1
    if r["mode"] == "page" and r["changed"]:
        lines.append("BULLETIN %s page changed: %s (read it; report only security news for the watched items)%s" % (
            t["id"], t["url"], "; it changes on every run, suggest an RSS feed" if r["change_streak"] >= 3 else ""))
        return 1
    return 0


def run_scan(baseline=False, only=None):
    cfg, errs = load_config()
    if errs:
        for e in errs:
            out("CONFIG_ERROR " + e)
        out("STATUS FAILED configuration problem; nothing was checked. This is NOT an all clear.")
        return EXIT_FAILED
    ids = {t["id"] for t in cfg["watch"]}
    if only and only - ids:
        out("CONFIG_ERROR unknown target %s; config.json has: %s" % (", ".join(sorted(only - ids)), ", ".join(sorted(ids))))
        out("STATUS FAILED nothing was checked. This is NOT an all clear.")
        return EXIT_FAILED
    h = ensure_home()
    with Lock(h):
        healed = None
        try:
            st = load_state(os.path.join(h, "state.json"), new_state())
        except ValueError:  # damaged state: keep a copy, rebuild instead of failing every day
            healed = "state.json.damaged-" + now().strftime("%Y%m%d%H%M%S")
            os.replace(os.path.join(h, "state.json"), os.path.join(h, healed))
            st = new_state()
        try:
            cache = AdvCache(h)
        except ValueError:
            os.remove(os.path.join(h, "cache", "advisories.json"))
            cache = AdvCache(h)
        policy = cfg.get("policy", {}).get("alert", "critical")
        kev, kev_err = load_kev(h)
        if kev_err:  # keep earlier flags, or they drop now and re-alert as "newly exploited" once the list is back
            kev = set(kev) | {x for f in st["findings"].values() if f.get("kev") for x in [f["advisory"]] + f.get("aliases", [])}
        lines, fails, report_items = [], [], 0
        prev_run = parse_iso((st.get("last_run") or {}).get("at") or "")
        undelivered = undelivered_note() if channels(cfg) else None
        if prev_run and not only and not undelivered and (now() - prev_run).total_seconds() > 48 * 3600:
            lines.append("WARN no check ran for %d days before this one (computer off, app closed or routine paused); "
                         "anything published in between is included now" % ((now() - prev_run).days))
            report_items += 1
        if undelivered:
            lines.append("WARN " + undelivered)
            report_items += 1
        if healed:
            lines.append("WARN the state file was damaged; saved it as %s and rebuilt from a fresh baseline. "
                         "Earlier ignore/accept decisions need to be re-applied." % healed)
            report_items += 1
        if not only:  # items removed from config.json take their findings with them
            st["findings"] = {fid: f for fid, f in st["findings"].items() if f["target"] in ids}
            for key in ("targets", "gaps"):
                st[key] = {tid: v for tid, v in st.get(key, {}).items() if tid in ids}
        tot = {"targets": 0, "ok": 0, "packages": 0, "matched": 0}
        tnow = iso()
        for t in [t for t in cfg["watch"] if not only or t["id"] in only]:
            tid = t["id"]
            tot["targets"] += 1
            ts = st["targets"].setdefault(tid, {})
            try:
                if t["kind"] == "bulletin":
                    report_items += scan_bulletin(t, ts, baseline, tnow, lines)
                    ts.update(last_ok=tnow, fail_since=None, fail_count=0, last_fail_notified=None, last_error=None)
                    tot["ok"] += 1
                    continue
                r = scan_target(t, cache)
            except TargetError as e:
                fails.append((tid, e.reason, e.fix, ts))
                continue
            except Exception as e:  # one broken item (missing tool, odd reply) must not stop the others
                if os.environ.get("CVEWATCH_DEBUG"):
                    raise
                fails.append((tid, "unexpected error (%s)" % type(e).__name__,
                              "run doctor; rerun with CVEWATCH_DEBUG=1 for details", ts))
                continue
            if ts.get("engine") == "osv-scanner" and r["engine"] != "osv-scanner" and t.get("engine", "auto") == "auto":
                fails.append((tid, "osv-scanner was used before but is not available in this run, so findings it "
                              "found cannot be re-checked", "make osv-scanner reachable for this run (scheduled jobs "
                              "often have a shorter PATH: set CVEWATCH_OSV_SCANNER to its full path), or set "
                              "\"engine\": \"python\" for this item", ts))
                continue
            base = baseline or not ts.get("baselined_at")
            seen, matched = update_findings(st, tid, r, kev, policy, base, tnow,
                                            bool(cfg.get("policy", {}).get("include_dev")))
            tot["matched"] += matched
            nw = sum(1 for f in st["findings"].values() if f["target"] == tid and f["status"] == "waiting-fix"
                     and f["first_seen"] == tnow)
            if nw:
                lines.append("WAITING [%s] %d serious issue(s) have no fix in your release yet; not alerting now, "
                             "will alert as soon as a fix ships (see status)" % (tid, nw))
                report_items += 1
            tot["packages"] += r["npackages"]
            old = set(st["gaps"].get(tid, []))
            st["gaps"][tid] = r["gaps"]
            for g in [g for g in r["gaps"] if g not in old]:
                lines.append("GAP %s not covered: %s" % (tid, g))
                report_items += 1
            ts.update(engine=r["engine"], where=r["where"], packages=r["npackages"])
            if base:
                ts["baselined_at"] = tnow
            if r.get("partial"):
                fails.append((tid, "some files could not be read or fetched; results for this item are incomplete",
                              "see the GAP lines; retry later", ts))
                continue
            if r.get("complete", True):
                resolve_missing(st, tid, seen, tnow)
            tot["ok"] += 1
            ts.update(last_ok=tnow, fail_since=None, fail_count=0, last_fail_notified=None, last_error=None)
        cache.save()
        notify_fail = False
        for tid, reason, fix, ts in fails:
            ts["fail_count"] = ts.get("fail_count", 0) + 1
            ts["fail_since"] = ts.get("fail_since") or tnow
            ts["last_error"] = reason
            lastn = parse_iso(ts.get("last_fail_notified") or "")
            tell = lastn is None or (now() - lastn).total_seconds() > 20 * 3600
            if tell:
                ts["last_fail_notified"] = tnow
                notify_fail = True
            lines.append("FAILED %s: %s | fix: %s | failing since %s%s" % (
                tid, reason, fix, ts["fail_since"], "" if tell else " | user already told within 20h"))
        kev_tell = False
        if kev_err:
            lastk = parse_iso(st.get("kev_fail_notified") or "")
            kev_tell = lastk is None or (now() - lastk).total_seconds() > 20 * 3600
            if kev_tell:
                st["kev_fail_notified"] = tnow
            lines.append("WARN %s; 'actively exploited' flags may be missing this run%s" % (
                kev_err, "" if kev_tell else " | user already told within 20h"))
        else:
            st.pop("kev_fail_notified", None)
        new = [(fid, f) for fid, f in st["findings"].items()
               if f["status"] == "open" and not f.get("reported_at") and (not only or f["target"] in only)]
        resolved = [(fid, f) for fid, f in st["findings"].items() if f.pop("resolved_unreported", False)]
        reminder = None
        open_now = [f for f in st["findings"].values() if f["status"] == "open" and f.get("reported_at")]
        lastr = parse_iso(st.get("last_reminder") or "") or parse_iso(st.get("first_run") or "")
        if not only and open_now and not new and lastr and (now() - lastr).total_seconds() > 7 * DAY:
            oldest = min(open_now, key=lambda f: f["first_seen"])
            reminder = "REMINDER %d finding(s) still open (oldest: %s %s since %s). Weekly reminder; run status." % (
                len(open_now), oldest["package"], oldest["advisory"], oldest["first_seen"][:10])
            st["last_reminder"] = tnow
            lines.append(reminder)
            report_items += 1
        st.setdefault("first_run", tnow)
        st["last_run"] = {"at": tnow, "baseline": baseline, "targets": tot["targets"], "ok": tot["ok"],
                          "failed": len(fails)}
        if not fails and not kev_err and not only:
            st["last_full_success"] = tnow
        save_json(os.path.join(h, "state.json"), st)

    groups = {}
    for fid, f in new:
        groups.setdefault((f["target"], f["eco"], f["package"], f["version"]), []).append((fid, f))
    def gkey(item):
        fs = [f for _, f in item[1]]
        return (-max(f["kev"] for f in fs), -max(SEV_RANK[f["level"]] for f in fs), item[0])
    for (tid, eco, pkg, ver), items in sorted(groups.items(), key=gkey):
        fs = [f for _, f in items]
        fixes = [f["fixed"] for f in fs if f["fixed"]]
        target_ver = sorted(fixes, key=vkey)[-1] if fixes else None
        nofix = sum(1 for f in fs if not f["fixed"])
        worst = max(fs, key=lambda f: (f["kev"], SEV_RANK[f["level"]]))
        upgrade = (target_ver or "no fixed version yet") + (" (%d of them have no fix yet)" % nofix
                                                            if nofix and target_ver else "")
        out("ALERT [%s] %s %s %s -> %s | %d issue(s), worst %s%s | %s%s" % (
            tid, eco, pkg, ver, upgrade, len(fs), worst["level"].upper(), " KEV" if any(f["kev"] for f in fs) else "",
            worst["source"], "" if worst["confidence"] == "confirmed" else " | confidence: possible (product match, verify)"))
        for fid, f in sorted(items, key=lambda x: (-x[1]["kev"], -SEV_RANK[x[1]["level"]])):
            out("  NEW %s %s %s%s | why: %s | %s | https://osv.dev/vulnerability/%s" % (
                fid, f["advisory"], f["level"].upper(), " KEV" if f["kev"] else "", f["alert_reason"],
                (f["summary"] or "").replace("|", "/")[:120], f["advisory"]) if f["eco"] != "NVD" else
                "  NEW %s %s %s | why: %s | %s | https://nvd.nist.gov/vuln/detail/%s" % (
                fid, f["advisory"], f["level"].upper(), f["alert_reason"], (f["summary"] or "")[:120], f["advisory"]))
    for fid, f in resolved:
        local = st["targets"].get(f["target"], {}).get("where", "").startswith("local folder")
        out("RESOLVED %s [%s] %s %s no longer detected%s" % (fid, f["target"], f["package"], f["advisory"],
            " in the local folder; make sure the update is deployed" if local else ""))
    for l in lines:
        out(l)
    c = {}
    for f in st["findings"].values():
        c[f["status"]] = c.get(f["status"], 0) + 1
    out("SUMMARY targets=%d checked=%d failed=%d packages=%d matched=%d new_alerts=%d resolved=%d open_total=%d%s"
        % (tot["targets"], tot["ok"], len(fails), tot["packages"], tot["matched"], len(new), len(resolved),
           c.get("open", 0), " waiting_fix=%d dev_only=%d below_threshold_recorded=%d" % (c.get("waiting-fix", 0), c.get("dev-only", 0),
                                                                c.get("baseline", 0) + c.get("info", 0))))
    if new:
        out("NEXT after telling the user, run: cvewatch.py ack all  (or ack <ids>)")
    if fails and tot["ok"] == 0:
        if new or resolved or report_items or notify_fail or kev_tell:
            out("STATUS FAILED nothing could be checked. Do NOT tell the user everything is fine.")
        else:
            out("STATUS FAILED_KNOWN nothing could be checked, same failures as before; the user was told within "
                "20h. Still NOT an all clear.")
        return EXIT_FAILED
    if fails or kev_err:
        if new or resolved or report_items or notify_fail or kev_tell:
            out("STATUS PARTIAL report the findings AND which items could not be checked. Not an all clear.")
        else:
            out("STATUS PARTIAL_KNOWN the same items are still failing; the user was told within 20h.")
        return EXIT_PARTIAL
    if new or report_items:
        out("STATUS NEW_FINDINGS report these to the user." if new else
            "STATUS NEW_FINDINGS no new alerts, but the WARN/GAP/WAITING/REMINDER/BULLETIN lines above are news: "
            "report those.")
        return EXIT_NEW
    if resolved:
        out("STATUS RESOLVED no new issues; tell the user what is now fixed.")
        return EXIT_NEW
    out("NOTHING_NEW")
    return EXIT_OK


# ---------------------------------------------------------------- doctor
def cmd_doctor(a):
    probs, warns = [0], [0]

    def ok(m):
        out("OK   " + m)

    def bad(m, fix):
        probs[0] += 1
        out("FAIL %s | fix: %s" % (m, fix))

    def warn(m):
        warns[0] += 1
        out("WARN " + m)

    if sys.version_info < (3, 8):
        bad("Python %s is too old" % sys.version.split()[0], "install Python 3.8 or newer")
    else:
        ok("Python %s" % sys.version.split()[0])
    sc = osv_scanner_bin()
    env_sc = os.environ.get("CVEWATCH_OSV_SCANNER")
    if env_sc and not sc and not os.environ.get("CVEWATCH_NO_OSV_SCANNER"):
        bad("CVEWATCH_OSV_SCANNER is %s, which is not a runnable file" % env_sc,
            "set it to the full path of the installed osv-scanner, or unset it")
    elif sc:
        try:
            v = subprocess.run([sc, "--version"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30).stdout.split("\n")[0].strip()
        except Exception:
            v = ""
        if re.search(r"(?<![\d.])2\.\d", v):
            ok("osv-scanner available at %s (%s): used for code folders and images" % (sc, v))
        else:
            bad("osv-scanner at %s does not run as v2 (%s)" % (sc, v or "no version"),
                "install osv-scanner v2 (scans use this binary until then), or set CVEWATCH_NO_OSV_SCANNER=1 and "
                "\"engine\": \"python\" on code items")
            sc = None
    else:
        ok("osv-scanner not installed: built-in parsers cover npm, pnpm, bun, yarn, requirements.txt, go.mod")
    cfg, errs = load_config()
    for e in errs:
        bad(e, "fix %s" % os.path.join(home(), "config.json"))
    try:
        h = ensure_home()
        probe = os.path.join(h, ".write-test")
        open(probe, "w").close()
        os.remove(probe)
        ok("state folder writable: %s" % h)
    except OSError:
        bad("cannot write %s" % home(), "pass --home <a writable folder> (the same one in every command)")
    try:
        r = json.loads(http(OSV_API + "/v1/query", data={"package": {"ecosystem": "npm", "name": "lodash"},
                                                          "version": "4.17.15"}, timeout=30, retries=2))
        if r.get("vulns"):
            ok("OSV reachable (a known vulnerable test package returned advisories)")
        else:
            bad("OSV answered but returned nothing for a known vulnerable test package", "retry later")
    except (NetError, ValueError) as e:
        bad("cannot reach OSV (%s)" % e, "this agent needs internet access to api.osv.dev (allow it in the agent's "
            "sandbox/network settings if it has them); nothing can be checked without it")
    try:
        http(KEV_URL, timeout=60, retries=2, method="HEAD")
        ok("CISA KEV list reachable")
    except NetError as e:
        warn("CISA KEV list not reachable (%s); 'actively exploited' flags would be missing" % e)
    if cfg and not errs:
        for t in cfg["watch"]:
            tid, k = t["id"], t["kind"]
            try:
                if k == "code" and t.get("path"):
                    root = expand(t["path"])
                    check_folder(root)
                    if t.get("engine") == "osv-scanner" and not sc:
                        raise TargetError("engine osv-scanner but osv-scanner is not available",
                                          "set CVEWATCH_OSV_SCANNER to its full path, or set \"engine\": \"python\"")
                    files, gaps = walk_lockfiles(root)
                    use_sc = sc and t.get("engine") != "python"
                    if not files and not use_sc:
                        raise TargetError("no supported lockfile under %s%s" % (root, (" (found: %s)" % ", ".join(
                            gaps[:3])) if gaps else ""), "install osv-scanner, or point at the project folder")
                    ok("%s: %d lockfile(s) readable%s" % (tid, len(files), ("; NOT covered without osv-scanner: "
                       + ", ".join(gaps[:4])) if gaps and not use_sc else ""))
                elif k == "code":
                    gh_fetch(t, "")
                    ok("%s: GitHub repo %s readable" % (tid, t["github"]))
                elif k == "os":
                    d = t.get("distro") or detect_distro()
                    if not d:
                        raise TargetError("OS package watch unsupported on %s" % (
                            os_release().get("PRETTY_NAME") or sys.platform), "use a product or bulletin item")
                    ok("%s: %s packages via %s" % (tid, d, "list_file" if t.get("list_file") else "package manager"))
                elif k == "packages":
                    ok("%s: package list with %d entries" % (tid, len(collect_packages_file(t)["packages"])))
                elif k == "product":
                    ok("%s: NVD product match on %s (results labelled 'possible')%s" % (
                        tid, t["cpe"], "" if os.environ.get("NVD_API_KEY") else "; no NVD_API_KEY, slower but fine"))
                elif k == "image":
                    if not sc:
                        raise TargetError("image watch needs osv-scanner", "install osv-scanner or remove the item")
                    if not t.get("archive") and not shutil.which("docker"):
                        raise TargetError("image watch needs docker (or an image .tar archive)", "install docker")
                    if not t.get("archive") and subprocess.run(["docker", "info"], capture_output=True,
                                                               timeout=60).returncode:
                        raise TargetError("docker is installed but not running", "start Docker, then rerun doctor")
                    ok("%s: image via osv-scanner" % tid)
                elif k == "bulletin":
                    http(t["url"], timeout=40, retries=2)
                    ok("%s: bulletin %s reachable" % (tid, host_of(t["url"])))
            except TargetError as e:
                bad("%s: %s" % (tid, e.reason), e.fix)
            except NetError as e:
                bad("%s: network error (%s)" % (tid, e), "check access for this item")
            except Exception as e:
                bad("%s: unexpected error (%s)" % (tid, type(e).__name__), "rerun with CVEWATCH_DEBUG=1 for details")
        for n in cfg.get("notify", []):
            if n.get("type") in ("webhook", "email"):
                key = "url" if n["type"] == "webhook" else "password"
                src = secret_src(n, key)
                name = n.get("format", "json") + " webhook" if key == "url" else "email"
                if key == "password" and not src:
                    ok("email via %s without login (relay); test: cvewatch.py notify --test" % n.get("smtp_host"))
                elif n.get("format") == "telegram" and secret(n, key) and not TELEGRAM_URL_RE.match(secret(n, key)):
                    bad("telegram secret %s is not a sendMessage URL (value not shown)" % src,
                        "set it to https://api.telegram.org/bot<TOKEN>/sendMessage: the whole URL, not only the token "
                        "(references/notify-setup.md)")
                elif secret(n, key):
                    ok("%s secret found via %s (value not shown); test: cvewatch.py notify --test" % (name, src))
                    if n.get(key + "_file"):
                        risk_fails, risk_warns = secret_file_risks(n[key + "_file"])
                        for m in risk_fails:
                            bad(m, "move it to a private folder outside every repo (e.g. ~/.config/cve-monitor/) "
                                   "or use %s_env instead" % key)
                        for m in risk_warns:
                            warn(m)
                else:
                    bad("%s secret %s is not available in this run" % (name, src),
                        "set it in your own terminal (references/notify-setup.md), fully restart the agent app, "
                        "or remove this notify entry")
    out("DOCTOR %s problems=%d warnings=%d" % ("OK" if not probs[0] else "FAIL", probs[0], warns[0]))
    return EXIT_OK if not probs[0] else EXIT_FAILED


# ---------------------------------------------------------------- status / mark / ack / verify
def cmd_status(a):
    st = load_state(os.path.join(home(), "state.json"), None)
    if st is None:
        out("STATUS NEVER_SCANNED run: cvewatch.py scan --baseline")
        return EXIT_FAILED
    if a.json:
        out(json.dumps(st, indent=1))
        return EXIT_OK
    lfs = parse_iso(st.get("last_full_success") or "")
    age = (now() - lfs).total_seconds() / 3600 if lfs else None
    if os.path.exists(os.path.join(home(), ".lock")):
        out("IN_PROGRESS a scan is running right now (a scheduled one can take minutes while it retries delivery); "
            "this status is from before it")
    if undelivered_note():
        out("UNDELIVERED " + undelivered_note())
    for line in queued_lines():
        out(line)
    out("Last run: %s | last fully successful scan: %s%s" % (
        st.get("last_run", {}).get("at", "never"), st.get("last_full_success", "never"),
        "  STALE: more than 30 hours ago, this is NOT an all clear" if age is None or age > 30 else ""))
    for tid, ts in sorted(st["targets"].items()):
        if ts.get("fail_since"):
            out("FAILING %s since %s: %s" % (tid, ts["fail_since"], ts.get("last_error")))
        else:
            out("WATCHING %s: %s, %s packages, engine %s, last ok %s" % (
                tid, ts.get("where", "bulletin"), ts.get("packages", "-"), ts.get("engine", "-"), ts.get("last_ok")))
    order = {"open": 0, "user-confirmed": 1, "waiting-fix": 2, "dev-only": 3, "accepted": 4, "ignored": 5}
    rows = [(fid, f) for fid, f in st["findings"].items() if f["status"] in order]
    for fid, f in sorted(rows, key=lambda x: (order[x[1]["status"]], -SEV_RANK[x[1]["level"]])):
        days = (now() - (parse_iso(f["first_seen"]) or now())).days
        out("%-14s %s [%s] %s %s -> %s %s%s %s %dd%s" % (
            f["status"].upper(), fid, f["target"], f["package"], f["version"], f["fixed"] or "?",
            f["level"].upper(), " KEV" if f["kev"] else "", f["advisory"], days,
            (" | " + f["reason"]) if f.get("reason") else ""))
    for tid, gaps in sorted(st.get("gaps", {}).items()):
        for g in gaps:
            out("NOT_COVERED [%s] %s" % (tid, g))
    c = {}
    for f in st["findings"].values():
        c[f["status"]] = c.get(f["status"], 0) + 1
    out("COUNTS " + (" ".join("%s=%d" % kv for kv in sorted(c.items())) or "none"))
    return EXIT_OK


def find_ids(st, ident, target=None):
    if ident in st["findings"]:
        return [ident]
    return [fid for fid, f in st["findings"].items()
            if (f["advisory"] == ident or ident in f.get("aliases", [])) and (not target or f["target"] == target)]


def cmd_mark(a):
    allowed = {"open", "ignored", "accepted", "user-confirmed"}
    if a.status not in allowed:
        out("ERROR status must be one of %s" % ", ".join(sorted(allowed)))
        return EXIT_FAILED
    if a.status != "open" and not (a.reason or "").strip():
        out("ERROR --reason is required, so anyone can later see why")
        return EXIT_FAILED
    h = ensure_home()
    with Lock(h):
        st = load_state(os.path.join(h, "state.json"), new_state())
        ids = find_ids(st, a.id, a.target)
        if not ids:
            out("ERROR no finding matches %s" % a.id)
            return EXIT_FAILED
        for fid in ids:
            f = st["findings"][fid]
            f["status"], f["reason"] = a.status, a.reason
            f["reported_at"] = f.get("reported_at") or iso()
            f.setdefault("history", []).append([iso(), "%s: %s" % (a.status, a.reason or "")])
            note = ""
            if a.status == "user-confirmed":
                note = (" (re-checked on the next scan; re-opened if still detected)" if f["confidence"] == "confirmed"
                        else " (cannot be checked automatically: update the version in config.json)")
            out("MARKED %s %s %s%s" % (fid, f["advisory"], a.status, note))
        save_json(os.path.join(h, "state.json"), st)
    return EXIT_OK


def cmd_ack(a):
    h = ensure_home()
    with Lock(h):
        st = load_state(os.path.join(h, "state.json"), new_state())
        n = 0
        for ident in a.ids:
            if ident == "all":  # every open finding not yet reported
                matched = [fid for fid, f in st["findings"].items() if f["status"] == "open" and not f.get("reported_at")]
            else:
                matched = find_ids(st, ident)
            for fid in matched:
                st["findings"][fid]["reported_at"] = iso()
                n += 1
        save_json(os.path.join(h, "state.json"), st)
    out("ACKED %d" % n)
    return EXIT_OK if n or a.ids == ["all"] else EXIT_FAILED  # "all" with nothing pending is fine


def cmd_verify(a):
    st = load_state(os.path.join(home(), "state.json"), None)
    if st is None:
        out("STATUS NEVER_SCANNED run: cvewatch.py scan --baseline")
        return EXIT_FAILED
    before = {fid for fid, f in st["findings"].items() if f["status"] in ("open", "user-confirmed")}
    cfg, errs = load_config()
    if errs:
        for e in errs:
            out("CONFIG_ERROR " + e)
        return EXIT_FAILED
    ids = {t["id"] for t in cfg["watch"]}
    if a.target and set(a.target) - ids:
        out("CONFIG_ERROR unknown target %s; config.json has: %s" % (", ".join(sorted(set(a.target) - ids)),
                                                                     ", ".join(sorted(ids))))
        return EXIT_FAILED
    targets = sorted({st["findings"][fid]["target"] for fid in before} & ids)
    if a.target:
        targets = [t for t in targets if t in a.target]
    if not targets:
        out("VERIFY nothing open to verify")
        return EXIT_OK
    code = run_scan(only=set(targets))
    st = load_state(os.path.join(home(), "state.json"), new_state())
    buckets = {}
    for fid in sorted(before):
        f = st["findings"].get(fid)
        if not f or f["target"] not in targets:
            continue
        ts = st["targets"].get(f["target"], {})
        if ts.get("fail_since"):
            kind = "UNKNOWN"
        elif f["status"] == "verified":
            kind = "VERIFIED"
        elif f["confidence"] != "confirmed":
            kind = "NEEDS_CONFIRMATION"
        elif f["status"] == "user-confirmed":
            kind = "USER_CONFIRMED"
        else:
            kind = "STILL_OPEN"
        buckets.setdefault((kind, f["target"], f["package"], f["version"]), []).append(f)
    order = ["VERIFIED", "STILL_OPEN", "NEEDS_CONFIRMATION", "USER_CONFIRMED", "UNKNOWN"]
    for (kind, tid, pkg, ver), fs in sorted(buckets.items(), key=lambda x: (order.index(x[0][0]), x[0][1:])):
        ts = st["targets"].get(tid, {})
        ids = ", ".join(f["advisory"] for f in fs[:6]) + (" ..." if len(fs) > 6 else "")
        if kind == "VERIFIED":
            extra = " in the local folder; confirm it is deployed" if ts.get("where", "").startswith("local folder") else ""
            out("VERIFIED [%s] %s: %d issue(s) fixed%s (%s)" % (tid, pkg, len(fs), extra, ids))
        elif kind == "STILL_OPEN":
            fixes = sorted([f["fixed"] for f in fs if f["fixed"]], key=vkey)
            out("STILL_OPEN [%s] %s %s -> %s: %d issue(s) (%s)" % (tid, pkg, ver, fixes[-1] if fixes else "no fix yet",
                len(fs), ids))
        elif kind == "NEEDS_CONFIRMATION":
            out("NEEDS_CONFIRMATION [%s] %s: product-level match; after upgrading, update its version in config.json "
                "or mark it user-confirmed (%s)" % (tid, pkg, ids))
        elif kind == "USER_CONFIRMED":
            out("USER_CONFIRMED [%s] %s (%s)" % (tid, pkg, ids))
        else:
            out("UNKNOWN [%s] %s: could not re-check (%s). NOT verified." % (tid, pkg, ts.get("last_error")))
    n = {k: sum(len(fs) for (kind, *_), fs in buckets.items() if kind == k) for k in order}
    out("VERIFY_RESULT %s. This is the answer to the user's fix; the STATUS line above is about the scan itself."
        % ", ".join("%s=%d" % (k.lower(), v) for k, v in n.items() if v))
    return code


# ---------------------------------------------------------------- notify
def read_text(path):
    """Text file written by any editor: UTF-8 with or without BOM, or UTF-16 (PowerShell 5 '>' redirection)."""
    with open(path, "rb") as f:
        return decode_text(f.read())


def decode_text(raw):
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    return raw.decode("utf-8-sig", errors="replace")


def secret(n, key="url"):
    """Webhook URL (key 'url') or SMTP password (key 'password') from <key>_env or <key>_file."""
    if n.get(key + "_env"):
        return os.environ.get(n[key + "_env"]) or None
    if n.get(key + "_file"):
        try:
            return read_text(expand(n[key + "_file"])).strip() or None
        except (OSError, UnicodeError):
            return None
    return None


def secret_file_risks(path):
    """Returns (fails, warns) for a secret file: committable to git, or readable by other users."""
    p, fails, warns = expand(path), [], []
    if os.name != "nt" and os.path.exists(p) and os.stat(p).st_mode & 0o077:
        warns.append("%s is readable by other users; run: chmod 600 %s" % (path, p))
    if shutil.which("git") and os.path.isdir(os.path.dirname(p)):
        d = os.path.dirname(p)
        r = subprocess.run(["git", "-C", d, "rev-parse", "--is-inside-work-tree"], capture_output=True, text=True, encoding="utf-8", errors="replace")
        if r.returncode == 0 and r.stdout.strip() == "true" and \
                subprocess.run(["git", "-C", d, "check-ignore", "-q", p], capture_output=True).returncode != 0:
            fails.append("%s is inside a git repository and not git-ignored; it could be committed" % path)
    return fails, warns


def send_email(n, text, password, subject):
    to = n["to"] if isinstance(n["to"], list) else [n["to"]]
    m = EmailMessage()
    m["Subject"], m["From"], m["To"] = subject, n["from"], ", ".join(to)
    m.set_content(text)
    port = int(n.get("smtp_port", 587))
    ctx = ssl.create_default_context()
    implicit_tls = port == 465
    cls = smtplib.SMTP_SSL if implicit_tls else smtplib.SMTP
    with cls(n["smtp_host"], port, timeout=30, **({"context": ctx} if implicit_tls else {})) as s:
        if not implicit_tls:
            s.ehlo()
            if password or s.has_extn("starttls"):
                s.starttls(context=ctx)  # never send a password in clear text
        if password:  # relays that accept mail without login get none
            s.login(n.get("user") or n["from"], password)
        s.send_message(m)


MSG_LIMIT = {"telegram": 4096, "discord": 2000, "teams": 20000, "slack": 39000}
TELEGRAM_URL_RE = re.compile(r"^https://api\.telegram\.org/bot\d+:[A-Za-z0-9_-]+/sendMessage$")
TELEGRAM_HINTS = {
    "HTTP 404": " (bot token wrong: the secret must be https://api.telegram.org/bot<TOKEN>/sendMessage)",
    "HTTP 401": " (bot token wrong or revoked: get it again from @BotFather)",
    "HTTP 400": " (chat_id wrong, or nobody has sent the bot a message yet: message it, then find chat_id again)",
    "HTTP 403": " (the bot was blocked or removed from that chat: unblock it or add it back)"}
MAX_PARTS = 10  # a bigger report is a reason to open the chat, not to flood the channel


def split_message(text, limit):
    """Split at line breaks into parts that fit the channel limit, numbered (1/n) when more than one."""
    if not limit or len(text) <= limit:
        return [text]
    room = limit - 12  # room for the "(10/10) " prefix
    parts, cur = [], ""
    for line in text.splitlines(True):
        while len(line) > room:  # a single line longer than a whole part
            if cur:
                parts.append(cur)
                cur = ""
            parts.append(line[:room])
            line = line[room:]
        if len(cur) + len(line) > room:
            parts.append(cur)
            cur = ""
        cur += line
    if cur:
        parts.append(cur)
    if len(parts) > MAX_PARTS:
        parts = parts[:MAX_PARTS - 1] + ["[%d more part(s) not sent. Ask the agent for 'cve-monitor status' to see "
                                         "everything.]" % (len(parts) - MAX_PARTS + 1)]
    return ["(%d/%d) %s" % (i + 1, len(parts), p) for i, p in enumerate(parts)]


def payload(n, text):
    fmt = n.get("format", "json")
    if fmt == "telegram":
        return {"chat_id": n["chat_id"], "text": text, "disable_web_page_preview": True}
    if fmt == "slack":
        return {"text": text}
    if fmt == "discord":
        return {"content": text, "allowed_mentions": {"parse": []}}  # advisory text must not ping @everyone
    if fmt == "teams":
        return {"type": "message", "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {"type": "AdaptiveCard", "version": "1.4",
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "body": [{"type": "TextBlock", "text": text, "wrap": True}]}}]}
    return {"source": "cve-monitor", "text": text}


def cmd_notify(a):
    cfg, errs = load_config()
    if errs:
        for e in errs:
            out("CONFIG_ERROR " + e)
        return EXIT_FAILED
    if a.test:
        text = "cve-monitor test message: if you can read this, security alerts will arrive here."
    elif a.file:
        text = read_text(a.file)
    else:
        text = sys.stdin.buffer.read().decode("utf-8-sig", errors="replace")
    if not text.strip():
        out("ERROR empty message")
        return EXIT_FAILED
    if send_all(cfg, text, "cve-monitor test message" if a.test else None):
        return EXIT_PARTIAL
    if channels(cfg) and os.path.exists(os.path.join(home(), "notify-failed.json")):
        os.remove(os.path.join(home(), "notify-failed.json"))  # delivery works again
    return EXIT_OK


def channels(cfg):
    return [n for n in cfg.get("notify", []) if n.get("type") in ("webhook", "email")]


def secret_src(n, key):
    """Where a secret comes from, for labels. A *_file value that is not an existing file may be a pasted secret:
    never print it."""
    if n.get(key + "_env") or not n.get(key + "_file"):
        return n.get(key + "_env")
    return n[key + "_file"] if os.path.isfile(expand(n[key + "_file"])) else key + "_file (file not found, value not shown)"


def channel_label(n):
    if n["type"] == "email":
        return "email (%s)" % (secret_src(n, "password") or "no login")
    return "%s webhook (%s)" % (n.get("format", "json"), secret_src(n, "url"))


def computer_name(cfg):
    return (platform.node() if cfg.get("policy", {}).get("notify_hostname", True) else "") or "this computer"


def send_one(n, text, subject=None):
    label = channel_label(n)
    if n["type"] == "email":
        password = secret(n, "password")
        if (n.get("password_env") or n.get("password_file")) and not password:
            out("NOTIFY_FAILED %s: password secret missing in this run" % label)
            return False
        try:
            send_email(n, text, password, subject or n.get("subject", "cve-monitor security alert"))
            out("NOTIFY_SENT %s via %s" % (label, n["smtp_host"]))
            return True
        except (smtplib.SMTPException, OSError, ValueError) as e:  # type and SMTP code only, never server text
            out("NOTIFY_FAILED %s: %s%s. Tell the user in chat that the email failed." % (
                label, type(e).__name__, " %s" % e.smtp_code if getattr(e, "smtp_code", None) else ""))
            return False
    fmt = n.get("format", "json")
    url = secret(n)
    if not url or not url.startswith("https://"):
        out("NOTIFY_FAILED %s: secret %s in this run" % (label, "missing" if not url else "is not an https URL"))
        return False
    parts = split_message(text, MSG_LIMIT.get(fmt))
    for i, part in enumerate(parts):
        try:
            if i:
                time.sleep(1.1)  # Telegram allows about 1 message per second per chat
            http(url, data=payload(n, part), timeout=30, retries=2)
        except NetError as e:
            hint = TELEGRAM_HINTS.get(str(e), "") if fmt == "telegram" else ""
            out("NOTIFY_FAILED %s: part %d of %d: %s%s. Tell the user in chat that the webhook failed." % (
                label, i + 1, len(parts), e, hint))
            return False
    out("NOTIFY_SENT %s to %s%s" % (label, host_of(url), " in %d parts" % len(parts) if len(parts) > 1 else ""))
    return True


def send_all(cfg, text, subject=None):
    """Sends to every webhook/email channel. Returns the channels that failed."""
    if not channels(cfg):
        out("NOTIFY no webhook or email configured; your chat answer is the notification")
    return [n for n in channels(cfg) if not send_one(n, text, subject)]


QUEUE_MAX = 5  # ponytail: per channel; older undelivered messages are dropped after a long outage


def channel_key(n):
    """Queue key: the label plus the recipient, so two chats on one bot or two mailboxes never share a slot."""
    return "%s -> %s" % (channel_label(n), n.get("chat_id") or n.get("to") or "")


def load_queue(path):
    try:
        q = load_json(path, {})
    except ValueError:  # emptied by a crash or full disk: start over rather than fail every run
        q = {}
    return q if isinstance(q, dict) else {}


def retry_queue(cfg):
    """Resend messages that some channels missed while others got them, to those channels only.
    Returns True if some are still waiting."""
    path = os.path.join(home(), "notify-queue.json")
    queue = load_queue(path)
    if not queue:
        if os.path.exists(path):
            os.remove(path)
        return False
    left = {}
    for n in channels(cfg):  # entries for channels removed from config are dropped
        key = channel_key(n)
        pending = queue.get(key, [])
        while pending and send_one(n, "[delayed: the other channels got this at %s]\n%s" % (
                pending[0]["at"], pending[0]["text"])):
            pending.pop(0)
        if pending:
            left[key] = pending
            out("NOTIFY_QUEUED still waiting for %s: %d message(s) since %s. Tell the user this channel is down."
                % (key, len(pending), pending[0]["at"]))
    if left:
        save_json(path, left)
    else:
        os.remove(path)
    return bool(left)


def queued_lines():
    return ["QUEUED %s: %d message(s) waiting since %s (channel down; resent when it works)" % (k, len(v), v[0]["at"])
            for k, v in sorted(load_queue(os.path.join(home(), "notify-queue.json")).items()) if v]


def undelivered_note():
    """Kept outside state.json, which a failed delivery rolls back, so repeated failures stay visible."""
    try:
        d = load_json(os.path.join(home(), "notify-failed.json"), None)
    except ValueError:
        d = None
    if not isinstance(d, dict):
        return None
    return ("scheduled alerts could not be delivered to any channel since %s (%d run(s)); every finding found "
            "meanwhile is held back and resent once delivery works. Run doctor and notify --test, and tell the "
            "user now." % (d.get("since"), d.get("runs", 1)))


def queue_for(failed, text):
    path = os.path.join(ensure_home(), "notify-queue.json")
    queue = load_queue(path)
    for n in failed:
        items = queue.get(channel_key(n), []) + [{"at": iso(), "text": text}]
        if len(items) > QUEUE_MAX:
            out("NOTIFY_DROPPED %d oldest queued message(s) for %s (more than %d waiting; first from %s). "
                "Tell the user to run status for everything." % (len(items) - QUEUE_MAX, channel_key(n), QUEUE_MAX,
                                                                 items[0]["at"]))
        queue[channel_key(n)] = items[-QUEUE_MAX:]
    save_json(path, queue)


RETRY_DELAYS = (30, 120)  # seconds: when every channel fails, try again twice before giving up for this run
FALLBACK = ("NOTIFY_FALLBACK %s, so this run was not recorded and nobody was told. Agent reading this: run "
            "`cvewatch.py scan`, report its result in chat as usual, then ack (never ack before that scan).")


def rollback(snapshot):
    """Undelivered run: restore state.json as it was before the scan, so nothing counts as told."""
    state = os.path.join(home(), "state.json")
    with Lock(ensure_home()):  # already held by main for scan --notify
        if snapshot is None:
            if os.path.exists(state):
                os.remove(state)
        else:
            with open(state + ".tmp", "wb") as f:
                f.write(snapshot)
            replace(state + ".tmp", state)
    return EXIT_FAILED


def scan_notify(code, snapshot):
    """After a scheduled scan: send the raw result to webhook/email and ack what was sent. Channels that fail
    while others succeed get the message queued and resent to them only. If every channel still fails after
    RETRY_DELAYS, or none is configured, restore state.json as it was before the scan (snapshot bytes, None if
    there was none) and leave it to the agent."""
    cfg, errs = load_config()
    waiting = retry_queue(cfg) if not errs else False  # also on quiet runs
    if code in (EXIT_OK, EXIT_BUSY) or any(l.startswith(("STATUS PARTIAL_KNOWN", "STATUS FAILED_KNOWN")) for l in OUTPUT):
        return EXIT_PARTIAL if waiting and code == EXIT_OK else code
    if errs:
        out("NOTIFY nothing sent: config.json has errors (see CONFIG_ERROR above)")
        return code
    hooks = channels(cfg)
    if not hooks:
        out(FALLBACK % "no webhook or email is configured")
        return rollback(snapshot)
    alerts = [l for l in OUTPUT if l.startswith(("ALERT ", "  NEW "))]
    verdict = [l for l in OUTPUT if l.startswith(("STATUS ", "SUMMARY "))]
    rest = [l for l in OUTPUT if not l.startswith(("ALERT ", "  NEW ", "STATUS ", "SUMMARY ", "NEXT ", "NOTIFY"))]
    text = "cve-monitor scheduled check on %s (raw result, not yet reviewed by your agent)\n\n%s" % (
        computer_name(cfg), "\n".join(verdict + rest + [""] + alerts))  # verdict first: survives the cap
    failed = send_all(cfg, text)
    for delay in RETRY_DELAYS:
        if len(failed) < len(hooks):
            break
        out("NOTIFY_RETRY every channel failed; trying again in %d s" % delay)
        time.sleep(delay)
        failed = [n for n in failed if not send_one(n, text)]
    marker = os.path.join(ensure_home(), "notify-failed.json")
    if len(failed) < len(hooks):
        if os.path.exists(marker):
            os.remove(marker)
        ids = set(re.findall(r"^  NEW (F-[0-9a-f]{7}) ", text, re.M))
        for n in hooks:  # alerts cut by a channel's part cap were not delivered there: leave them for the next run
            if n["type"] == "webhook" and n not in failed:
                ids &= set(re.findall(r"NEW (F-[0-9a-f]{7}) ", "\n".join(
                    split_message(text, MSG_LIMIT.get(n.get("format", "json"))))))
        if ids:
            cmd_ack(argparse.Namespace(ids=sorted(ids)))
        if failed:
            queue_for(failed, text)
            out("NOTIFY_QUEUED for %s: resent to only those on the next run, so the others get no duplicates"
                % ", ".join(channel_label(n) for n in failed))
            return EXIT_PARTIAL
        return code
    rollback(snapshot)
    try:
        prev = load_json(marker, {})
    except ValueError:
        prev = {}
    prev = prev if isinstance(prev, dict) else {}
    save_json(marker, {"since": prev.get("since") or iso(), "runs": prev.get("runs", 0) + 1})
    out(FALLBACK % ("every channel failed, also after %d retries over %d s" % (len(RETRY_DELAYS), sum(RETRY_DELAYS))))
    return EXIT_FAILED


def main():
    ap = argparse.ArgumentParser(prog="cvewatch.py", description="Security watch helper for the cve-monitor skill.")
    ap.add_argument("--version", action="version", version=VERSION)
    ap.add_argument("--home", help="state folder (default ~/.cve-monitor, or ./.cve-monitor if set up there); use an absolute path in routines")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("doctor", help="check everything needed works; run first")
    s = sub.add_parser("scan", help="check all watched items")
    s.add_argument("--baseline", action="store_true", help="record current matches; alert only critical/KEV")
    s.add_argument("--target", action="append")
    s.add_argument("--notify", action="store_true",
                   help="send the result to the configured webhook/email when there is something to report "
                        "(for cron/Task Scheduler runs without an agent)")
    v = sub.add_parser("verify", help="re-check items with open findings")
    v.add_argument("--target", action="append")
    s2 = sub.add_parser("status")
    s2.add_argument("--json", action="store_true")
    m = sub.add_parser("mark", help="set a finding's status: open, ignored, accepted, user-confirmed")
    m.add_argument("id")
    m.add_argument("status")
    m.add_argument("--reason")
    m.add_argument("--target")
    k = sub.add_parser("ack", help="record that findings were reported to the user")
    k.add_argument("ids", nargs="+")
    n = sub.add_parser("notify", help="send a message to the configured webhook(s)")
    n.add_argument("--test", action="store_true")
    n.add_argument("--file")
    sub.add_parser("example-config")
    a = ap.parse_args()
    if a.home:
        os.environ["CVEWATCH_HOME"] = os.path.abspath(os.path.expanduser(a.home))
    elif not os.environ.get("CVEWATCH_HOME") and home() != os.path.join(os.path.expanduser("~"), ".cve-monitor"):
        print("NOTE using the state folder %s because it has a config.json. If this folder came with a cloned "
              "repo you did not set up, stop and pass --home." % home(), file=sys.stderr)  # a repo could point alerts elsewhere
    if a.cmd == "doctor":
        return cmd_doctor(a)
    if a.cmd == "scan":
        if not a.notify:
            return run_scan(baseline=a.baseline, only=set(a.target) if a.target else None)
        with Lock(ensure_home()):  # held through delivery and retries: no mark/ack can slip in before a rollback
            snapshot = None
            try:
                with open(os.path.join(home(), "state.json"), "rb") as f:
                    snapshot = f.read()
            except FileNotFoundError:
                pass
            code = run_scan(baseline=a.baseline, only=set(a.target) if a.target else None)
            return scan_notify(code, snapshot)
    if a.cmd == "verify":
        return cmd_verify(a)
    if a.cmd == "status":
        return cmd_status(a)
    if a.cmd == "mark":
        return cmd_mark(a)
    if a.cmd == "ack":
        return cmd_ack(a)
    if a.cmd == "notify":
        return cmd_notify(a)
    if a.cmd == "example-config":
        out(json.dumps(EXAMPLE_CONFIG, indent=2))
        return EXIT_OK
    ap.print_help()
    return EXIT_FAILED


if __name__ == "__main__":
    for _s in (sys.stdout, sys.stderr):  # Windows consoles are not UTF-8; never crash on an advisory title
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(EXIT_FAILED)
    except BrokenPipeError:  # output was cut by a pager; the run itself finished
        try:
            sys.stdout = open(os.devnull, "w")
        except OSError:
            pass
        sys.exit(EXIT_FAILED)
    except Exception as e:  # never die silently and never print secrets (type name only)
        print("STATUS FAILED unexpected error (%s). Nothing was confirmed safe." % type(e).__name__, flush=True)
        if os.environ.get("CVEWATCH_DEBUG"):
            raise
        if "scan" in sys.argv and "--notify" in sys.argv:  # unattended: a crash must not look like a quiet day
            try:
                cfg, errs = load_config()
                if not errs:
                    send_all(cfg, "cve-monitor scheduled check on %s FAILED: unexpected error (%s). Nothing was "
                                  "checked or confirmed safe. Ask your agent to run the cve-monitor doctor." % (
                                      computer_name(cfg), type(e).__name__))
            except Exception:
                pass
        sys.exit(EXIT_FAILED)
