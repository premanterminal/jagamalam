"""Queue findings and deliver what is due."""
import contextlib
import datetime
import json
import os
import sys
import time
import urllib.request

from . import channels, core, vigil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def state_path():
    return os.environ.get("JAGAMALAM_STATE") or os.path.join(ROOT, ".jagamalam-state.json")


def load():
    path = state_path()
    try:
        with open(path) as handle:
            data = json.load(handle)
        if isinstance(data.get("sent"), dict) and isinstance(data.get("queue"), dict):
            return data
    except FileNotFoundError:
        return {"sent": {}, "queue": {}}
    except (ValueError, AttributeError):
        pass
    os.replace(path, path + ".damaged")
    print("state file was damaged; saved as .damaged, alerts may repeat", file=sys.stderr)
    return {"sent": {}, "queue": {}}


def save(state):
    with open(state_path() + ".tmp", "w") as handle:
        json.dump(state, handle)
    os.replace(state_path() + ".tmp", state_path())


@contextlib.contextmanager
def lock():
    """One run at a time. A lock older than an hour is left over from a crash."""
    path = state_path() + ".lock"
    with contextlib.suppress(FileNotFoundError):
        if time.time() - os.path.getmtime(path) > 3600:
            os.remove(path)
    try:
        os.close(os.open(path, os.O_CREAT | os.O_EXCL))
    except FileExistsError:
        sys.exit("another jagamalam run is busy")
    try:
        yield
    finally:
        os.remove(path)


def update_queue(findings, state, source=None):
    """Newest data wins. With a source, its queued entries that are gone are dropped."""
    fresh = {core.key(f): {**f, **({"source": source} if source else {})} for f in findings}
    bases = {k.rsplit("|", 1)[0] for k in fresh}
    for k, old in list(state["queue"].items()):
        if k not in fresh and (k.rsplit("|", 1)[0] in bases or (source and old.get("source") == source)):
            del state["queue"][k]
    state["queue"].update(fresh)


def run(findings, state, senders, hour, digest=False, source=None):
    """Queue new findings, then send what is due. Returns the channels that failed."""
    update_queue(findings, state, source)
    quiet = core.is_quiet(hour, int(os.environ.get("QUIET_START", 22)), int(os.environ.get("QUIET_END", 7)))
    failed = set()
    for name, send in senders.items():
        due = [(k, f) for k, f in sorted(state["queue"].items(), key=lambda kv: core.priority(kv[1]))
               if name not in state["sent"].get(k, [])
               and (digest or core.priority(f) == "P1" or (core.priority(f) == "P2" and not quiet))]
        # Small batches, so no channel cuts a finding off.
        for i in range(0, len(due), 2):
            batch = due[i:i + 2]
            title = "Laporan ronda jagamalam" if digest else "Alert jagamalam"
            try:
                send("\n".join([title] + [core.render(f) for _, f in batch]))
            except Exception as error:  # one broken channel must not stop the others
                print(f"{name}: {type(error).__name__}", file=sys.stderr)
                failed.add(name)
                break
            for k, _ in batch:
                state["sent"].setdefault(k, []).append(name)
    for k in list(state["queue"]):
        if senders and set(senders) <= set(state["sent"].get(k, [])):
            del state["queue"][k]
    return failed


def heartbeat():
    """Dead man's switch: an external service alerts you when these pings stop."""
    if os.environ.get("HEARTBEAT_URL"):
        urllib.request.urlopen(os.environ["HEARTBEAT_URL"], timeout=15).close()


def deliver(findings, digest=False, source=None):
    """Lock, send to chat and Vigil, save. Returns True when everything worked."""
    senders = channels.configured()
    if not senders:
        sys.exit("No channel configured. See .env.example")
    with lock():
        state = load()
        failed = run(findings, state, senders, datetime.datetime.now().hour, digest, source)
        save(state)
        if vigil.configured():
            try:
                vigil.push(findings, state)
            except Exception as error:
                print(f"vigil: {type(error).__name__}", file=sys.stderr)
                failed.add("vigil")
            save(state)
    return not failed
