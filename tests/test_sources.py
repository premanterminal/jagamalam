import os
import tempfile
import unittest
from unittest import mock

from jagamalam import notify, sources, vigil


class Tests(unittest.TestCase):
    def test_cve_state_only_open(self):
        base = {"advisory": "GHSA-x", "aliases": ["CVE-2026-1"], "target": "web", "package": "p",
                "version": "1", "level": "critical", "kev": True}
        out = sources.from_cve_state({"findings": {"a": {**base, "status": "open"},
                                                   "b": {**base, "status": "ignored"}}})
        self.assertEqual([f["id"] for f in out], ["CVE-2026-1"])

    def test_escalation_and_resolved_leave_no_stale_queue(self):
        state = {"sent": {}, "queue": {}}
        item = {"id": "A", "severity": "high"}
        notify.update_queue([item], state, "cve")
        notify.update_queue([{**item, "kev": True}], state, "cve")
        self.assertEqual(len(state["queue"]), 1)
        notify.update_queue([], state, "cve")
        self.assertEqual(state["queue"], {})

    def test_damaged_state_and_lock(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "s.json")
            with mock.patch.dict(os.environ, {"JAGAMALAM_STATE": path}):
                with open(path, "w") as handle:
                    handle.write("{broken")
                self.assertEqual(notify.load(), {"sent": {}, "queue": {}})
                with notify.lock(), self.assertRaises(SystemExit):
                    with notify.lock():
                        pass

    def test_audit_runs_real_scanner(self):
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "app.py"), "w") as handle:
                handle.write('KEY = "' + "AKIA" + 'Q7RT2MZK9PLW4XNB"\n')
            found = sources.audit(folder)
        self.assertTrue(found)
        self.assertNotIn("Q7RT2MZK", str(found))

    def test_vigil_needs_https(self):
        with mock.patch.dict(os.environ, {"VIGIL_URL": "http://example.com", "VIGIL_TOKEN": "t"}):
            with self.assertRaises(ValueError):
                vigil.push([{"id": "A"}], {})


if __name__ == "__main__":
    unittest.main()
