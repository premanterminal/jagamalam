import unittest

from jagamalam import core, notify


def finding(i="CVE-0000-0001", **extra):
    return {"id": i, "severity": "critical", "title": "demo", **extra}


class Tests(unittest.TestCase):
    def test_redact(self):
        out = core.redact("password=hunter2 https://u:p4ss@host AKIAABCDEFGHIJKLMNOP")
        for secret in ("hunter2", "p4ss", "AKIAABCDEFGHIJKLMNOP"):
            self.assertNotIn(secret, out)

    def test_quiet_hours_hold_p2_not_p1(self):
        got, state = [], {"sent": {}, "queue": {}}
        notify.run([finding(), finding("CVE-0000-0002", kev=True)], state, {"x": got.append}, 23)
        self.assertIn("0002", got[0])
        self.assertNotIn("0001", got[0])
        notify.run([], state, {"x": got.append}, 8, digest=True)
        self.assertIn("0001", got[1])

    def test_dedup_and_retry_only_failed_channel(self):
        got, state = [], {"sent": {}, "queue": {}}

        def broken(text):
            raise OSError

        self.assertEqual(notify.run([finding()], state, {"ok": got.append, "bad": broken}, 12), {"bad"})
        later = []
        notify.run([finding()], state, {"ok": got.append, "bad": later.append}, 12)
        self.assertEqual((len(got), len(later)), (1, 1))


if __name__ == "__main__":
    unittest.main()
