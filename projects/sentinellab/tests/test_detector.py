import unittest
from sentinel_lab import analyze


def event(minute, actor="alice", status="failure", action="login", ip="192.0.2.7"):
    return {
        "timestamp": f"2026-01-01T00:{minute:02d}:00Z",
        "actor": actor, "ip": ip, "action": action, "status": status,
    }


class DetectorTests(unittest.TestCase):
    def test_failed_login_burst(self):
        results = analyze([event(i) for i in range(6)])
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["score"], 40)

    def test_success_after_failure(self):
        rows = [event(i) for i in range(5)] + [event(6, status="success")]
        self.assertEqual(analyze(rows)[0]["score"], 60)

    def test_normal_login(self):
        self.assertEqual(analyze([event(0, status="success")]), [])

    def test_window_separation(self):
        rows = [event(i) for i in range(5)] + [event(10), event(11)]
        self.assertEqual(len(analyze(rows)), 1)

    def test_invalid_ip(self):
        with self.assertRaises(ValueError):
            analyze([event(0, ip="not-an-ip")])

    def test_timezone_required(self):
        with self.assertRaises(ValueError):
            analyze([event(0) | {"timestamp": "2026-01-01T00:00:00"}])

    def test_invalid_window(self):
        with self.assertRaises(ValueError):
            analyze([], window_minutes=0)

    def test_stable_order(self):
        rows = [event(i, actor="z") for i in range(5)] + [event(i, actor="a") for i in range(5)]
        self.assertEqual([item["actor"] for item in analyze(rows)], ["a", "z"])


if __name__ == "__main__":
    unittest.main()
