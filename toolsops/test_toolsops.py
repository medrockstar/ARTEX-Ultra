#!/usr/bin/env python3
"""Self-test for toolsops/snapshot.py and toolsops/diff-inventory.py.

Run: python3 toolsops/test_toolsops.py
Stdlib-only, offline: uses the JSON fixtures in toolsops/fixtures/.
"""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "fixtures")
DIFF = os.path.join(HERE, "diff-inventory.py")


class TestDiffInventory(unittest.TestCase):
    def test_added_removed_changed(self):
        old = os.path.join(FIXTURES, "snapshot-old.json")
        new = os.path.join(FIXTURES, "snapshot-new.json")
        out = os.path.join(tempfile.mkdtemp(), "diff.json")
        proc = subprocess.run([sys.executable, DIFF, old, new, "--out", out],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.load(open(out))

        self.assertEqual(len(report["added"]), 1)
        self.assertEqual(report["added"][0]["asset_key"],
                         "service|app.local|8080|http-proxy")
        self.assertEqual(len(report["removed"]), 1)
        self.assertEqual(report["removed"][0]["asset_key"],
                         "subdomain|admin.app.local")
        # only the https service changed (status_code 200 -> 403)
        self.assertEqual(len(report["changed"]), 1)
        c = report["changed"][0]
        self.assertEqual(c["asset"], "service|app.local|443|https")
        self.assertEqual(c["field"], "status_code")
        self.assertEqual(c["old"], 200)
        self.assertEqual(c["new"], 403)
        self.assertEqual(report["summary"]["retest_targets"], 2)

    def test_no_diff(self):
        same = os.path.join(FIXTURES, "snapshot-old.json")
        out = os.path.join(tempfile.mkdtemp(), "diff.json")
        proc = subprocess.run([sys.executable, DIFF, same, same, "--out", out],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.load(open(out))
        self.assertEqual(report["summary"],
                         {"added": 0, "removed": 0, "changed_fields": 0,
                          "retest_targets": 0})

    def test_plan_mode(self):
        old = os.path.join(FIXTURES, "snapshot-old.json")
        new = os.path.join(FIXTURES, "snapshot-new.json")
        proc = subprocess.run([sys.executable, DIFF, old, new, "--plan"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Retest plan: 2 target(s)", proc.stdout)
        self.assertIn("service|app.local|8080|http-proxy", proc.stdout)
        self.assertIn("status_code  200 -> 403", proc.stdout)


class TestSnapshotModule(unittest.TestCase):
    def test_compile_all(self):
        for name in ("snapshot.py", "diff-inventory.py"):
            proc = subprocess.run(
                [sys.executable, "-m", "py_compile",
                 os.path.join(HERE, name)],
                capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_asset_key_stability(self):
        sys.path.insert(0, HERE)
        import snapshot
        a = {"type": "service", "domain": "x.io", "port": 443,
             "service_name": "https"}
        b = dict(a)
        self.assertEqual(snapshot.asset_key(a), snapshot.asset_key(b))


if __name__ == "__main__":
    unittest.main()
