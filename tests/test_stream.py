"""Streaming regression tests using only synthetic Sysmon records."""

from contextlib import closing
from io import StringIO
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from detector.live import initialize, read_batches, record_batch
from detector.stream import StreamDetector
from test_detector import network, process


class StreamTest(unittest.TestCase):
    def setUp(self):
        self.engine = StreamDetector()
        self.parent = process("A", "mshta.exe", r"mshta.exe C:\Windows\System32\local.hta")
        self.child = process("C", "cmd.exe", "cmd.exe", parent="mshta.exe", parent_guid="A",
                             time="2026-11-05 08:00:02")

    def test_late_parent_updates_same_alert_and_duplicate_is_quiet(self):
        first, = self.engine.ingest([self.child])
        updated, = self.engine.ingest([self.parent])
        self.assertEqual(first["alert"]["level"], "medium")
        self.assertEqual(updated["alert"]["level"], "high")
        self.assertEqual(first["alert_id"], updated["alert_id"])
        self.assertEqual(self.engine.ingest([self.child]), [])

    def test_contradictory_parent_retracts_and_other_host_does_not_join(self):
        first, = self.engine.ingest([self.child])
        ordinary = dict(self.parent, Image="notepad.exe", OriginalFileName="notepad.exe")
        self.assertEqual(self.engine.ingest([dict(ordinary, Computer="OTHER")]), [])
        revision, = self.engine.ingest([ordinary])
        self.assertEqual((revision["action"], revision["alert_id"]), ("retract", first["alert_id"]))

    def test_r2_matches_across_batches_in_either_order(self):
        root = process("B", "rundll32.exe", "rundll32.exe")
        connection = network("B", "8.8.8.8")
        for first, second in [(root, connection), (connection, root)]:
            engine = StreamDetector()
            changes = [engine.ingest([first]), engine.ingest([second])]
            self.assertNotIn("R2", [c["rule_id"] for c in changes[0]])
            self.assertEqual(sorted(c["rule_id"] for batch in changes for c in batch), ["R14", "R2"])

    def test_r2_boundaries_and_expired_context(self):
        root = process("B", "rundll32.exe", "rundll32.exe")
        for timestamp, expected in [("08:01:00", 1), ("08:01:01", 0)]:
            engine = StreamDetector()
            changes = engine.ingest([root, network("B", "8.8.8.8", time=f"2026-11-05 {timestamp}")])
            self.assertEqual(sum(c["rule_id"] == "R2" for c in changes), expected)
        engine = StreamDetector(parent_seconds=60, max_records=2)
        engine.ingest([self.parent, network("X", "127.0.0.1"), network("Y", "127.0.0.1")])
        self.assertEqual(len(engine.records), 2)
        self.assertEqual(engine.stats["capacity_evictions"], 1)
        engine.ingest([dict(self.child, UtcTime="2026-11-05 08:02:00")])
        self.assertEqual(engine.ingest([self.parent]), [])
        self.assertEqual(engine.stats["too_late"], 1)

    def test_local_url_m1_appears_when_child_or_external_network_arrives(self):
        parent = process("LOCALURL", "mshta.exe", "mshta.exe http://127.0.0.1:8765/app.hta")
        child = process("CHILD", "cmd.exe", "cmd.exe /c calc.exe", parent="mshta.exe",
                        parent_guid="LOCALURL", time="2026-11-05 08:00:02")
        engine = StreamDetector()
        self.assertEqual(engine.ingest([parent]), [])
        changes = engine.ingest([child])
        self.assertTrue(any(change["rule_id"] == "M1" for change in changes))

        engine = StreamDetector()
        self.assertEqual(engine.ingest([parent]), [])
        changes = engine.ingest([network("LOCALURL", "8.8.8.8")])
        self.assertTrue(any(change["rule_id"] == "M1" for change in changes))

    def test_durable_resume_preserves_parent_and_deduplicates(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "state.sqlite"
            with closing(sqlite3.connect(path)) as db:
                _, engine = initialize(db)
                record_batch(db, engine, dict(bookmark="first", anchor={"id": 1}, events=[self.parent]))
            with closing(sqlite3.connect(path)) as db:
                cursor, engine = initialize(db)
                self.assertEqual(cursor["bookmark"], "first")
                batch = dict(bookmark="second", anchor={"id": 2}, events=[self.child])
                change, = record_batch(db, engine, batch)
                self.assertEqual(change["alert"]["level"], "high")
                self.assertEqual(record_batch(db, engine, batch), [])
                self.assertEqual(db.execute("SELECT COUNT(*) FROM alerts").fetchone(), (1,))

    def test_collector_frames_are_separate_from_diagnostics(self):
        diagnostics = StringIO()
        source = StringIO('PowerShell 7.7.0\n\nSYSMON-BATCH {"events":[],"bookmark":null,"anchor":null}\n')
        self.assertEqual(list(read_batches(source, diagnostics)),
                         [{"events": [], "bookmark": None, "anchor": None}])
        self.assertEqual(diagnostics.getvalue(), "PowerShell 7.7.0\n")
        with self.assertRaisesRegex(ValueError, "Invalid Sysmon collector batch"):
            list(read_batches(["SYSMON-BATCH {"], diagnostics))


if __name__ == "__main__":
    unittest.main()
