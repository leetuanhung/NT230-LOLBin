"""Event ID 22 adds names to alerts that other events raised; it never decides an outcome."""

from copy import deepcopy
import itertools
import json
import unittest

from detector.detect import DNS_NAME_LIMIT, detect
from detector.stream import StreamDetector
from test_detector import process

SYSTEM = "C:\\Windows\\System32\\"
START = "2026-12-01 08:00:00.000"


def mshta(command="mshta https://files.example.test/a.hta", guid="A"):
    return process(guid, SYSTEM + "mshta.exe", command, time=START, original="MSHTA.EXE")


def query(name, guid="A", second=2, computer="LAB-VM", image=SYSTEM + "mshta.exe"):
    return {"EventID": 22, "UtcTime": f"2026-12-01 08:{second // 60:02}:{second % 60:02}.000", "Computer": computer,
            "ProcessGuid": guid, "Image": image, "QueryName": name, "QueryStatus": "0"}


def names(events, guid="A"):
    return {a["rule_id"]: a["evidence"].get("dns_queries") for row in detect(events)
            if row["ProcessGuid"] == guid for a in row["alerts"]}


def final_alerts(engine):
    return {(key, rule): alert for key, rules in engine.alerts.items() for rule, alert in rules.items()}


def offline_alerts(events):
    return {((row["Computer"].casefold(), row["ProcessGuid"].casefold()), a["rule_id"]): a
            for row in detect(events) for a in row["alerts"] + row.get("low_signals", [])}


class DnsEvidenceTest(unittest.TestCase):
    def test_names_are_added_once_and_normalized(self):
        found = names([mshta(), query("Files.Example.test."), query("files.example.test", second=3),
                       query("cdn.example.test"), query("-"), query("")])
        self.assertEqual(found, {"M1": ["cdn.example.test", "files.example.test"]})

    def test_a_query_alone_changes_nothing(self):
        for command in ('mshta "C:\\Program Files\\Vendor\\help.hta"', "mshta http://10.0.0.5/portal.hta"):
            plain = detect([mshta(command)])[0]
            asked = detect([mshta(command), query("evil.example.test")])[0]
            self.assertEqual((asked["alerts"], asked["status"]), ([], plain["status"]))
            self.assertEqual([(a["rule_id"], a["level"]) for a in asked.get("low_signals", [])],
                             [(a["rule_id"], a["level"]) for a in plain.get("low_signals", [])])

    def test_child_alert_shows_what_the_parent_asked_for(self):
        child = process("B", SYSTEM + "cmd.exe", "cmd /c calc", time=START, parent_guid="A",
                        parent=SYSTEM + "mshta.exe")
        events = [mshta('mshta "C:\\Program Files\\Vendor\\a.hta"'), child, query("parent.example.test"),
                  query("child.example.test", guid="B", image=SYSTEM + "cmd.exe")]
        self.assertEqual(names(events, "B"), {"M2": ["parent.example.test"]})

    def test_other_host_or_process_is_not_joined(self):
        events = [mshta(), query("a.example.test", guid="C"), query("b.example.test", computer="OTHER")]
        self.assertEqual(names(events), {"M1": None})

    def test_evidence_is_bounded(self):
        events = [mshta()] + [query(f"n{i:04}.example.test") for i in range(500)]
        self.assertEqual(len(names(events)["M1"]), DNS_NAME_LIMIT)
        engine = StreamDetector()
        self.assertLessEqual(len(engine.ingest(events)), DNS_NAME_LIMIT + 1)

    def test_stream_matches_offline_in_any_order_and_after_resume(self):
        child = process("B", SYSTEM + "cmd.exe", "cmd /c calc", time=START, parent_guid="A",
                        parent=SYSTEM + "mshta.exe")
        dropped = {"EventID": 11, "UtcTime": "2026-12-01 08:00:03.000", "Computer": "LAB-VM", "ProcessGuid": "A",
                   "Image": SYSTEM + "mshta.exe", "TargetFilename": "C:\\Users\\lab\\a.ps1"}
        events = [mshta(), child, dropped, query("a.example.test"), query("b.example.test", second=4)]
        expected = offline_alerts(events)
        self.assertEqual({rule for _, rule in expected}, {"M1", "M2", "M8"})
        # The second case has no Event 1 for the parent: only its child and its DNS were recorded.
        for case in (events, [child, *events[3:]]):
            expected = offline_alerts(case)
            for order in itertools.permutations(case):
                engine = StreamDetector()
                for event in order:
                    engine = StreamDetector.restore(json.loads(json.dumps(engine.snapshot())))
                    engine.ingest([event])
                self.assertEqual(final_alerts(engine), expected)

    def test_late_query_updates_the_same_alert(self):
        engine = StreamDetector()
        first = engine.ingest([mshta()])
        before = deepcopy(first)
        second = engine.ingest([query("late.example.test", second=600)])
        self.assertEqual([c["alert_id"] for c in second], [c["alert_id"] for c in first])
        self.assertEqual(second[0]["alert"]["evidence"]["dns_queries"], ["late.example.test"])
        self.assertEqual(first, before)
        self.assertEqual(engine.ingest([query("LATE.example.test", second=601)]), [])

    def test_unrelated_dns_cannot_evict_a_process(self):
        engine = StreamDetector(max_records=50)
        engine.ingest([mshta('mshta "C:\\Program Files\\Vendor\\a.hta"')])
        engine.ingest([query(f"s{i}.example.test", guid="Z", image="C:\\browser.exe") for i in range(500)])
        self.assertIn("M2", {c["rule_id"] for c in engine.ingest([process(
            "B", SYSTEM + "cmd.exe", "cmd /c calc", time="2026-12-01 08:00:05.000", parent_guid="A",
            parent=SYSTEM + "mshta.exe")]) if c["alert"]["evidence"]["relationship"] == "verified_guid"})


if __name__ == "__main__":
    unittest.main()
