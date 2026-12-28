import gzip
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from detector.detect import detect
from round7 import extract, fetch, frozen, read_host, summarize

SYSTEM = "C:\\Windows\\System32\\"


def record(code, provider="Microsoft-Windows-Sysmon", day="2024-10-30", host="hq08.office.bnhq2.rotso", marks=None, **data):
    """The nesting of the sample record in the description of the dataset."""
    return {"winlog": {"event_data": data, "process": {"thread": {"id": 4552}, "pid": 4}}, "host": {"name": host},
            "agent": {"name": host.split(".")[0], "type": "winlogbeat"}, "log": {"level": "information"},
            "event": {"created": f"{day}T05:30:49.393Z", "code": str(code), "provider": provider, "kind": "event"},
            "@timestamp": f"{day}T05:30:47.776Z", "message": "x", **(marks or {})}


def lines(*records):
    return "".join(json.dumps(r) + "\n" for r in records).encode()


def row(way, source="N", label="benign", rules=(), rules_r3=(), low=(), guid="1", host="h"):
    return {"source": source, "host": host, "guid": guid, "binary": way.split()[0], "pattern": way, "label": label,
            "rules": list(rules), "rules_r3": list(rules_r3), "low": list(low)}


class Round7Tests(unittest.TestCase):
    def archive(self, files):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in files.items():
                archive.writestr(name, data)
        with zipfile.ZipFile(stream) as archive:
            members = [{"path": i.filename, "offset": i.header_offset, "compressed": i.compress_size, "size": i.file_size, "crc32": i.CRC}
                       for i in archive.infolist()]
        return stream.getvalue(), members

    def test_only_the_chosen_files_are_taken_and_checked(self):
        files = {"v/logs/big.ecslogs": b"never asked for" * 9000, "v/logs/hq01.ecslogs": lines(record(1)) * 500, "v/log/a.json": b"[1]"}
        data, members = self.archive(files)
        asked = []

        def read(url, start, length):
            asked.append((url, start, length))
            return data[start:start + length]

        chosen = {"url": "https://x/{archive}/content", "items": [{"id": "A", "archive": "z.zip", "members": [members[1]]}],
                  "attack_logs": [{"id": "log", "archive": "z.zip", "members": [members[2]]}]}
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(fetch(Path(folder), chosen, read)["files"], 2)
            self.assertEqual(gzip.decompress((Path(folder) / "A/hq01.ecslogs.gz").read_bytes()), files["v/logs/hq01.ecslogs"])
            self.assertEqual(gzip.decompress((Path(folder) / "log/a.json.gz").read_bytes()), b"[1]")
            self.assertEqual({url for url, _, _ in asked}, {"https://x/z.zip/content"})
            fetch(Path(folder), chosen, read)
            self.assertEqual(len(asked), 2)  # a second run keeps what is there
        for change in ({"crc32": 1}, {"size": 5}, {"offset": members[0]["offset"]}):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as folder, self.assertRaises(ValueError):
                fetch(Path(folder), {**chosen, "items": [{"id": "A", "archive": "z.zip", "members": [{**members[1], **change}]}]}, read)

    def test_sysmon_records_become_flat_events(self):
        rundll = dict(Image=SYSTEM + "rundll32.exe", CommandLine="rundll32.exe -sta {X}", ProcessGuid="{1}", UtcTime="2024-10-30 05:30:47.776")
        marks = {"malicious": True, "attack_description": "d", "mitre_techniques": ["T1218"]}
        log = lines(record(1, marks=marks, **rundll), record(1, provider="Microsoft-Windows-Security-Auditing", **rundll), record(13, **rundll),
                    record(1, day="2024-10-31", Image=SYSTEM + "cmd.exe", ProcessGuid="{2}"), record(4688, provider="Security", message="Microsoft-Windows-Sysmon rundll32"),
                    record(1, Image=SYSTEM + "cmd.exe", ParentImage=SYSTEM + "mshta.exe", ProcessGuid="{3}")) + b'{"Microsoft-Windows-Sysmon": "rundll32"\n'
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "A"
            target.mkdir()
            (target / "hq08.ecslogs.gz").write_bytes(gzip.compress(log + lines(record(1, **{**rundll, "ProcessGuid": "{3}"})) * 2))
            kept, ids, days, damaged = read_host(target / "hq08.ecslogs.gz")
            self.assertEqual([e["ProcessGuid"] for e in kept], ["{1}", "{3}", "{3}", "{3}"])
            self.assertEqual((kept[0]["Computer"], kept[0]["DatasetLabel"], "DatasetLabel" in kept[1]), ("hq08.office.bnhq2.rotso", "True | d | ['T1218']", False))
            self.assertEqual(kept[1]["UtcTime"], "2024-10-30T05:30:47.776Z")
            self.assertEqual((ids[1], ids[13], days, damaged), (5, 1, 2, 1))
            self.assertEqual([a["rule_id"] for a in detect(kept)[0]["alerts"]], ["R17"])

            class Here:
                map = staticmethod(map)

            facts = extract(Path(folder), {"id": "A", "members": [{}]}, Here)
            self.assertEqual((facts["duplicates"], facts["kept"], facts["targets"], facts["machine_days"]), (1, {"1": 3}, {"rundll32": 2}, 2))
            with self.assertRaises(ValueError):
                extract(Path(folder), {"id": "A", "members": [{}, {}]}, Here)

    def test_normal_and_attack_days_are_counted_apart(self):
        rows = [row("rundll32 a", rules=["R15"]), row("rundll32 a", source="M", guid="2"), row("rundll32 b", rules_r3=["R1"], guid="3"), row("rundll32 u", label="unclear", rules=["R1"]),
                row("rundll32 x", source="A", label="abuse", rules=["R14"]), row("rundll32 x", source="A", label="abuse", low=["R1"], guid="2"),
                row("mshta y", source="B", label="abuse", rules=["M1"], rules_r3=["M1"]), row("rundll32 a", source="A", rules=["R15"], guid="9")]
        report = summarize(rows, {"rundll32 a"}, {"N": "normal", "M": "normal", "A": "attack", "B": "attack"}, 10)
        normal, attack = report["normal_days"], report["attack_days"]
        get = lambda part, field: (part[field]["alerted"], part[field]["total"])
        self.assertEqual((get(normal["all"], "ways"), get(normal["all"], "ways_r3"), get(normal["all"], "processes")), ((1, 2), (1, 2), (1, 3)))
        self.assertEqual((get(normal["not_seen_before"], "ways"), normal["alerting_processes_per_machine_day"], normal["machines_alerting"]), ((0, 1), 0.1, 1))
        self.assertEqual((get(attack["all"], "ways"), get(attack["all"], "processes"), get(attack, "runs")), ((1, 2), (2, 3), (2, 2)))
        self.assertEqual((get(attack["mshta"], "ways"), attack["low_only"], get(report["benign_on_attack_days"], "ways")), ((1, 1), {"R1": 1}, (1, 1)))

    def test_r3_is_the_reference(self):
        event = {"EventID": 1, "Computer": "lab", "ProcessGuid": "{1}", "Image": SYSTEM + "rundll32.exe", "CommandLine": "rundll32.exe -sta {X}"}
        self.assertEqual(frozen("26-rules-r3")([event])[0]["alerts"], [])

    def test_the_pinned_files_match_the_protocol(self):
        selection = json.loads((ROOT / "reports/round7-20261224/selection.json").read_text(encoding="utf-8"))
        members = [m for item in selection["items"] + selection["attack_logs"] for m in item["members"]]
        self.assertEqual((len(members), sum(m["compressed"] for m in members)), (228, 1602597394))
        self.assertEqual(sorted(len(i["members"]) for i in selection["items"]), [3] * 4 + [26] * 8)
        self.assertFalse([m["path"] for m in members if "suricata" in m["path"] or "/mail." in m["path"]])


if __name__ == "__main__":
    unittest.main()
