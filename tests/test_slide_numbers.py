"""Every headline number on the defence slides must match a result file."""
import json
import re
import unittest
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
DECK = ROOT / "visualize/bao-cao-lolbin.pptx"


def load(name):
    return json.loads((ROOT / "reports" / name).read_text(encoding="utf-8"))


@unittest.skipUnless(DECK.exists(), "deck not built")
class SlideNumberTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with ZipFile(DECK) as z:
            names = sorted((n for n in z.namelist() if re.fullmatch(r"ppt/slides/slide\d+\.xml", n)), key=lambda n: int(re.search(r"\d+", n).group()))
            cls.slides = ["".join(re.findall(r"<a:t>([^<]*)</a:t>", z.read(n).decode("utf-8"))) for n in names]
            cls.files = z.namelist()
        cls.text = " ".join(cls.slides)

    def test_final_round(self):
        attack, benign = load("round3-20261219/evaluation.json")["all"], load("round3-20261219/evaluation-benign.json")["all"]
        self.assertIn(f"{attack['TP']}/{attack['TP'] + attack['FN']}", self.text)
        cases = load("round3-20261219/evaluation-benign.json")["cases"]
        wrong = [c for c in cases if c["outcome"] == "FP"]
        self.assertEqual((len(wrong), len(cases)), (8, 50), benign)
        self.assertIn("8/50", self.text)
        for rules in {tuple(c["rule_ids"]) for c in wrong}:
            self.assertIn(" + ".join(rules), self.text)

    def test_earlier_rounds(self):
        second = load("round2-20261219/evaluation.json")["all"]
        self.assertIn(f"{second['TP']}/{second['TP'] + second['FN']}", self.text)
        for version, hits in (("21 rule 30/39", 30), ("12 rule 16/39", 16)):
            self.assertIn(f"{hits}/39", self.text, version)

    def test_tradeoff(self):
        data = load("tradeoff-20261220/evaluation.json")
        for level in data["levels"].values():
            self.assertIn(f"{level['detected']}/{data['cases']}", self.text)
            share = f"{level['record_share'] * 100:.1f}".replace(".", ",").replace("100,0", "100")
            self.assertIn(f"{share}%", self.text)
            self.assertIn(str(level["two_or_more_rules"]), self.text)
        records = data["records"]
        self.assertIn(f"{records['7'] / sum(records.values()) * 100:.0f}%", self.text)

    def test_stream_and_media(self):
        latency = [e["p95_alert_batch_processing_ms"] for e in load("rules26-20261219/stream-replay.json")["experiments"]]
        self.assertIn(f"{min(latency):.1f}".replace(".", ","), self.text)
        self.assertIn(f"{max(latency):.1f}".replace(".", ","), self.text)
        self.assertEqual(sum(n.endswith(".mp4") for n in self.files), 2)


if __name__ == "__main__":
    unittest.main()
