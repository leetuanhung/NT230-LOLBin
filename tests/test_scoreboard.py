from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from scoreboard import IN_ATTACK_LOGS, ON_CLEAN_MACHINES, ROUND5, ROUND6, ROUND7, ROUND8, collect, summarize


def row(case_id, attack, rules, frozen, *, name="s", group=None, low=()):
    return {"set": name, "id": case_id, "attack": attack, "binaries": ["mshta"], "group": group,
            "rules": rules, "low": list(low), "frozen_rules": frozen, "stream_ok": True}


class ScoreboardTests(unittest.TestCase):
    def test_lost_and_gained_cases_are_listed(self):
        report = summarize([row("kept", True, ["M1"], ["M1", "M2"]), row("lost", True, [], ["M8"], low=["M8"]),
                            row("gained", True, ["M10"], []), row("fixed", False, [], ["R16"], low=["R16"]),
                            row("new-fp", False, ["R1", "R12"], [])])
        self.assertEqual(report["attack_lost"], ["s/lost"])
        self.assertEqual(report["attack_gained"], ["s/gained"])
        self.assertEqual(report["false_positives_fixed"], ["s/fixed"])
        self.assertEqual(report["false_positives_new"], ["s/new-fp"])
        self.assertEqual((report["attack"]["all"]["alerted"], report["attack"]["all"]["total"]), (2, 3))

    def test_rule_contribution_separates_sole_evidence(self):
        rules = summarize([row("a", True, ["M1"], []), row("b", True, ["M1", "M2"], []),
                           row("c", False, ["R1", "R12"], []), row("d", False, [], [], low=["M1"])])["rules"]
        self.assertEqual((rules["M1"]["attack"], rules["M1"]["attack_only_rule"], rules["M1"]["low_benign"]), (2, 1, 1))
        self.assertEqual((rules["R1"]["benign"], rules["R1"]["benign_only_rule"]), (1, 0))

    def test_real_processes_are_reported_apart_from_the_case_rate(self):
        report = summarize([row("a", False, ["R5"], ["R5"], group="ranh_gioi"),
                            row("b", False, [], [], name=IN_ATTACK_LOGS), row("c", False, ["R13"], ["R13"], name=ON_CLEAN_MACHINES)])
        self.assertEqual(report["benign"]["all"]["total"], 1)
        self.assertEqual(report["benign"]["by_group"]["ranh_gioi"]["alerted"], 1)
        self.assertEqual(report["benign"]["by_set"][IN_ATTACK_LOGS]["total"], 1)
        self.assertEqual((report["rules"]["R13"]["benign"], report["rules"]["R13"]["benign_processes"]), (0, 1))

    def test_round_5_counts_ways_of_calling_and_stays_out_of_the_case_totals(self):
        def process(case_id, way, attack, rules, frozen):
            return {**row(case_id, attack, rules, frozen, name=ROUND5), "way": way}
        report = summarize([row("a", True, ["M1"], ["M1"]), row("b", False, [], []),
                            process("p1", "x", True, ["R1"], ["R1"]), process("p2", "x", True, [], ["R1"]), process("p3", "y", True, ["R6"], []),
                            process("p4", "z", False, ["R14"], []), process("p5", "z", False, [], [])])
        self.assertEqual((report["attack"]["all"]["total"], report["benign"]["all"]["total"]), (1, 1))
        # An attack way needs every process to alert; one process is enough to spoil a benign way.
        ways = {kind: [report["round5"][kind][field] for field in ("alerted", "frozen_alerted", "total")] for kind in ("attack", "benign")}
        self.assertEqual(ways, {"attack": [1, 1, 2], "benign": [1, 0, 1]})
        # The gate looks at each process, so p2 fails it although p1 of the same way still alerts.
        self.assertEqual((report["attack_lost"], report["false_positives_new"]), ([f"{ROUND5}/p2"], [f"{ROUND5}/p4"]))

    def test_low_signal_of_an_alerting_rule_is_not_counted_twice(self):
        result = {"Computer": "LAB", "ProcessGuid": "{A}", "alerts": [{"rule_id": "M1"}],
                  "low_signals": [{"rule_id": "M1"}, {"rule_id": "M4"}]}
        self.assertEqual(collect([result], {("lab", "{a}")}), (["M1"], ["M4"]))

    def test_rounds_6_to_8_split_seen_and_unseen_and_stay_out_of_case_totals(self):
        def p(round_name, source, case_id, way, attack, rules, frozen, *, low=(), stream_ok=True):
            return {**row(case_id, attack, rules, frozen, name=round_name, low=low), "source": source, "way": way, "stream_ok": stream_ok}

        report = summarize([
            row("dev-a", True, ["M1"], ["M1"]),
            row("dev-b", False, [], []),
            p(ROUND5, "R5-MELD", "p1", "w-shared", True, ["R1"], ["R1"]),
            p(ROUND6, "R6-COM", "p2", "w-com", True, ["R17"], [], low=()),
            p(ROUND6, "R6-COM", "p3", "w-com", True, [], ["R17"], low=["R17"], stream_ok=False),
            p(ROUND7, "R7-NORM", "p4", "w-shared", False, [], []),
            p(ROUND8, "R8-CERB", "p5", "w-new", True, ["M10"], []),
            p(ROUND8, "R8-CERB", "p6", "w-fp", False, ["R6"], ["R6"]),
        ])
        self.assertEqual((report["attack"]["all"]["total"], report["benign"]["all"]["total"]), (1, 1))
        pr = report["pattern_rounds"]
        self.assertEqual((pr["seen_r5_r6"]["attack"]["alerted"], pr["seen_r5_r6"]["attack"]["total"]), (1, 2))
        self.assertEqual((pr["unseen_r7_r8"]["attack"]["alerted"], pr["unseen_r7_r8"]["attack"]["total"]), (1, 1))
        self.assertEqual((pr["unseen_r7_r8"]["benign"]["alerted"], pr["unseen_r7_r8"]["benign"]["total"]), (1, 2))
        self.assertEqual((pr["all_r5_r8"]["attack"]["alerted"], pr["all_r5_r8"]["attack"]["total"]), (2, 3))
        self.assertEqual(report["rules_all"]["M10"]["unseen_r7_r8_abuse_procs"], 1)
        self.assertEqual(report["rules_all"]["M10"]["unseen_r7_r8_abuse_only"], 1)
        self.assertEqual(report["rules_all"]["R6"]["unseen_r7_r8_benign_procs"], 1)
        self.assertEqual(report["rules_all"]["R17"]["low_r5_r8_abuse"], 1)
        self.assertEqual(report["attack_lost"], [f"{ROUND6}/p3"])
        self.assertEqual(report["stream_mismatches"], [f"{ROUND6}/p3"])
        self.assertEqual(report["pattern_attack_missed"], [{"set": ROUND6, "source": "R6-COM", "way": "w-com", "missed": 1, "total": 2, "low": ["R17"]}])
        self.assertEqual(report["pattern_false_positives"], [{"set": ROUND8, "source": "R8-CERB", "way": "w-fp", "alerted": 1, "total": 1, "rules": ["R6"]}])


if __name__ == "__main__":
    unittest.main()
