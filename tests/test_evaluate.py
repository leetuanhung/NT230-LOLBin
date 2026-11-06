"""Run-level evaluation tests; labels stay outside detector input."""

import unittest

from detector.evaluate import evaluate


def result(guid, alerted=False, *, missing=None):
    return {"Computer": "LAB-VM", "ProcessGuid": guid, "missing_fields": missing or [],
            "alerts": [{"rule_id": "M1"}] if alerted else []}


def run(run_id, label, guids, *, status="success", telemetry="complete"):
    return {"run_id": run_id, "Computer": "LAB-VM", "label": label,
            "process_guids": guids, "run_status": status, "telemetry_status": telemetry}


class RunEvaluationTest(unittest.TestCase):
    def test_counts_once_per_run_and_excludes_incomplete(self):
        results = [result("{P}", True), result("{C}", True), result("{B1}"),
                   result("{B2}", True), result("{A2}"), result("{MISSING}", missing=["CommandLine"])]
        journal = [run("attack-1", "simulated_abuse", ["{P}", "{C}"]),
                   run("benign-1", "benign", ["{B1}"]),
                   run("benign-2", "benign", ["{B2}"]),
                   run("attack-2", "simulated_abuse", ["{A2}"]),
                   run("attack-3", "simulated_abuse", ["{MISSING}"]),
                   run("attack-4", "simulated_abuse", ["{NOT-COLLECTED}"], telemetry="missing")]
        report = evaluate(results, journal)
        self.assertEqual(report["counts"], {"TP": 1, "FP": 1, "TN": 1, "FN": 1})
        self.assertEqual(report["eligible_runs"], 4)
        self.assertEqual(report["excluded_runs"], 2)
        self.assertEqual(report["metrics"], {
            "precision": 0.5, "recall": 0.5, "f1": 0.5, "fpr": 0.5,
        })

    def test_rejects_reused_process_between_runs(self):
        with self.assertRaisesRegex(ValueError, "lặp"):
            evaluate([result("{A}")], [run("one", "benign", ["{A}"]),
                                        run("two", "benign", ["{A}"])])

    def test_undefined_metrics_are_null(self):
        report = evaluate([result("{B}")], [run("benign", "benign", ["{B}"])])
        self.assertIsNone(report["metrics"]["precision"])
        self.assertIsNone(report["metrics"]["recall"])
        self.assertEqual(report["metrics"]["fpr"], 0.0)


if __name__ == "__main__":
    unittest.main()

