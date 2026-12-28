#!/usr/bin/env python3
"""Check that Event ID 22 only adds evidence: same alerts and levels as the frozen 26-rule detector.

Every log here was already seen, so this is a regression check, not a new recall or false-positive result.

    python3 tools/compare_dns_evidence.py --output reports/dns-evidence-20261222/evaluation.json
"""
import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import importlib.util
import json
import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
from detector.detect import detect
from detector.stream import StreamDetector
import score_external_attacks as public

PUBLIC = ("external-attacks-20261219", "external-attacks2-20261219", "round2-20261219", "round3-20261219")


def frozen_detect():
    folder = ROOT / "evaluation/detector-26-rules/detector"
    spec = importlib.util.spec_from_file_location("frozen26", folder / "__init__.py", submodule_search_locations=[str(folder)])
    sys.modules["frozen26"] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sys.modules["frozen26"])
    return importlib.import_module("frozen26.detect").detect


def read_public(batch, name):
    """The scoring reader, plus Event ID 22."""
    source = (ROOT / "tools/score_external_attacks.py").read_text(encoding="utf-8")
    for old, new in (("(1|3|7|11)", "(1|3|7|11|22)"), ("not in (1, 3, 7, 11)", "not in (1, 3, 7, 11, 22)"),
                     ('{"1", "3", "7", "11"}', '{"1", "3", "7", "11", "22"}')):
        if source.count(old) != 1:
            raise ValueError(f"score_external_attacks.py changed: {old}")
        source = source.replace(old, new)
    scope = {"__name__": "reader", "__file__": public.__file__}
    exec(compile(source, "reader", "exec"), scope)
    return scope["read_case"](ROOT / "raw/datasets" / batch, name)


def without_dns(rows):
    rows = json.loads(json.dumps(rows))
    for row in rows:
        for alert in row["alerts"] + row.get("low_signals", []):
            alert["evidence"].pop("dns_queries", None)
    return rows


def compare(job):
    group, name, path = job
    events = (read_public(group, name) if path is None else
              [json.loads(x) for x in Path(path).read_text(encoding="utf-8-sig").splitlines() if x.strip()])
    new, old = detect(events), frozen_detect()(events)
    offline = {(public._key(r), a["rule_id"]): (a["level"], a["evidence"].get("dns_queries"))
               for r in new for a in r["alerts"] + r.get("low_signals", [])}
    engine = StreamDetector(parent_seconds=10**9, lateness_seconds=10**9, max_records=10**7)
    engine.ingest(events)
    stream = {(key, rule): (a["level"], a["evidence"].get("dns_queries"))
              for key, rules in engine.alerts.items() for rule, a in rules.items()}
    alerts = [a for r in new for a in r["alerts"]]
    return {"group": group, "id": name, "dns_records": sum(str(e.get("EventID")) == "22" for e in events),
            "alerts": len(alerts), "with_dns": sorted({a["rule_id"] for a in alerts if a["evidence"].get("dns_queries")}),
            "alerts_with_dns": sum("dns_queries" in a["evidence"] for a in alerts),
            "same_as_frozen": without_dns(new) == old, "stream_matches": stream == offline}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error(f"{args.output} already exists")
    jobs = []
    manifest = json.loads((ROOT / "evaluation/baseline-76-v1/manifest.json").read_text(encoding="utf-8"))
    jobs += [("development-76", c["id"], str(ROOT / c["path"])) for c in manifest["cases"]]
    for folder in sorted((ROOT / "raw").iterdir()):
        if re.match(r"(heldout|benign-expansion)", folder.name):
            jobs += [(folder.name, p.stem, str(p)) for p in sorted(folder.rglob("*sysmon*.jsonl"))]
    for batch in PUBLIC:
        jobs += [(batch, c["id"], None) for c in json.loads((ROOT / "reports" / batch / "selection.json").read_text(encoding="utf-8"))]
    with ProcessPoolExecutor(min(8, max(1, (os.cpu_count() or 2) - 2))) as pool:
        rows = list(pool.map(compare, jobs, chunksize=4))
    groups = {}
    for row in rows:
        total = groups.setdefault(row["group"], Counter())
        total.update(files=1, dns_records=row["dns_records"], alerts=row["alerts"], alerts_with_dns=row["alerts_with_dns"],
                     files_with_dns_evidence=bool(row["with_dns"]), different_from_frozen=not row["same_as_frozen"],
                     stream_mismatch=not row["stream_matches"])
    report = {"note": "regression on data already seen", "groups": {k: dict(v) for k, v in groups.items()},
              "total": {k: sum(g[k] for g in groups.values()) for k in next(iter(groups.values()))},
              "differences": [r["id"] for r in rows if not r["same_as_frozen"]],
              "stream_mismatches": [r["id"] for r in rows if not r["stream_matches"]],
              "with_dns_evidence": [r for r in rows if r["with_dns"]]}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, ensure_ascii=False, indent=1)
        stream.write("\n")
    print(json.dumps({k: report[k] for k in ("groups", "total", "differences", "stream_mismatches")}, indent=1))
    for r in report["with_dns_evidence"]:
        print(r["id"], r["with_dns"], r["alerts_with_dns"])


if __name__ == "__main__":
    main()
