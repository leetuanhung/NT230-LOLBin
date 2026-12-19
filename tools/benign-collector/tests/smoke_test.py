#!/usr/bin/env python3
"""Smoke test cho benign-collector tren fixture tu sinh (10 event, KHONG phai log that).

Pipeline duoc kiem tra:
  fixture (collect-envelope) -> anonymize.py -> to_corpus.py
  -> detector that cua repo (detector/detect.py) -> preview.py

Chay:
  python3 tools/benign-collector/tests/smoke_test.py
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent.parent      # tools/benign-collector
REPO_ROOT = Path(__file__).resolve().parents[3]          # thu muc goc repo
FIXTURES = SCRIPT_DIR / "fixtures"
PY = sys.executable or "python3"

sys.path.insert(0, str(SCRIPT_DIR))

FORBIDDEN_SUBSTRINGS = ["demo-user", "desktop-demo01", "router.local", "c:\\users\\demo-user"]
UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}$")

passed = 0


def check(condition, message: str) -> None:
    global passed
    if not condition:
        print(f"FAIL: {message}")
        raise SystemExit(1)
    passed += 1
    print(f"  ok: {message}")


def run_tool(script: Path, *args: str, env_extra: dict | None = None) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run([PY, str(script), *args], capture_output=True, text=True,
                          env=env, cwd=str(REPO_ROOT))


def assert_no_sensitive(lines: list[str], label: str) -> None:
    joined = "\n".join(lines).casefold()
    for needle in FORBIDDEN_SUBSTRINGS:
        check(needle not in joined, f"{label}: khong con '{needle}'")


def read_lines(path: Path) -> list[str]:
    return [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def main() -> int:
    print("== Smoke test benign-collector ==")

    # --- 0) Unit test ip_class theo spec (127/8, 10/8, 172.16/12, 192.168/16, 169.254/16, fe80::/10)
    import anonymize  # noqa: E402

    cases = {
        "127.0.0.1": "loopback", "127.9.9.9": "loopback", "::1": "loopback",
        "10.0.0.5": "private", "172.16.0.1": "private", "172.31.255.255": "private",
        "172.32.0.1": "public", "192.168.1.254": "private",
        "169.254.3.4": "link-local", "fe80::1": "link-local",
        "8.8.8.8": "public", "-": "-", "not-an-ip": "other",
    }
    for value, expected in cases.items():
        got = anonymize.ip_class(value)
        check(got == expected, f"ip_class({value!r}) == {expected!r} (got {got!r})")

    # --- 1) Chuan bi workspace tam
    tmp = Path(tempfile.mkdtemp(prefix="benign-collector-test-"))
    inp = tmp / "input"
    out1 = tmp / "anon-default"
    out2 = tmp / "anon-keep-public"
    inp.mkdir()
    for name in ("raw-2026-12-08.jsonl", "machine-meta.json"):
        shutil.copy(FIXTURES / name, inp / name)
    try:
        env_bc = {
            "BC_USERNAME": "demo-user",
            "BC_HOSTNAME": "DESKTOP-DEMO01",
            "BC_USERPROFILE": "C:\\Users\\demo-user",
            "BC_USERDOMAIN": "DESKTOP-DEMO01",
        }

        # --- 2) --dry-run: thong ke + 5 dong mau, khong ghi output
        dry = run_tool(SCRIPT_DIR / "anonymize.py", "--in", str(inp), "--out", str(out1),
                       "--dry-run", env_extra=env_bc)
        check(dry.returncode == 0, f"anonymize --dry-run exit 0 (stderr: {dry.stderr[:200]})")
        check("5 dong mau" in dry.stdout, "dry-run in 5 dong mau")
        check(not out1.exists(), "dry-run KHONG ghi thu muc output")
        salt_file = tmp / "benign-salt.txt"
        check(salt_file.exists(), "salt file duoc tao o tmp/benign-salt.txt")

        # --- 3) Anonymize that (dung salt da tao o dry-run)
        real = run_tool(SCRIPT_DIR / "anonymize.py", "--in", str(inp), "--out", str(out1),
                        env_extra=env_bc)
        check(real.returncode == 0, f"anonymize exit 0 (stderr: {real.stderr[:200]})")
        anon_file = out1 / "anon-raw-2026-12-08.jsonl"
        check(anon_file.exists(), "ghi anon-raw-2026-12-08.jsonl")
        check((out1 / "anonymize-report.json").exists(), "ghi anonymize-report.json")
        check((out1 / "collector-meta.json").exists(), "ghi collector-meta.json (tu machine-meta.json)")
        lines = read_lines(anon_file)
        check(len(lines) == 10, f"10 event dau ra (got {len(lines)})")
        assert_no_sensitive(lines, "anonymize")

        report = json.loads((out1 / "anonymize-report.json").read_text(encoding="utf-8"))
        assert_no_sensitive([json.dumps(report, ensure_ascii=False)], "anonymize-report")
        check(report["dropped_lines_count"] == 0, "khong co dong bi drop")
        check(report["dropped_fields"].get("LogonGuid") == 6,
              "LogonGuid bi bo o 6 event EID1 (dem trong report)")
        meta_anon = json.loads((out1 / "collector-meta.json").read_text(encoding="utf-8"))
        assert_no_sensitive([json.dumps(meta_anon, ensure_ascii=False)], "collector-meta")

        events = {e["record_id"]: e for e in (json.loads(line) for line in lines)}
        f = {rid: e["fields"] for rid, e in events.items()}

        # user/SID/hostname
        check(re.fullmatch(r"ANONYMIZED\\user-[0-9a-f]{8}", f[1001]["User"]) is not None,
              "User -> ANONYMIZED\\user-<8hex>")
        check(f[1001]["ParentUser"] == "NT AUTHORITY\\SYSTEM",
              "ParentUser 'NT AUTHORITY\\SYSTEM' giu nguyen")
        check(f[1008]["User"] == "NT AUTHORITY\\SYSTEM", "svchost User SYSTEM giu nguyen")
        check(f[1001]["CommandLine"] == "C:\\Windows\\Explorer.EXE", "CommandLine thuong giu nguyen")
        check("%USERPROFILE%" in f[1003]["CommandLine"],
              "duong dan profile -> %USERPROFILE% trong CommandLine mshta")
        check("fixture-report.hta" in f[1003]["CommandLine"], "ten file .hta duoc giu (can cho rule)")
        check(f[1004]["SourceHostname"] == "ANONYMIZED", "SourceHostname = hostname -> ANONYMIZED")
        check(f[1010]["SourceHostname"] == "ANONYMIZED",
              "SourceHostname co suffix .localdomain -> ANONYMIZED")
        check(re.fullmatch(r"dns-[0-9a-f]{8}", f[1010]["DestinationHostname"]) is not None,
              "DestinationHostname 'router.local' -> tag hash dns-<8hex>")

        # IP class + port
        check(f[1004]["DestinationIp"] == "loopback" and f[1004]["DestinationIpClass"] == "loopback"
              and f[1004]["SourceIp"] == "loopback", "127.0.0.1 -> loopback (kem SourceIpClass)")
        check(f[1007]["DestinationIp"] == "private" and f[1007]["DestinationIpClass"] == "private",
              "10.0.0.10 -> private")
        check(f[1009]["DestinationIp"] == "public" and f[1009]["DestinationIpClass"] == "public",
              "8.8.8.8 -> public (mac dinh mask)")
        check(f[1010]["DestinationIp"] == "link-local" and f[1010]["DestinationIpClass"] == "link-local",
              "fe80::1 -> link-local")
        check(f[1010]["SourceIp"] == "private" and f[1010]["SourceIpClass"] == "private",
              "192.168.1.50 -> private (SourceIpClass)")
        ports_kept = {f[rid]["DestinationPort"] for rid in (1004, 1007, 1009, 1010)}
        check(ports_kept == {"8080", "443", "5353"}, "port giu nguyen: 8080/443/5353")
        check(all(f[r]["Protocol"] == p for r, p in ((1004, "tcp"), (1009, "tcp"), (1010, "udp"))),
              "Protocol giu nguyen")

        # whitelist field
        check(all("LogonGuid" not in f[r] and "LogonId" not in f[r]
                  for r in f if events[r]["event_id"] == 1),
              "LogonGuid/LogonId bi bo het")

        # --- 4) Che do --keep-public-ip: giu IP public, van mask IP rieng
        keep = run_tool(SCRIPT_DIR / "anonymize.py", "--in", str(inp), "--out", str(out2),
                        "--keep-public-ip", env_extra=env_bc)
        check(keep.returncode == 0, "anonymize --keep-public-ip exit 0")
        keep_lines = read_lines(out2 / "anon-raw-2026-12-08.jsonl")
        keep_events = {e["record_id"]: e["fields"] for e in (json.loads(l) for l in keep_lines)}
        check(keep_events[1009]["DestinationIp"] == "8.8.8.8", "keep-public: 8.8.8.8 giu nguyen")
        check(keep_events[1007]["DestinationIp"] == "private", "keep-public: 10.0.0.10 van bi mask")
        assert_no_sensitive(keep_lines, "keep-public")

        # --- 5) to_corpus -> schema detector
        corpus_path = tmp / "corpus_benign_organic.jsonl"
        tc = run_tool(SCRIPT_DIR / "to_corpus.py", "--in", str(out1), "--out", str(corpus_path))
        check(tc.returncode == 0, f"to_corpus exit 0 (stderr: {tc.stderr[:200]}); out: {tc.stdout[-300:]}")
        corpus_lines = read_lines(corpus_path)
        check(len(corpus_lines) == 10, f"corpus 10 record (got {len(corpus_lines)})")
        assert_no_sensitive(corpus_lines, "corpus")
        corpus_records = [json.loads(line) for line in corpus_lines]
        for rec in corpus_records:
            check(isinstance(rec["EventID"], int) and rec["EventID"] in (1, 3),
                  f"EventID int hop le ({rec['EventID']})")
            check(UTC_RE.fullmatch(rec["UtcTime"]) is not None,
                  f"UtcTime dung dinh dang corpus ({rec['UtcTime']})")
            check(rec["Computer"] == "ANONYMIZED", "Computer = ANONYMIZED")
            check(rec["label"] == "benign" and rec["tier"] == "organic",
                  "label=benign, tier=organic")
            if rec["EventID"] == 1:
                required = ["Image", "OriginalFileName", "CommandLine", "ProcessGuid",
                            "ParentProcessGuid", "ParentImage", "ParentCommandLine"]
                missing = [k for k in required if not rec.get(k)]
                check(not missing, f"EID1 day du field rule (thieu: {missing})")
            else:
                required = ["Image", "ProcessGuid", "Protocol", "Initiated",
                            "DestinationIpClass", "DestinationPort"]
                missing = [k for k in required if not rec.get(k)]
                check(not missing, f"EID3 day du field rule (thieu: {missing})")
        stamps = [rec["UtcTime"] for rec in corpus_records]
        check(stamps == sorted(stamps), "corpus sap xep theo UtcTime")

        # --- 6) Detector that cua repo chap nhan corpus, khong alert (benign stays benign)
        sys.path.insert(0, str(REPO_ROOT))
        from detector.detect import detect, read_jsonl  # noqa: E402

        results = detect(read_jsonl(corpus_path))
        eid1_rows = [r for r in results]
        check(len(eid1_rows) == 6, f"detector danh gia 6 event EID1 (got {len(eid1_rows)})")
        check(all(r["status"] == "no_match" for r in eid1_rows),
              "tat ca EID1 status=no_match (khong alert, khong incomplete)")
        check(all(not r["missing_fields"] for r in eid1_rows),
              "khong co missing_fields (field corpus day du)")
        check(sum(len(r["alerts"]) for r in eid1_rows) == 0,
              "0 alert tren corpus benign fixture")

        # --- 7) preview.py
        pv = run_tool(SCRIPT_DIR / "preview.py", "--in", str(out1))
        check(pv.returncode == 0, f"preview exit 0 (stderr: {pv.stderr[:200]})")
        check("Top Image" in pv.stdout and "Top ParentImage" in pv.stdout,
              "preview in top Image va ParentImage")
        check("mshta.exe=2, rundll32.exe=3" in pv.stdout,
              "preview dem dung LOLBin (EID1+EID3)")
        check("ti le co network: 40.0%" in pv.stdout, "preview ti le network 40%")
        check("Dong bi loc (drop): 0" in pv.stdout, "preview khong co dong bi loc")
        check("demo-user" not in pv.stdout.casefold(), "preview khong le username")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print()
    print(f"== PASS: {passed} assertions ==")
    print("Pipeline an danh -> corpus -> detector hoat dong dung tren fixture.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
