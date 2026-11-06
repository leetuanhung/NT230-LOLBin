"""Run one allowlisted Atomic Red Team test in the Windows VM and collect it.

Each invocation executes exactly one test, exports a narrow Sysmon window,
runs Atomic cleanup, pulls artifacts through QEMU Guest Agent, then evaluates
the existing detector.  Atomic definitions are never modified.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from detector.detect import detect, read_jsonl
from detector.evaluate import evaluate
from tools.vm_lab import REMOTE_ROOT, guest_exec, guest_exec_file, pull_file, push_bytes, push_file, qga, write_jsonl


ATOMIC_MODULE = r"C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1"

# Original Atomic tests that use only Windows-local executables and have no
# payload download prerequisite in the installed definitions (2026-11-06).
ALLOWLIST: dict[str, dict[str, Any]] = {
    "T1218.005-10": {"image": "mshta.exe", "name": "Mshta used to Execute PowerShell"},
    "T1218.011-2": {"image": "rundll32.exe", "name": "Rundll32 execute VBscript command"},
    "T1218.011-3": {"image": "rundll32.exe", "name": "Rundll32 execute VBscript command using Ordinal number"},
    "T1218.011-9": {"image": "rundll32.exe", "name": "Launches an executable using Rundll32 and pcwutl.dll"},
    "T1218.011-13": {"image": "rundll32.exe", "name": "Rundll32 with desk.cpl"},
    "T1218.011-15": {"image": "rundll32.exe", "name": "Rundll32 execute command via FileProtocolHandler"},
    "T1218.011-16": {"image": "rundll32.exe", "name": "Rundll32 execute payload by calling RouteTheCall"},
}


def _atomic_parts(atomic_id: str) -> tuple[str, int]:
    match = re.fullmatch(r"(T\d{4}\.\d{3})-(\d+)", atomic_id)
    if not match:
        raise ValueError(f"Atomic ID khong hop le: {atomic_id}")
    return match.group(1), int(match.group(2))


def _matching_guids(results: list[dict[str, Any]], image_name: str) -> list[str]:
    matches = []
    for item in results:
        image = str(item.get("Image", "")).replace("/", "\\").rsplit("\\", 1)[-1].casefold()
        if image == image_name.casefold() and item.get("ProcessGuid"):
            matches.append(str(item["ProcessGuid"]))
    if not matches:
        raise RuntimeError(f"Khong tim thay {image_name} trong cua so Sysmon cua run")
    return matches


def run_atomic(run_id: str, atomic_id: str) -> dict[str, Any]:
    if atomic_id not in ALLOWLIST:
        raise ValueError(f"{atomic_id} chua nam trong allowlist local-only")
    technique, test_number = _atomic_parts(atomic_id)
    spec = ALLOWLIST[atomic_id]
    qga({"execute": "guest-ping"})

    raw_dir = ROOT / "raw" / "runs" / run_id
    report_dir = ROOT / "reports" / "runs" / run_id
    if raw_dir.exists() or report_dir.exists():
        raise FileExistsError(f"Run ID da ton tai: {run_id}")

    guest_exec(f"New-Item -ItemType Directory -Force -Path '{REMOTE_ROOT}' | Out-Null")
    push_file(ROOT / "tools" / "export-sysmon.ps1", REMOTE_ROOT + r"\export-sysmon.ps1")

    remote_base = REMOTE_ROOT + f"\\{run_id}"
    remote_telemetry = remote_base + "-sysmon.jsonl"
    remote_execution = remote_base + "-atomic.csv"
    remote_details = remote_base + "-details.txt"
    remote_prereqs = remote_base + "-prereqs.txt"
    remote_status = remote_base + "-status.json"
    remote_script = remote_base + "-run.ps1"

    script = rf"""
$ErrorActionPreference = 'Stop'
$yamlModulePath = (Get-Module -ListAvailable powershell-yaml | Select-Object -First 1).Path
if (-not $yamlModulePath) {{
  $yamlModulePath = (Get-ChildItem 'C:\Users\*\Documents\WindowsPowerShell\Modules\powershell-yaml\*\powershell-yaml.psd1' -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1).FullName
}}
if (-not $yamlModulePath) {{ throw 'powershell-yaml module not found' }}
Import-Module $yamlModulePath -Force
Import-Module '{ATOMIC_MODULE}' -Force
$status = [ordered]@{{ run_id='{run_id}'; atomic_id='{atomic_id}'; started=(Get-Date).ToString('o'); execution='pending'; cleanup='pending' }}
try {{
  Invoke-AtomicTest {technique} -TestNumbers {test_number} -ShowDetails *>&1 | Out-File '{remote_details}' -Encoding utf8
  Invoke-AtomicTest {technique} -TestNumbers {test_number} -CheckPrereqs *>&1 | Out-File '{remote_prereqs}' -Encoding utf8
  $labStart = Get-Date
  Invoke-AtomicTest {technique} -TestNumbers {test_number} -ExecutionLogPath '{remote_execution}' -Confirm:$false
  $status.execution = 'success'
  Start-Sleep -Seconds 3
  & '{REMOTE_ROOT}\export-sysmon.ps1' -OutputPath '{remote_telemetry}' -StartTime $labStart.AddSeconds(-2)
}}
catch {{
  $status.execution = 'failed'
  $status.error = $_.Exception.Message
}}
finally {{
  try {{
    Invoke-AtomicTest {technique} -TestNumbers {test_number} -Cleanup -Confirm:$false
    # Some original atomics have no cleanup command even though their marker
    # application remains open.  Contain only the documented GUI markers.
    Stop-Process -Name calculator,CalculatorApp,notepad -Force -ErrorAction SilentlyContinue
    $status.cleanup = 'success'
  }} catch {{
    $status.cleanup = 'failed'
    $status.cleanup_error = $_.Exception.Message
  }}
  $status.finished = (Get-Date).ToString('o')
  $status | ConvertTo-Json -Depth 4 | Set-Content '{remote_status}' -Encoding utf8
}}
if ($status.execution -ne 'success') {{ exit 2 }}
"""
    push_bytes(script.encode("utf-8-sig"), remote_script)
    started = datetime.now(timezone.utc)
    execution_error: str | None = None
    try:
        guest_exec_file(remote_script, timeout=300)
    except Exception as error:  # artifacts/status are still pulled when possible
        execution_error = str(error)

    artifacts = {
        "telemetry": (remote_telemetry, raw_dir / f"{run_id}-sysmon.jsonl"),
        "atomic_log": (remote_execution, raw_dir / f"{run_id}-atomic.csv"),
        "details": (remote_details, raw_dir / f"{run_id}-details.txt"),
        "prereqs": (remote_prereqs, raw_dir / f"{run_id}-prereqs.txt"),
        "status": (remote_status, raw_dir / f"{run_id}-status.json"),
    }
    pulled: dict[str, Path] = {}
    for name, (remote, local) in artifacts.items():
        try:
            pull_file(remote, local)
            pulled[name] = local
        except Exception:
            pass
    if execution_error:
        raise RuntimeError(f"Atomic run failed; retained {sorted(pulled)}: {execution_error}")
    if "telemetry" not in pulled or "status" not in pulled:
        raise RuntimeError(f"Run completed but required artifacts are missing: {sorted(pulled)}")

    status = json.loads(pulled["status"].read_text(encoding="utf-8-sig"))
    results = detect(read_jsonl(pulled["telemetry"]))
    guids = _matching_guids(results, spec["image"])
    journal = {
        "run_id": run_id,
        "Computer": results[0]["Computer"],
        "label": "simulated_abuse",
        "process_guids": guids,
        "run_status": "success" if status.get("execution") == "success" else "failed",
        "telemetry_status": "complete",
    }
    metadata = {
        "run_id": run_id,
        "source": "Atomic Red Team",
        "atomic_id": atomic_id,
        "atomic_test_name": spec["name"],
        "execution": "original",
        "started_utc": started.isoformat(),
        "collected_utc": datetime.now(timezone.utc).isoformat(),
        "cleanup_status": status.get("cleanup"),
    }
    write_jsonl(raw_dir / f"{run_id}-metadata.jsonl", [metadata])
    write_jsonl(report_dir / f"{run_id}-results.jsonl", results)
    write_jsonl(report_dir / f"{run_id}-journal.jsonl", [journal])
    evaluation = evaluate(results, [journal])
    report_dir.mkdir(parents=True, exist_ok=True)
    evaluation_path = report_dir / f"{run_id}-evaluation.json"
    evaluation_path.write_text(json.dumps(evaluation, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {
        "run_id": run_id,
        "atomic_id": atomic_id,
        "events": sum(1 for _ in pulled["telemetry"].open(encoding="utf-8-sig")),
        "matching_processes": len(guids),
        "outcome": evaluation["runs"][0]["outcome"],
        "cleanup": status.get("cleanup"),
        "raw": str(raw_dir.relative_to(ROOT)),
        "report": str(evaluation_path.relative_to(ROOT)),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run one local-only Atomic test in Win11-Malware")
    parser.add_argument("run_id", help="Unique dataset run ID, for example ART-R02")
    parser.add_argument("atomic_id", choices=sorted(ALLOWLIST), help="Allowlisted Atomic test ID")
    parser.add_argument("--list", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    print(json.dumps(run_atomic(args.run_id, args.atomic_id), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
