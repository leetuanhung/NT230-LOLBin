"""Run a JSON list of lab scenarios in the Windows VM and collect Sysmon events.

The VM is reverted to LOLBIN_SNAPSHOT once, then the cases run one after another
in the guest agent's session. Alerts are never shown while collecting.

  python3 tools/scenario_runner.py --cases tools/heldout3/benign.json --out raw/heldout3-20261219

Case fields: id, label (benign | simulated_abuse), binary, description, program,
selector {image, contains}; optional arguments, cwd, parent (powershell | cmd),
launch ("wmi" creates the process through the local WMI service),
task (an existing scheduled task to start instead of program), files
[{path, text}], setup (PowerShell), serve (true starts a guest-local web server
on port 18090), evidence (a file the program must create), wait (seconds).
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from vm_lab import URI, VM, guest_exec, guest_exec_file, pull_file, push_bytes, push_file, qga

SNAPSHOT = os.environ.get("LOLBIN_SNAPSHOT", "09-heldout3-baseline-20261219")
ADMIN = r"C:\ProgramData\LOLBinLab\heldout3"
WEB = ADMIN + r"\web"
PORT = 18090


def virsh(*arguments, check=True):
    done = subprocess.run(["virsh", "-c", URI, *arguments], capture_output=True, text=True)
    if check and done.returncode:
        raise RuntimeError(done.stderr.strip())
    return done.stdout.strip()


def boot():
    virsh("destroy", VM, check=False)
    virsh("snapshot-revert", VM, SNAPSHOT)
    virsh("start", VM)
    deadline = time.monotonic() + 240
    while True:
        try:
            qga({"execute": "guest-ping"})
            break
        except RuntimeError:
            if time.monotonic() > deadline:
                raise TimeoutError("QEMU guest agent did not answer")
            time.sleep(1)
    guest_exec(f"New-Item -ItemType Directory -Force '{WEB}' | Out-Null")
    push_file(ROOT / "tools/export-sysmon.ps1", ADMIN + r"\export-sysmon.ps1")
    push_file(ROOT / "tools/heldout3/listener.ps1", ADMIN + r"\listener.ps1")
    guest_exec(
        "Start-Process powershell.exe -WindowStyle Hidden -ArgumentList "
        f"'-NoProfile -ExecutionPolicy Bypass -File {ADMIN}\\listener.ps1 -Port {PORT} -Root {WEB} -Log {ADMIN}\\requests.log'; "
        f"for ($i=0; $i -lt 80 -and -not (Test-Path '{ADMIN}\\requests.log.ready'); $i++) {{ Start-Sleep -Milliseconds 250 }}; "
        "if ((Get-Service Sysmon64).Status -ne 'Running') { throw 'Sysmon is not running' }")


def quote(text):
    return "'" + text.replace("'", "''") + "'"


def guest_script(case):
    cwd = case.get("cwd", r"C:\Windows\System32")
    arguments = case.get("arguments", "")
    if "task" in case:
        launch = f"schtasks /run /tn {quote(case['task'])} | Out-Null"
    elif case.get("launch") == "wmi":
        line = f'"{case["program"]}" {arguments}'.strip()
        launch = (f"$made=Invoke-CimMethod Win32_Process -MethodName Create -Arguments @{{CommandLine={quote(line)};CurrentDirectory={quote(cwd)}}}; "
                  "if ($made.ReturnValue) { throw \"WMI create failed: $($made.ReturnValue)\" }")
    elif case.get("parent", "powershell") == "cmd":
        launch = (f"Start-Process cmd.exe -WorkingDirectory {quote(cwd)} -WindowStyle Hidden "
                  f"-ArgumentList {quote('/c ' + case['program'] + ' ' + arguments)}")
    else:
        launch = (f"Start-Process -FilePath {quote(case['program'])} -WorkingDirectory {quote(cwd)}"
                  + (f" -ArgumentList {quote(arguments)}" if arguments else ""))
    evidence = quote(case["evidence"]) if "evidence" in case else "$null"
    return f"""
$ErrorActionPreference='Stop'; $problem=''; $evidence={evidence}
{case.get('setup', '')}
$before=@(Get-Process | % Id)
$start=Get-Date; Start-Sleep -Milliseconds 400
try {{ {launch} }} catch {{ $problem="$_" }}
$limit={case.get('wait', 5)}*4
for ($i=0; $i -lt $limit; $i++) {{ if ($evidence -and (Test-Path -LiteralPath $evidence)) {{ break }}; Start-Sleep -Milliseconds 250 }}
Start-Sleep -Seconds 2
$seen=if ($evidence) {{ Test-Path -LiteralPath $evidence }} else {{ $true }}
Remove-Item '{ADMIN}\\case.jsonl' -EA SilentlyContinue
& '{ADMIN}\\export-sysmon.ps1' -OutputPath '{ADMIN}\\case.jsonl' -StartTime $start | Out-Null
$keep='svchost','conhost','sysmon64','msmpeng','dllhost','wmiprvse','taskhostw','searchindexer','trustedinstaller','tiworker','qemu-ga','runtimebroker'
Get-Process | ? {{ $before -notcontains $_.Id -and $_.Id -ne $PID -and $keep -notcontains $_.Name }} | Stop-Process -Force -EA SilentlyContinue
[ordered]@{{evidence=[bool]$seen;problem=$problem}} | ConvertTo-Json -Compress | Set-Content -Encoding utf8 '{ADMIN}\\status.json'
"""


def run_case(case, out):
    folder = out / case["id"]
    for item in case.get("files", []):
        guest_exec(f"New-Item -ItemType Directory -Force {quote(item['path'].rpartition(chr(92))[0])} | Out-Null")
        push_bytes(item["text"].encode("utf-8"), item["path"])
    push_bytes(guest_script(case).encode("utf-8-sig"), ADMIN + r"\case.ps1")
    guest_exec_file(ADMIN + r"\case.ps1", timeout=90)
    folder.mkdir(parents=True)
    pull_file(ADMIN + r"\status.json", folder / "status.json")
    status = json.loads((folder / "status.json").read_text(encoding="utf-8-sig"))
    log = folder / f"{case['id']}-sysmon.jsonl"
    pull_file(ADMIN + r"\case.jsonl", log)
    events = [json.loads(line) for line in log.read_text(encoding="utf-8-sig").splitlines() if line.strip()]
    wanted = case["selector"]
    guids = [e["ProcessGuid"] for e in events if int(e["EventID"]) == 1
             and e["Image"].casefold().endswith(wanted["image"].casefold())
             and wanted.get("contains", "").casefold() in e["CommandLine"].casefold()]
    valid = bool(guids and status["evidence"] and not status["problem"])
    record = {
        "run_id": case["id"], "label": case["label"], "binary": case["binary"],
        "description": case["description"],
        "Computer": next((e["Computer"] for e in events), "unknown"),
        "process_guids": guids or ["missing:" + case["id"]],
        "run_status": "success" if valid else "blocked",
        "telemetry_status": "complete" if guids else "missing",
        "evidence_seen": status["evidence"], "problem": status["problem"],
        "event_ids": {str(i): sum(int(e["EventID"]) == i for e in events) for i in (1, 3, 7, 11)},
    }
    (folder / "journal.json").write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--only", help="Comma-separated run ids")
    args = parser.parse_args()
    cases = json.loads(args.cases.read_text(encoding="utf-8"))
    if len({c["id"] for c in cases}) != len(cases):
        parser.error("Run ids must be unique")
    cases = [c for c in cases if (not args.only or c["id"] in args.only.split(","))
             and not (args.out / c["id"]).exists()]
    boot()
    try:
        for case in cases:
            began = time.monotonic()
            try:
                record = run_case(case, args.out)
                print(case["id"], record["run_status"], record["telemetry_status"], record["problem"][:120],
                      record["event_ids"], f"{time.monotonic() - began:.0f}s", flush=True)
            except (RuntimeError, TimeoutError, OSError, ValueError) as problem:
                print(case["id"], "runner error:", str(problem)[:300], flush=True)
    finally:
        virsh("destroy", VM, check=False)


if __name__ == "__main__":
    main()
