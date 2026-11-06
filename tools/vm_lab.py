"""Automate controlled Sysmon runs in the Win11-Malware QEMU VM.

The script uses QEMU Guest Agent, runs only built-in harmless scenarios, pulls
raw telemetry to raw/runs/, then runs the local detector and evaluator.
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from detector.detect import detect, read_jsonl
from detector.evaluate import evaluate


VM = os.environ.get("LOLBIN_VM", "Win11-Malware")
URI = os.environ.get("LOLBIN_LIBVIRT_URI", "qemu:///system")
REMOTE_ROOT = os.environ.get("LOLBIN_REMOTE_ROOT", r"C:\ProgramData\LOLBinLab")

SCENARIOS = {
    "B02-01": {
        "label": "benign",
        "description": "Launch Notepad normally from PowerShell",
        "script": r"""
$p = Start-Process "$env:WINDIR\System32\notepad.exe" -PassThru
Start-Sleep -Seconds 3
Stop-Process -Id $p.Id -ErrorAction SilentlyContinue
""",
        "selector": {"image": "notepad.exe"},
    },
    "B02-02": {
        "label": "benign",
        "description": "Launch Notepad normally from PowerShell, narrow capture window",
        "script": r"""
$p = Start-Process "$env:WINDIR\System32\notepad.exe" -PassThru
Start-Sleep -Seconds 3
Stop-Process -Id $p.Id -ErrorAction SilentlyContinue
""",
        "selector": {"image": "notepad.exe"},
    },
    "B02-03": {
        "label": "benign",
        "description": "Repeat normal Notepad launch",
        "script": r"""
$p = Start-Process "$env:WINDIR\System32\notepad.exe" -PassThru
Start-Sleep -Seconds 2
Stop-Process -Id $p.Id -ErrorAction SilentlyContinue
""",
        "selector": {"image": "notepad.exe"},
    },
    "B03-01": {
        "label": "benign",
        "description": "Use rundll32 with a named export from a Windows system DLL",
        "script": r"""
$p = Start-Process "$env:WINDIR\System32\rundll32.exe" -ArgumentList "$env:WINDIR\System32\shell32.dll,Control_RunDLL" -PassThru
Start-Sleep -Seconds 3
Stop-Process -Id $p.Id -ErrorAction SilentlyContinue
""",
        "selector": {"image": "rundll32.exe", "command_contains": "Control_RunDLL"},
    },
    "B04-01": {
        "label": "benign",
        "description": "Launch mshta with no arguments and stop it",
        "script": r"""
$p = Start-Process "$env:WINDIR\System32\mshta.exe" -PassThru
Start-Sleep -Seconds 2
Stop-Process -Id $p.Id -ErrorAction SilentlyContinue
""",
        "selector": {"image": "mshta.exe"},
    },
    "M01-01": {
        "label": "simulated_abuse",
        "description": "Open a local harmless HTA marker from a user-writable path",
        "script": r"""
$dir = 'C:\Users\Public\lolbin-lab'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$hta = @'
<html><head><hta:application showintaskbar="no" windowstate="minimize" /></head>
<script language="VBScript">
Set f = CreateObject("Scripting.FileSystemObject").CreateTextFile("C:\Users\Public\lolbin-lab\m1-ok.txt", True)
f.WriteLine "harmless-marker"
f.Close
window.close
</script></html>
'@
Set-Content -LiteralPath "$dir\m1-marker.hta" -Value $hta -Encoding ASCII
Start-Process "$env:WINDIR\System32\mshta.exe" -ArgumentList "$dir\m1-marker.hta" -Wait
if (-not (Test-Path "$dir\m1-ok.txt")) { throw 'HTA marker did not complete' }
""",
        "selector": {"image": "mshta.exe", "command_contains": "m1-marker.hta"},
    },
    "M01-02": {
        "label": "simulated_abuse",
        "description": "Use mshta inline JavaScript that immediately closes",
        "script": r"""
$p = Start-Process "$env:WINDIR\System32\mshta.exe" -ArgumentList 'javascript:close()' -PassThru
Start-Sleep -Seconds 2
Stop-Process -Id $p.Id -ErrorAction SilentlyContinue
""",
        "selector": {"image": "mshta.exe", "command_contains": "javascript:"},
    },
    "M01-03": {
        "label": "simulated_abuse",
        "description": "Repeat harmless local HTA marker",
        "script": r"""
$dir = 'C:\Users\Public\lolbin-lab'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$hta = '<html><script language="VBScript">window.close</script></html>'
Set-Content -LiteralPath "$dir\m1-repeat.hta" -Value $hta -Encoding ASCII
Start-Process "$env:WINDIR\System32\mshta.exe" -ArgumentList "$dir\m1-repeat.hta" -Wait
""",
        "selector": {"image": "mshta.exe", "command_contains": "m1-repeat.hta"},
    },
    "M02-01": {
        "label": "simulated_abuse",
        "description": "HTA from Program Files launches Notepad as a harmless child",
        "script": r"""
$dir = 'C:\Program Files\LOLBinLab'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$hta = @'
<html><head><hta:application showintaskbar="no" windowstate="minimize" /></head>
<script language="VBScript">
CreateObject("WScript.Shell").Run "notepad.exe", 0, False
window.close
</script></html>
'@
Set-Content -LiteralPath "$dir\m2-child.hta" -Value $hta -Encoding ASCII
Start-Process "$env:WINDIR\System32\mshta.exe" -ArgumentList "$dir\m2-child.hta" -Wait
Start-Sleep -Seconds 2
Stop-Process -Name notepad -ErrorAction SilentlyContinue
""",
        "selector": {"image": "notepad.exe"},
    },
    "M02-02": {
        "label": "simulated_abuse",
        "description": "HTA from Program Files launches Notepad with bounded process lifetime",
        "script": r"""
$dir = 'C:\Program Files\LOLBinLab'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$hta = @'
<html><head><hta:application showintaskbar="no" windowstate="minimize" /></head>
<script language="VBScript">
CreateObject("WScript.Shell").Run "notepad.exe", 0, False
window.close
</script></html>
'@
Set-Content -LiteralPath "$dir\m2-child-bounded.hta" -Value $hta -Encoding ASCII
$p = Start-Process "$env:WINDIR\System32\mshta.exe" -ArgumentList "$dir\m2-child-bounded.hta" -PassThru
Start-Sleep -Seconds 3
Stop-Process -Id $p.Id -ErrorAction SilentlyContinue
Stop-Process -Name notepad -ErrorAction SilentlyContinue
""",
        "selector": {"image": "notepad.exe"},
    },
    "M02-03": {
        "label": "simulated_abuse",
        "description": "Quoted HTA path from Program Files launches Notepad",
        "script": r"""
$dir = 'C:\Program Files\LOLBinLab'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$hta = @'
<html><head><hta:application showintaskbar="no" windowstate="minimize" /></head>
<script language="VBScript">
CreateObject("WScript.Shell").Run "notepad.exe", 0, False
window.close
</script></html>
'@
$htaPath = "$dir\m2-child-quoted.hta"
Set-Content -LiteralPath $htaPath -Value $hta -Encoding ASCII
$p = Start-Process "$env:WINDIR\System32\mshta.exe" -ArgumentList ('"' + $htaPath + '"') -PassThru
Start-Sleep -Seconds 4
Stop-Process -Id $p.Id -ErrorAction SilentlyContinue
Stop-Process -Name notepad -ErrorAction SilentlyContinue
""",
        "selector": {"image": "notepad.exe"},
    },
    "M02-04": {
        "label": "simulated_abuse",
        "description": "HTA from Program Files launches cmd to write a harmless marker",
        "script": r"""
$dir = 'C:\Program Files\LOLBinLab'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$hta = @'
<html><head><hta:application showintaskbar="no" windowstate="minimize" /></head>
<script language="VBScript">
CreateObject("WScript.Shell").Run "cmd.exe /c echo harmless-marker>C:\Users\Public\lolbin-lab\m2-ok.txt", 0, True
window.close
</script></html>
'@
$htaPath = "$dir\m2-cmd-child.hta"
Set-Content -LiteralPath $htaPath -Value $hta -Encoding ASCII
$p = Start-Process "$env:WINDIR\System32\mshta.exe" -ArgumentList ('"' + $htaPath + '"') -PassThru
Start-Sleep -Seconds 4
Stop-Process -Id $p.Id -ErrorAction SilentlyContinue
""",
        "selector": {"image": "cmd.exe", "command_contains": "harmless-marker"},
    },
    "R01-01": {
        "label": "simulated_abuse",
        "description": "Call a Microsoft DLL copy from a user-writable path with rundll32",
        "script": r"""
$dir = 'C:\Users\Public\lolbin-lab'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Copy-Item "$env:WINDIR\System32\shell32.dll" "$dir\r1-marker.dll" -Force
$p = Start-Process "$env:WINDIR\System32\rundll32.exe" -ArgumentList "$dir\r1-marker.dll,Control_RunDLL" -PassThru
Start-Sleep -Seconds 3
Stop-Process -Id $p.Id -ErrorAction SilentlyContinue
""",
        "selector": {"image": "rundll32.exe", "command_contains": "r1-marker.dll"},
    },
    "R01-02": {
        "label": "simulated_abuse",
        "description": "Use rundll32 ordinal export on a Windows system DLL",
        "script": r"""
$p = Start-Process "$env:WINDIR\System32\rundll32.exe" -ArgumentList "$env:WINDIR\System32\shell32.dll,#61" -PassThru
Start-Sleep -Seconds 3
Stop-Process -Id $p.Id -ErrorAction SilentlyContinue
""",
        "selector": {"image": "rundll32.exe", "command_contains": "#61"},
    },
    "R01-03": {
        "label": "simulated_abuse",
        "description": "Repeat user-writable Microsoft DLL copy invocation",
        "script": r"""
$dir = 'C:\Users\Public\lolbin-lab'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Copy-Item "$env:WINDIR\System32\shell32.dll" "$dir\r1-repeat.dll" -Force
$p = Start-Process "$env:WINDIR\System32\rundll32.exe" -ArgumentList "$dir\r1-repeat.dll,Control_RunDLL" -PassThru
Start-Sleep -Seconds 3
Stop-Process -Id $p.Id -ErrorAction SilentlyContinue
""",
        "selector": {"image": "rundll32.exe", "command_contains": "r1-repeat.dll"},
    },
}


def qga(payload: dict[str, Any]) -> dict[str, Any]:
    command = ["virsh", "-c", URI, "qemu-agent-command", VM, json.dumps(payload, separators=(",", ":"))]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip() or "virsh qemu-agent-command failed")
    value = json.loads(result.stdout)
    if "error" in value:
        raise RuntimeError(value["error"])
    return value.get("return", {})


def guest_exec_args(arguments: list[str], *, timeout: int = 120) -> str:
    started = qga({"execute": "guest-exec", "arguments": {
        "path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "arg": ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", *arguments],
        "capture-output": True,
    }})
    pid = started["pid"]
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = qga({"execute": "guest-exec-status", "arguments": {"pid": pid}})
        if status.get("exited"):
            stdout = base64.b64decode(status.get("out-data", "")).decode("utf-8", "replace")
            stderr = base64.b64decode(status.get("err-data", "")).decode("utf-8", "replace")
            if status.get("exitcode", 0) != 0:
                raise RuntimeError(stderr or stdout or f"Guest command failed with {status.get('exitcode')}")
            return stdout
        time.sleep(0.25)
    raise TimeoutError("Guest command timed out")


def guest_exec(script: str, *, timeout: int = 120) -> str:
    return guest_exec_args(["-Command", script], timeout=timeout)


def guest_exec_file(path: str, *, timeout: int = 120) -> str:
    return guest_exec_args(["-File", path], timeout=timeout)


def push_file(local: Path, remote: str) -> None:
    push_bytes(local.read_bytes(), remote)


def push_bytes(data: bytes, remote: str) -> None:
    handle = qga({"execute": "guest-file-open", "arguments": {"path": remote, "mode": "w"}})
    try:
        for offset in range(0, len(data), 48 * 1024):
            chunk = data[offset:offset + 48 * 1024]
            qga({"execute": "guest-file-write", "arguments": {
                "handle": handle, "buf-b64": base64.b64encode(chunk).decode("ascii"),
            }})
    finally:
        qga({"execute": "guest-file-close", "arguments": {"handle": handle}})


def pull_file(remote: str, local: Path) -> None:
    handle = qga({"execute": "guest-file-open", "arguments": {"path": remote, "mode": "r"}})
    try:
        local.parent.mkdir(parents=True, exist_ok=True)
        with local.open("xb") as stream:
            while True:
                part = qga({"execute": "guest-file-read", "arguments": {"handle": handle, "count": 48 * 1024}})
                stream.write(base64.b64decode(part.get("buf-b64", "")))
                if part.get("eof"):
                    break
    finally:
        qga({"execute": "guest-file-close", "arguments": {"handle": handle}})


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        for record in records:
            stream.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")


def select_guids(results: list[dict[str, Any]], selector: dict[str, str]) -> list[str]:
    chosen = []
    for item in results:
        image = item["Image"].replace("/", "\\").rsplit("\\", 1)[-1].casefold()
        if image != selector["image"].casefold():
            continue
        if selector.get("command_contains", "").casefold() not in item["CommandLine"].casefold():
            continue
        chosen.append(item["ProcessGuid"])
    if not chosen:
        raise RuntimeError(f"No process matched selector {selector}")
    return chosen


def run_scenario(run_id: str) -> dict[str, Any]:
    scenario = SCENARIOS[run_id]
    qga({"execute": "guest-ping"})
    guest_exec(f"New-Item -ItemType Directory -Force -Path '{REMOTE_ROOT}' | Out-Null")
    push_file(ROOT / "tools" / "export-sysmon.ps1", REMOTE_ROOT + r"\export-sysmon.ps1")
    start = datetime.now(timezone.utc)
    remote_log = REMOTE_ROOT + f"\\{run_id}-sysmon.jsonl"
    run_and_export = (
        "$labStart = Get-Date\n"
        + scenario["script"]
        + "\n"
        + f"& '{REMOTE_ROOT}\\export-sysmon.ps1' -OutputPath '{remote_log}' -StartTime $labStart"
    )
    remote_run_script = REMOTE_ROOT + f"\\{run_id}-run.ps1"
    push_bytes(run_and_export.encode("utf-8-sig"), remote_run_script)
    guest_exec_file(remote_run_script)

    raw_dir = ROOT / "raw" / "runs" / run_id
    telemetry = raw_dir / f"{run_id}-sysmon.jsonl"
    pull_file(remote_log, telemetry)
    results = detect(read_jsonl(telemetry))
    guids = select_guids(results, scenario["selector"])
    journal_record = {
        "run_id": run_id,
        "Computer": results[0]["Computer"],
        "label": scenario["label"],
        "process_guids": guids,
        "run_status": "success",
        "telemetry_status": "complete",
    }
    metadata = {
        "run_id": run_id,
        "scenario": scenario["description"],
        "label_source": "predefined controlled scenario",
        "started_utc": start.isoformat(),
        "collected_utc": datetime.now(timezone.utc).isoformat(),
        "selector": scenario["selector"],
    }
    write_jsonl(raw_dir / f"{run_id}-metadata.jsonl", [metadata])

    report_dir = ROOT / "reports" / "runs" / run_id
    write_jsonl(report_dir / f"{run_id}-results.jsonl", results)
    write_jsonl(report_dir / f"{run_id}-journal.jsonl", [journal_record])
    report = evaluate(results, [journal_record])
    report_dir.mkdir(parents=True, exist_ok=True)
    with (report_dir / f"{run_id}-evaluation.json").open("x", encoding="utf-8") as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2, sort_keys=True)
        stream.write("\n")
    return {
        "run_id": run_id,
        "events": sum(1 for _ in telemetry.open(encoding="utf-8-sig")),
        "processes": len(results),
        "alerts": sum(len(item["alerts"]) for item in results),
        "outcome": report["runs"][0]["outcome"],
        "raw": str(telemetry.relative_to(ROOT)),
        "report": str((report_dir / f"{run_id}-evaluation.json").relative_to(ROOT)),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Automate safe LOLBin lab runs through QEMU Guest Agent")
    parser.add_argument("run_id", choices=sorted(SCENARIOS))
    args = parser.parse_args()
    print(json.dumps(run_scenario(args.run_id), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
