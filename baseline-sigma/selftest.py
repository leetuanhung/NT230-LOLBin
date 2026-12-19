"""Self-test cho sigma_port: kiểm chứng semantics trên các giá trị gốc của YAML.

Chạy: python3 baseline-sigma/selftest.py
Mọi assertion đều dùng ví dụ từ chính các rule đã port (không phải corpus).
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sigma_port import load_rule  # noqa: E402

RULE_DIR = Path(__file__).resolve().parent / "rules"
FAILURES = []


def check(label: str, got: bool, expected: bool) -> None:
    status = "PASS" if got == expected else "FAIL"
    if got != expected:
        FAILURES.append(label)
    print(f"  [{status}] {label}: got={got} expected={expected}")


def rule(name: str):
    return load_rule(RULE_DIR / f"{name}.yml", "selftest", "0")


def ev(event_id=1, **kw):
    base = {"EventID": event_id, "Image": kw.pop("Image", "C:\\Windows\\System32\\x.exe"),
            "CommandLine": kw.pop("CommandLine", "x.exe")}
    base.update(kw)
    return base


print("== proc_creation_win_mshta_http ==")
r = rule("proc_creation_win_mshta_http")
check("mshta + https", r.matches(ev(Image="C:\\Windows\\System32\\mshta.exe",
      CommandLine='mshta.exe https://example.com/x.hta')), True)
check("case-insensitive HTTP", r.matches(ev(Image="C:\\Windows\\System32\\mshta.exe",
      CommandLine='mshta.exe HTTPS://EXAMPLE.COM')), True)
check("OriginalFileName OR-path", r.matches(ev(Image="C:\\custom\\mshta_renamed.exe",
      OriginalFileName="MSHTA.EXE", CommandLine="x http://a")), True)
check("mshta không URL", r.matches(ev(Image="C:\\Windows\\System32\\mshta.exe",
      CommandLine='mshta.exe C:\\local\\x.hta')), False)
check("rundll32 + URL không phải mshta", r.matches(ev(
      Image="C:\\Windows\\System32\\rundll32.exe", CommandLine="http://a")), False)

print("== proc_creation_win_rundll32_by_ordinal ==")
r = rule("proc_creation_win_rundll32_by_ordinal")
check("',#61'", r.matches(ev(Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe shell32.dll,#61')), True)
check("', #12'", r.matches(ev(Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe shell32.dll, #12')), True)
check("'.dll #' (Sysmon bỏ dấu phẩy)", r.matches(ev(Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe shell32.dll #12')), True)
check("filter EDGEHTML #141", r.matches(ev(Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe EDGEHTML.dll,#141')), False)
check("named export không ordinal", r.matches(ev(Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe shell32.dll,Control_RunDLL')), False)

print("== proc_creation_win_rundll32_uncommon_dll_extension ==")
r = rule("proc_creation_win_rundll32_uncommon_dll_extension")
check("module .init", r.matches(ev(Image="C:\\Windows\\SysWOW64\\rundll32.exe",
      CommandLine='rundll32.exe C:\\Users\\u\\x\\_WT.init,krnl')), True)
check("module .png", r.matches(ev(Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe C:\\Users\\u\\Downloads\\calc.png, StartW')), True)
check("RunHTMLApplication (không extension quen thuộc)", r.matches(ev(
      Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe javascript:"\\..\\mshtml,RunHTMLApplication ";x')), True)
check("filter .dll,Control_RunDLL", r.matches(ev(Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe shell32.dll,Control_RunDLL timedate.cpl')), False)
check("filter .dll (space)", r.matches(ev(Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe shell32.dll #61')), False)
check("filter streamci", r.matches(ev(Image="C:\\Windows\\System32\\rundll32.exe",
      ParentImage="C:\\Windows\\System32\\svchost.exe",
      CommandLine='rundll32.exe streamci,StreamingDeviceSetup {eeab7790},asyncmac')), False)

print("== proc_creation_win_rundll32_susp_activity ==")
r = rule("proc_creation_win_rundll32_susp_activity")
check("url.dll FileProtocolHandler", r.matches(ev(Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe url.dll,FileProtocolHandler C:\\x\\readme.txt')), True)
check("filter screensaver", r.matches(ev(Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe shell32.dll,Control_RunDLL desk.cpl,screensaver,@screensaver')), False)
check("filter parent control.exe", r.matches(ev(Image="C:\\Windows\\System32\\rundll32.exe",
      ParentImage="C:\\Windows\\System32\\control.exe", ParentCommandLine="control.exe .cpl",
      CommandLine='rundll32.exe Shell32.dll,Control_RunDLL timedate.cpl')), False)
check("zipfldr RouteTheCall", r.matches(ev(Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe zipfldr.dll,RouteTheCall C:\\x\\f.zip')), True)

print("== proc_creation_win_mshta_susp_child_processes ==")
r = rule("proc_creation_win_mshta_susp_child_processes")
check("con cmd.exe từ mshta", r.matches(ev(Image="C:\\Windows\\System32\\cmd.exe",
      CommandLine="cmd /c x", ParentImage="C:\\Windows\\System32\\mshta.exe")), True)
check("con powershell từ mshta", r.matches(ev(Image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      CommandLine="powershell x", ParentImage="C:\\Windows\\System32\\mshta.exe")), True)
check("parent không phải mshta", r.matches(ev(Image="C:\\Windows\\System32\\cmd.exe",
      CommandLine="cmd /c x", ParentImage="C:\\Windows\\System32\\explorer.exe")), False)

print("== net_connection_win_rundll32_net_connections ==")
r = rule("net_connection_win_rundll32_net_connections", )
check("EID3 rundll32 IP public", r.matches(ev(event_id=3, Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine="", Initiated="true", DestinationIp="8.8.8.8", DestinationPort="443")), True)
check("IP private 10.x bị lọc", r.matches(ev(event_id=3, Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine="", Initiated="true", DestinationIp="10.0.0.5", DestinationPort="443")), False)
check("loopback IPv6 bị lọc", r.matches(ev(event_id=3, Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine="", Initiated="true", DestinationIp="::1", DestinationPort="80")), False)
check("Microsoft range 20.x bị lọc", r.matches(ev(event_id=3, Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine="", Initiated="true", DestinationIp="20.1.2.3", DestinationPort="443")), False)
check("Initiated=false", r.matches(ev(event_id=3, Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine="", Initiated="false", DestinationIp="8.8.8.8", DestinationPort="443")), False)
check("EID3 thiếu CommandLine: filter sdb không áp, vẫn bắn", r.matches(ev(event_id=3,
      Image="C:\\Windows\\System32\\rundll32.exe", Initiated="true",
      DestinationIp="8.8.8.8", DestinationPort="443")), True)

print("== proc_creation_win_rundll32_mshtml_runhtmlapplication ==")
r = rule("proc_creation_win_rundll32_mshtml_runhtmlapplication")
check("javascript mshtml RunHTMLApplication", r.matches(ev(
      Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe javascript:"\\..\\mshtml,RunHTMLApplication ";document.write();x')), True)
check("thiếu \\..\\", r.matches(ev(Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe mshtml,RunHTMLApplication')), False)
check("mshtml nhưng không RunHTMLApplication/#135", r.matches(ev(
      Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe javascript:"\\..\\mshtml,Other";x')), False)

print("== proc_creation_win_mshta_inline_vbscript ==")
r = rule("proc_creation_win_mshta_inline_vbscript")
check("vbscript Execute đủ 3 token", r.matches(ev(
      Image="C:\\Windows\\System32\\mshta.exe",
      CommandLine='mshta vbscript:Execute("CreateObject(""Wscript.Shell"").Run ""x"":close")')), True)
check("thiếu .Run", r.matches(ev(Image="C:\\Windows\\System32\\mshta.exe",
      CommandLine='mshta vbscript:Execute("CreateObject(""Wscript.Shell"").Sleep 1")')), False)

print("== proc_creation_win_rundll32_installscreensaver ==")
r = rule("proc_creation_win_rundll32_installscreensaver")
check("desk.cpl InstallScreenSaver", r.matches(ev(Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe desk.cpl,InstallScreenSaver x.scr')), True)
check("Control_RunDLL thường", r.matches(ev(Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe desk.cpl,Display')), False)

print("== proc_creation_win_rundll32_obfuscated_ordinal_call ==")
r = rule("proc_creation_win_rundll32_obfuscated_ordinal_call")
check("#+ obfuscated", r.matches(ev(Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe dll,#+42')), True)
check("#000000024", r.matches(ev(Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe dll,#000000024')), True)
check("#61 thường", r.matches(ev(Image="C:\\Windows\\System32\\rundll32.exe",
      CommandLine='rundll32.exe shell32.dll,#61')), False)

print()
if FAILURES:
    print(f"FAILED: {len(FAILURES)} -> {FAILURES}")
    raise SystemExit(1)
print("ALL SELF-TESTS PASSED")
