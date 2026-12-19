"""Explainable rules for mshta.exe and rundll32.exe Sysmon events.

Input: one flat Sysmon event object per JSONL line. This module never executes
anything named in a command line and never uses experiment labels as features.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import ipaddress
import json
import ntpath
from pathlib import Path
import re
import sys
from typing import Any, Iterable
from urllib.parse import urlsplit

if __package__:
    from .mshta_rules import supplementary_alerts, supplementary_features
else:
    from mshta_rules import supplementary_alerts, supplementary_features


PROCESS_FIELDS = (
    "EventID", "UtcTime", "Computer", "Image", "OriginalFileName",
    "CommandLine", "ProcessGuid", "ParentProcessGuid", "ParentImage",
    "ParentCommandLine",
)
CHILD_NAMES = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
    "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
}
CORROBORATING_CHILD_NAMES = CHILD_NAMES | {"msbuild.exe"}
LOCAL_HOST_SUFFIXES = (".localhost", ".local", ".localdomain", ".lan", ".internal")
URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"']+")
HTTP_URL_RE = re.compile(r"(?i)\bhttps?://[^\s\"']+")
HTA_RE = re.compile(r'(?i)"([^"\r\n]+\.hta)"|([^\s"\r\n]+\.hta)')
RUNDLL_CALL_RE = re.compile(
    r'(?i)^(?:"(?P<quoted>[^"\r\n]+)"|(?P<plain>[^,"\r\n]+?))'
    r'[ \t]*,[ \t]*(?P<export>#[0-9]+|[A-Za-z_][\w@?]*)(?=[ \t]|$)'
)
FIRST_ARGUMENT_RE = re.compile(
    r'^(?:"(?P<quoted>[^"\r\n]+)"|(?P<plain>[^\s"\r\n]+))(?=\s|$)'
)
EXECUTABLE_PROXIES = {
    ("pcwutl.dll", "launchapplication"),
    ("zipfldr.dll", "routethecall"),
}
INF_PROXIES = {
    ("advpack.dll", "launchinfsection"),
    ("ieadvpack.dll", "launchinfsection"),
    ("syssetup.dll", "setupinfobjectinstallaction"),
    ("setupapi.dll", "installhinfsection"),
}
FILE_PROXIES = {("url.dll", "openurl"), ("url.dll", "fileprotocolhandler")}
CONTROL_PROXIES = {("shell32.dll", "control_rundll"), ("shell32.dll", "control_rundllasuser")}
SCREENSAVER_PROXY = ("desk.cpl", "installscreensaver")
ACTIVE_FILE_EXTENSIONS = {".hta", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
                          ".exe", ".com", ".bat", ".cmd", ".scr", ".ps1"}
COMMA_ARGUMENT_RE = re.compile(
    r'^(?:"(?P<quoted>[^"\r\n]+)"|(?P<plain>[^\s,"\r\n]+))(?=[\s,]|$)'
)
INSTALL_ARGUMENTS_RE = re.compile(
    r'^(?:"[^"\s]+"|[^\s"]+)\s+[0-9]+\s+(?P<target>.+)$'
)


def _value(event: dict[str, Any], name: str) -> str:
    value = event.get(name)
    return "" if value is None else str(value).strip()


def _event_id(event: dict[str, Any]) -> int | None:
    try:
        return int(event.get("EventID", event.get("EventId")))
    except (TypeError, ValueError):
        return None


def _basename(path: str) -> str:
    return ntpath.basename(path.strip().strip('"')).casefold()


def _binary_kind(event: dict[str, Any]) -> str | None:
    names = {_basename(_value(event, "Image")), _basename(_value(event, "OriginalFileName"))}
    for name in ("mshta.exe", "rundll32.exe"):
        if name in names:
            return name.removesuffix(".exe")
    return None


def _arguments(command_line: str) -> str:
    """Remove the executable token, respecting a quoted executable path."""
    match = re.match(r'^\s*(?:"[^"]+"|\S+)(?:\s+(.*))?$', command_line, re.DOTALL)
    return (match.group(1) or "").strip() if match else ""


def _path_class(path: str) -> str:
    path = path.strip().strip('"').replace("/", "\\").casefold()
    if not path:
        return "unknown"
    if URL_RE.match(path.replace("\\", "/")):
        return "url"
    if path.startswith("\\\\"):
        return "unc"
    if path.startswith(("%temp%", "%tmp%", "%appdata%", "%localappdata%", "%userprofile%")):
        return "user_writable"
    if re.match(r"^[a-z]:\\users\\", path):
        return "user_writable"
    if re.match(r"^[a-z]:\\programdata\\", path):
        return "user_writable"
    if re.match(r"^[a-z]:\\windows\\temp\\", path):
        return "user_writable"
    if re.match(r"^[a-z]:\\windows\\", path):
        return "windows"
    if re.match(r"^[a-z]:\\program files(?: \(x86\))?\\", path):
        return "program_files"
    return "other"


def _utc(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
    except ValueError:
        return None


def _key(event: dict[str, Any], guid_field: str = "ProcessGuid") -> tuple[str, str] | None:
    host, guid = _value(event, "Computer"), _value(event, guid_field)
    return (host.casefold(), guid.casefold()) if host and guid else None


def _same_process(event: dict[str, Any], other: dict[str, Any]) -> bool:
    """Require an exact non-empty Computer + ProcessGuid match."""
    event_key = _key(event)
    return event_key is not None and event_key == _key(other)


def _is_child_of(parent: dict[str, Any], child: dict[str, Any]) -> bool:
    parent_key = _key(parent)
    child_key = _key(child)
    child_parent_key = _key(child, "ParentProcessGuid")
    return (
        parent_key is not None and child_key is not None
        and child_parent_key == parent_key and child_key != parent_key
    )


def _same_session(parent: dict[str, Any], child: dict[str, Any]) -> bool:
    parent_session = _value(parent, "TerminalSessionId")
    child_session = _value(child, "TerminalSessionId")
    return not parent_session or not child_session or parent_session == child_session


def _url_scope(url: str) -> str:
    """Classify a URL host without DNS resolution or network access."""
    try:
        host = (urlsplit(url).hostname or "").strip().rstrip(".").casefold()
    except ValueError:
        return "public"
    if not host:
        return "public"
    if host == "localhost" or host.endswith(".localhost"):
        return "loopback"
    if host.endswith(LOCAL_HOST_SUFFIXES):
        return "local_hostname"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return "local_hostname" if "." not in host else "public"
    if address.is_loopback:
        return "loopback"
    if not address.is_global:
        return "private"
    return "public"


def _http_url_scope(arguments: str) -> str | None:
    scopes = [_url_scope(url) for url in HTTP_URL_RE.findall(arguments)]
    for scope in ("public", "private", "loopback", "local_hostname"):
        if scope in scopes:
            return scope
    return None


def _mshta_url_context(arguments: str) -> tuple[bool, str | None]:
    """Return whether URL-only M1 should wait for context, and the host scope."""
    urls = HTTP_URL_RE.findall(arguments)
    all_urls = URL_RE.findall(arguments)
    if not urls or len(urls) != len(all_urls):
        return False, None
    scope = _http_url_scope(arguments)
    return scope in {"loopback", "local_hostname"}, scope



def _external_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _first_argument(arguments: str) -> tuple[str | None, str]:
    """Read one simple Windows argument without expanding variables or paths.

    Double quotes delimit a token; single quotes remain literal characters.
    This is deliberately not a complete Windows/native-shell argument parser.
    """
    if not arguments:
        return None, "missing"
    match = FIRST_ARGUMENT_RE.match(arguments)
    if not match:
        return None, "unparsed"
    value = match.group("quoted") or match.group("plain")
    return (value, "parsed") if value.strip() else (None, "unparsed")


def _handler_target(pair: tuple[str | None, str], arguments: str) -> tuple[str | None, str, str | None]:
    """Read only the target position for known handlers, without native execution.

    Commas delimit LaunchINFSection/Control_RunDLL parameters. The setup APIs
    take section and numeric mode before the INF. This deliberately limited
    grammar is not CommandLineToArgvW or any DLL's implementation.
    """
    if pair in INF_PROXIES:
        handler = "inf"
        if pair[0] in {"syssetup.dll", "setupapi.dll"}:
            if not arguments:
                return None, "missing", handler
            prefix = INSTALL_ARGUMENTS_RE.match(arguments)
            if not prefix:
                return None, "unparsed", handler
            target, status = _first_argument(prefix.group("target"))
            return target, status, handler
    elif pair in FILE_PROXIES:
        target, status = _first_argument(arguments)
        return target, status, "file"
    elif pair in CONTROL_PROXIES:
        handler = "control_panel"
    elif pair == SCREENSAVER_PROXY:
        target, status = _first_argument(arguments)
        return target, status, "screensaver"
    else:
        return None, "not_applicable", None
    if not arguments:
        return None, "missing", handler
    match = COMMA_ARGUMENT_RE.match(arguments)
    if not match:
        return None, "unparsed", handler
    value = match.group("quoted") or match.group("plain")
    return (value, "parsed", handler) if value.strip() else (None, "unparsed", handler)


def _local_extension(target: str | None) -> str | None:
    """Classify a literal filesystem target; URI handlers are outside this rule.

    A drive prefix is not treated as a URI. No decoding, environment expansion,
    file reads, shell activation, or inference from arguments after the target.
    """
    if not target:
        return None
    if re.match(r"(?i)^[a-z][a-z0-9+.-]*:", target) and not re.match(r"(?i)^[a-z]:[\\/]", target):
        return None
    return ntpath.splitext(target)[1].casefold()


def features(event: dict[str, Any]) -> dict[str, Any]:
    """Return transparent features based only on the event's telemetry fields."""
    kind = _binary_kind(event)
    args = _arguments(_value(event, "CommandLine"))
    hta = HTA_RE.search(args) if kind == "mshta" else None
    inline_script = bool(re.search(r"(?i)\b(?:javascript|vbscript):", args))
    # A module's filename extension does not establish its format. Parse the
    # module,export call itself; this remains a command-line heuristic, not a
    # check that the named file exists or is a loadable DLL.
    module_call = RUNDLL_CALL_RE.match(args) if kind == "rundll32" and not inline_script else None
    target = (hta.group(1) or hta.group(2)) if hta else ""
    if module_call:
        target = (module_call.group("quoted") or module_call.group("plain")).strip()
    module_name = _basename(target) if module_call else None
    export_name = module_call.group("export") if module_call else None
    export_arguments = args[module_call.end():].strip() if module_call else None
    proxy_target, proxy_parse_status = None, "not_applicable"
    if (module_name, (export_name or "").casefold()) in EXECUTABLE_PROXIES:
        proxy_target, proxy_parse_status = _first_argument(export_arguments or "")
    handler_target, handler_status, handler_kind = _handler_target(
        (module_name, (export_name or "").casefold()), export_arguments or ""
    )
    parent = _basename(_value(event, "ParentImage"))
    result = {
        "binary_kind": kind,
        "has_url": bool(URL_RE.search(args)),
        "inline_script": inline_script,
        "target_path": target or None,
        "target_path_class": _path_class(target),
        "rundll_export_style": (
            "ordinal" if module_call and module_call.group("export").startswith("#")
            else "named" if module_call else "unknown"
        ),
        "rundll_module_name": module_name,
        "rundll_export_name": export_name,
        "rundll_export_arguments": export_arguments,
        "rundll_proxy_target": proxy_target,
        "rundll_proxy_target_path_class": _path_class(proxy_target or ""),
        "rundll_proxy_target_parse_status": proxy_parse_status,
        "rundll_handler_kind": handler_kind,
        "rundll_handler_target": handler_target,
        "rundll_handler_target_path_class": _path_class(handler_target or ""),
        "rundll_handler_target_extension": _local_extension(handler_target),
        "rundll_handler_target_parse_status": handler_status,
        "parent_name": parent or None,
        "parent_child_pair": f"{parent}->{_basename(_value(event, 'Image'))}" if parent else None,
        "no_arguments": bool(_value(event, "CommandLine")) and not args,
    }
    result.update(supplementary_features(kind, args, _path_class))
    if kind == "mshta":
        requires_context, url_scope = _mshta_url_context(args)
        result["mshta_url_scope"] = url_scope
        result["mshta_url_requires_context"] = requires_context
    return result


def _alert(rule_id: str, reason: str, evidence: dict[str, Any], *, level: str = "medium") -> dict[str, Any]:
    return {"rule_id": rule_id, "level": level, "match_reason": reason, "evidence": evidence}


def _mshta_corroboration(
    event: dict[str, Any], features: dict[str, Any],
    children: Iterable[dict[str, Any]], connections: Iterable[dict[str, Any]],
) -> dict[str, Any]:
    """Collect context that turns a local/loopback URL into an M1 signal."""
    child_hits = []
    for child in children:
        if not _is_child_of(event, child) or not _same_session(event, child):
            continue
        name = _basename(_value(child, "Image"))
        original = _basename(_value(child, "OriginalFileName"))
        if name in CORROBORATING_CHILD_NAMES or original in CORROBORATING_CHILD_NAMES:
            child_hits.append({
                "Image": _value(child, "Image"),
                "ProcessGuid": _value(child, "ProcessGuid"),
                "CommandLine": _value(child, "CommandLine"),
            })

    start = _utc(_value(event, "UtcTime"))
    connection_hits = []
    for connection in connections:
        initiated = _value(connection, "Initiated").casefold()
        ip = _value(connection, "DestinationIp")
        when = _utc(_value(connection, "UtcTime"))
        if initiated not in {"true", "1"} or not _external_ip(ip):
            continue
        if not (start and when and when >= start):
            continue
        connection_hits.append({
            "DestinationIp": ip,
            "DestinationPort": _value(connection, "DestinationPort"),
            "UtcTime": _value(connection, "UtcTime"),
        })

    other_signals = []
    if features.get("inline_script"):
        other_signals.append("inline_script")
    if features.get("target_path_class") == "unc":
        other_signals.append("unc_hta")
    if features.get("html_script_tag"):
        other_signals.append("M3_html_script")
    if features.get("mshta_source_requires_review"):
        other_signals.append("M4_source_review")
    if features.get("mshta_com_activation"):
        other_signals.append("M5_com_activation")

    return {
        "corroborated": bool(child_hits or connection_hits or other_signals),
        "suspicious_children": child_hits,
        "external_connections": connection_hits,
        "other_rule_signals": other_signals,
    }



def detect(events: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Evaluate process rules and correlate network events by host + GUID."""
    records = list(events)
    processes: dict[tuple[str, str], dict[str, Any]] = {}
    networks: dict[tuple[str, str], list[dict[str, Any]]] = {}
    children: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in records:
        key = _key(event)
        if key and _event_id(event) == 1:
            processes.setdefault(key, event)
            parent_key = _key(event, "ParentProcessGuid")
            if parent_key and parent_key != key:
                children.setdefault(parent_key, []).append(event)
        elif key and _event_id(event) == 3:
            networks.setdefault(key, []).append(event)

    return [
        evaluate_process(event, processes.get(_key(event, "ParentProcessGuid")),
                         networks.get(_key(event), ()), children.get(_key(event), ()))
        for event in records if _event_id(event) == 1
    ]


def evaluate_process(
    event: dict[str, Any],
    parent_event: dict[str, Any] | None,
    connections: Iterable[dict[str, Any]],
    children: Iterable[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Apply the same rules to a process and its available context."""
    connection_list = [c for c in connections if _same_process(event, c)]
    child_list = [c for c in children if _event_id(c) == 1]
    item = {"EventID": 1, "UtcTime": _value(event, "UtcTime"),
            "Computer": _value(event, "Computer"),
            "ProcessGuid": _value(event, "ProcessGuid"),
            "Image": _value(event, "Image"), "CommandLine": _value(event, "CommandLine")}
    item["missing_fields"] = [name for name in PROCESS_FIELDS if not _value(event, name)]
    f = features(event)
    item["features"] = f
    alerts: list[dict[str, Any]] = []
    kind = f["binary_kind"]
    command = _value(event, "CommandLine")
    args = _arguments(command)

    if kind == "mshta" and command:
        reasons = []
        url_requires_context = bool(f.get("mshta_url_requires_context"))
        corroboration = (
            _mshta_corroboration(event, f, child_list, connection_list)
            if url_requires_context else None
        )
        if f["has_url"] and (not url_requires_context or corroboration["corroborated"]):
            reasons.append(
                "URL nội bộ kèm tín hiệu tương quan" if url_requires_context
                else "URL trong arguments"
            )
        if f["inline_script"]:
            reasons.append("inline script protocol")
        if f["target_path_class"] == "unc":
            reasons.append("HTA từ đường dẫn unc")
        if reasons:
            alerts.append(_alert("M1", "; ".join(reasons), {
                "Image": _value(event, "Image"), "CommandLine": command,
                "target_path": f["target_path"], "target_path_class": f["target_path_class"],
                "url_scope": f.get("mshta_url_scope"),
                "url_context_required": url_requires_context,
                "corroboration": corroboration,
            }))

    parent_is_mshta = (
        _binary_kind(parent_event) == "mshta" if parent_event
        else f["parent_name"] == "mshta.exe"
    )
    child_name = _basename(_value(event, "Image"))
    child_original_name = _basename(_value(event, "OriginalFileName"))
    child_in_user_path = _path_class(_value(event, "Image")) == "user_writable"
    if parent_is_mshta and (
        child_name in CHILD_NAMES or child_original_name in CHILD_NAMES or child_in_user_path
    ):
        relation = "verified_guid" if parent_event else "parent_field_only"
        alerts.append(_alert("M2", "mshta tạo child cần xem xét", {
            "ParentImage": _value(event, "ParentImage"), "ParentProcessGuid": _value(event, "ParentProcessGuid"),
            "child_Image": _value(event, "Image"), "child_CommandLine": command,
            "relationship": relation,
        }, level="high" if parent_event else "medium"))

    for rule_id, reason, evidence in supplementary_alerts(kind, f):
        alerts.append(_alert(rule_id, reason, {
            "Image": _value(event, "Image"), "CommandLine": command,
            "ParentImage": _value(event, "ParentImage"), **evidence,
        }))

    if kind == "rundll32" and command:
        reasons = []
        if f["inline_script"]:
            reasons.append("inline script protocol")
        if f["target_path"] and f["target_path_class"] in {"user_writable", "unc"}:
            reasons.append("module từ đường dẫn " + f["target_path_class"])
        if reasons:
            if f["rundll_export_style"] == "ordinal":
                reasons.append("gọi export bằng ordinal")
            alerts.append(_alert("R1", "; ".join(reasons), {
                "Image": _value(event, "Image"), "CommandLine": command,
                "target_path": f["target_path"], "target_path_class": f["target_path_class"],
                "export_style": f["rundll_export_style"], "ParentImage": _value(event, "ParentImage"),
            }))

    if kind == "rundll32" and f["no_arguments"]:
        start = _utc(_value(event, "UtcTime"))
        for connection in connection_list:
            when = _utc(_value(connection, "UtcTime"))
            ip = _value(connection, "DestinationIp")
            initiated = _value(connection, "Initiated").casefold()
            if (start and when and 0 <= (when - start).total_seconds() <= 60
                    and _external_ip(ip) and initiated in {"true", "1"}):
                alerts.append(_alert("R2", "rundll32 không có arguments tạo kết nối tới IP công cộng", {
                    "ProcessGuid": _value(event, "ProcessGuid"), "DestinationIp": ip,
                    "DestinationPort": _value(connection, "DestinationPort"),
                    "network_UtcTime": _value(connection, "UtcTime"),
                }, level="high"))
                break

    if (kind == "rundll32"
            and (f["rundll_module_name"], (f["rundll_export_name"] or "").casefold()) in EXECUTABLE_PROXIES
            and f["rundll_proxy_target_parse_status"] == "parsed"):
        alerts.append(_alert("R3", "rundll32 dùng export proxy để mở chương trình", {
            "Image": _value(event, "Image"), "CommandLine": command,
            "module_name": f["rundll_module_name"], "module_path": f["target_path"],
            "export_name": f["rundll_export_name"],
            "export_arguments": f["rundll_export_arguments"],
            "proxy_target": f["rundll_proxy_target"],
            "proxy_target_path_class": f["rundll_proxy_target_path_class"],
            "target_parse_status": f["rundll_proxy_target_parse_status"],
            "ParentImage": _value(event, "ParentImage"),
        }))

    if kind == "rundll32" and f["rundll_handler_target_parse_status"] == "parsed":
        handler = f["rundll_handler_kind"]
        extension = f["rundll_handler_target_extension"]
        target_class = f["rundll_handler_target_path_class"]
        rule = None
        if handler == "inf" and extension == ".inf":
            rule = ("R4", "rundll32 gọi API cài INF với target INF")
        elif handler == "file" and extension in ACTIVE_FILE_EXTENSIONS:
            rule = ("R5", "rundll32 dùng URL handler mở script hoặc executable cục bộ")
        elif handler == "control_panel" and extension and (
                extension != ".cpl" or target_class in {"user_writable", "unc"}):
            rule = ("R6", "rundll32 Control Panel nhận module khác CPL hoặc CPL ở user path/UNC")
        elif handler == "screensaver" and extension == ".scr":
            rule = ("R7", "rundll32 gọi InstallScreenSaver với target SCR")
        if rule:
            alerts.append(_alert(*rule, {
                "Image": _value(event, "Image"), "CommandLine": command,
                "module_path": f["target_path"], "module_name": f["rundll_module_name"],
                "export_name": f["rundll_export_name"],
                "export_arguments": f["rundll_export_arguments"],
                "handler_kind": handler, "handler_target": f["rundll_handler_target"],
                "handler_target_path_class": target_class,
                "handler_target_extension": extension,
                "target_parse_status": f["rundll_handler_target_parse_status"],
                "ParentImage": _value(event, "ParentImage"),
            }))

    item["alerts"] = alerts
    item["status"] = "alert" if alerts else ("incomplete" if item["missing_fields"] else "no_match")
    return item


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    records = []
    with path.open(encoding="utf-8-sig") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"{path}:{number}: JSON không hợp lệ: {error.msg}") from error
            if not isinstance(event, dict):
                raise ValueError(f"{path}:{number}: mỗi dòng phải là JSON object")
            if _event_id(event) is None:
                raise ValueError(f"{path}:{number}: thiếu EventID hợp lệ")
            records.append(event)
    return records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only Sysmon LOLBin rule detector")
    parser.add_argument("--input", type=Path, required=True, help="Flat Sysmon JSONL, one event per line")
    parser.add_argument("--output", type=Path, help="Write JSONL results; refuse to replace an existing file")
    args = parser.parse_args(argv)
    try:
        results = detect(read_jsonl(args.input))
        lines = "".join(json.dumps(result, ensure_ascii=False, sort_keys=True) + "\n" for result in results)
        if args.output:
            with args.output.open("x", encoding="utf-8") as stream:
                stream.write(lines)
        else:
            sys.stdout.write(lines)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    counts = {"processes": len(results), "alerts": sum(len(row["alerts"]) for row in results),
              "incomplete": sum(bool(row["missing_fields"]) for row in results)}
    print("Tóm tắt: " + json.dumps(counts, ensure_ascii=False), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
