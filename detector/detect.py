"""Explainable rules for mshta.exe and rundll32.exe Sysmon events (IDs 1, 3, 7, 11 and 22).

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
    from .mshta_rules import file_uri_path, supplementary_alerts, supplementary_features
else:
    from mshta_rules import file_uri_path, supplementary_alerts, supplementary_features


PROCESS_FIELDS = (
    "EventID", "UtcTime", "Computer", "Image", "OriginalFileName",
    "CommandLine", "ProcessGuid", "ParentProcessGuid", "ParentImage",
    "ParentCommandLine",
)
CHILD_NAMES = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
    "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
    "msbuild.exe", "schtasks.exe",
}
# rundll32 respawns the other-bitness rundll32 for a DLL, so that child is ordinary.
RUNDLL_CHILD_NAMES = (CHILD_NAMES | {"mshta.exe"}) - {"rundll32.exe"}
LOCAL_HOST_SUFFIXES = (".localhost", ".local", ".localdomain", ".lan", ".internal")
URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"']+")
HTTP_URL_RE = re.compile(r"(?i)\bhttps?://[^\s\"']+")
HTA_RE = re.compile(r'(?i)"([^"\r\n]+\.hta)"|([^\s"\r\n]+\.hta)')
# A switch may stand before the module: Windows starts some of its own tasks as "rundll32.exe /d module,export".
# It is not part of the module name, so it is removed before the call is read. Only /d was seen in public logs.
RUNDLL_SWITCH_RE = re.compile(r"^(?:/[a-zA-Z](?:\s+|$))+")
# rundll32 also loads a registered COM server, named by CLSID or ProgID, with no DLL in the command. Any word that
# starts with "sta" works as the switch; for -localserver, public sources show only the plain word.
RUNDLL_COM_RE = re.compile(r'(?i)^[-/](?P<switch>sta[^\s"]*|localserver)\s+"?(?P<server>[^\s"]+)')
# The one server that Windows has been seen to start itself with -localserver. SigmaHQ and Elastic exclude it too.
WINDOWS_COM_SERVER = "22d8c27b-47a1-48d1-ad08-7da7abd79617"
RUNDLL_CALL_RE = re.compile(
    r'(?i)^(?:"(?P<quoted>[^"\r\n]+)"|(?P<plain>[^,"\r\n]+?))'
    r'[ \t]*,[ \t]*(?P<export>#\+?[0-9]+|[A-Za-z_][\w@?]*)(?=[ \t]|$)'
)
# rundll32 also accepts whitespace between module and export. Require a filename
# extension so switches and other free text are not read as a module.
RUNDLL_SPACE_CALL_RE = re.compile(
    r'(?i)^(?:"(?P<quoted>[^"\r\n]+\.\w+)"|(?P<plain>[^\s,"\r\n]+\.\w+))'
    r'[ \t]+(?P<export>#\+?[0-9]+|[A-Za-z_][\w@?]*)(?=[ \t]|$)'
)
FIRST_ARGUMENT_RE = re.compile(
    r'^(?:"(?P<quoted>[^"\r\n]+)"|(?P<plain>[^\s"\r\n]+))(?=\s|$)'
)
RUNDLL_PATH_RE = re.compile(
    r"""^(?:"(?P<quoted>[^"\r\n]+)"|'(?P<single>[^'\r\n]+)'"""
    r"""|(?P<plain>[^,"'\r\n]+?(?=[ \t]*,)|[^\s,"']+))"""
)
# module -> {export without its A/W suffix: (handler kind, ordinals)}.
# Ordinals were read from the export tables of Windows 11 build 26100 in the lab.
# They are build specific: a miss on another build does not mean a benign call.
RUNDLL_APIS: dict[str, dict[str, tuple[str, frozenset[int]]]] = {
    "pcwutl.dll": {"launchapplication": ("launch", frozenset({1}))},
    "zipfldr.dll": {"routethecall": ("launch", frozenset({1}))},
    "advpack.dll": {
        "launchinfsection": ("inf", frozenset({8, 44, 46})),
        "launchinfsectionex": ("inf", frozenset({9, 10, 45})),
        "registerocx": ("register", frozenset({11, 12})),
    },
    "syssetup.dll": {"setupinfobjectinstallaction": ("inf_setup", frozenset({9}))},
    "setupapi.dll": {"installhinfsection": ("inf_setup", frozenset({238, 239, 240}))},
    "url.dll": {
        "openurl": ("file", frozenset({111, 112})),
        "fileprotocolhandler": ("file", frozenset({104, 105})),
    },
    "ieframe.dll": {"openurl": ("file", frozenset({175}))},
    "shdocvw.dll": {"openurl": ("file", frozenset({154}))},
    "shell32.dll": {
        # 44 comes from public logs instead: Control_RunDLL uses it to reopen the same file in the 32-bit rundll32.
        "control_rundll": ("control_panel", frozenset({44, 274, 275, 277})),
        "control_rundllasuser": ("control_panel", frozenset({276})),
        "shellexec_rundll": ("shell_execute", frozenset({571, 572, 573})),
    },
    "desk.cpl": {"installscreensaver": ("screensaver", frozenset({5, 6, 7}))},
    "dfshim.dll": {
        "launchapplication": ("clickonce", frozenset({7})),
        "shopenverbapplication": ("clickonce", frozenset({11, 12})),
        "shopenverbextension": ("clickonce", frozenset({13, 14})),
        "shopenverbshortcut": ("clickonce", frozenset({15, 16})),
    },
    "comsvcs.dll": {"minidump": ("memory_dump", frozenset({24}))},
    "shimgvw.dll": {
        "imageview_fullscreen": ("remote_content", frozenset({1, 2, 3, 7})),
        "imageview_printto": ("remote_content", frozenset({4, 5, 6})),
    },
    "scrobj.dll": {"generatetypelib": ("remote_content", frozenset({1, 2}))},
    "mshtml.dll": {
        "printhtml": ("remote_content", frozenset({133})),
        "runhtmlapplication": ("html_application", frozenset({135})),
    },
    "davclnt.dll": {"davsetcookie": ("webdav", frozenset())},  # ordinal not checked
}
RUNDLL_APIS["ieadvpack.dll"] = RUNDLL_APIS["advpack.dll"]
COMMA_TARGET_KINDS = {"inf", "control_panel"}
# Directories under Windows that standard users or services can write to.
WRITABLE_WINDOWS_RE = re.compile(
    r"^[a-z]:\\windows\\(?:tasks|tracing|debug|registration\\crmlog"
    r"|sys(?:tem32|wow64)\\(?:tasks|fxstmp|com\\dmp|spool\\(?:drivers\\color|printers|servers)))\\"
)
SYSTEM_IMAGE_DIRECTORY_RE = re.compile(
    r"^[a-z]:\\windows\\(?:system32|syswow64|sysnative|winsxs\\[^\\]+)$"
)
DEFENDER_DIRECTORY_RE = re.compile(
    r"^[a-z]:\\programdata\\microsoft\\windows defender\\(?:platform|definition updates)\\"
)
MSI_PACKAGE_RE = re.compile(r"^[a-z]:\\windows\\installer\\msi[0-9a-f]+\.tmp$")
ACTIVE_FILE_EXTENSIONS = {".hta", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
                          ".exe", ".com", ".bat", ".cmd", ".scr", ".ps1"}
SCRIPT_EXTENSIONS = ACTIVE_FILE_EXTENSIONS - {".exe", ".com", ".scr"}
DROPPED_FILE_EXTENSIONS = ACTIVE_FILE_EXTENSIONS | {".sct", ".dll", ".cpl", ".ocx", ".sys", ".msi"}
# mshta caches page scripts here, so only these types are notable in INetCache.
CACHED_FILE_EXTENSIONS = {".sct", ".exe", ".com", ".scr", ".dll", ".cpl", ".ocx", ".sys", ".msi"}
OFFICE_NAMES = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe",
                "onenotem.exe", "msaccess.exe", "mspub.exe", "visio.exe"}
# Remote management and service hosts: users do not start HTAs or DLLs through these.
REMOTE_PARENT_NAMES = {"wmiprvse.exe", "services.exe", "wsmprovhost.exe", "winrshost.exe",
                       "mmc.exe", "spoolsv.exe"}
# Installers and in-house HTAs often write a small launcher, so these alone are weak evidence.
LAUNCHER_EXTENSIONS = {".bat", ".cmd"}
LIBRARY_EXTENSIONS = {".dll", ".cpl", ".ocx", ".drv"}
ADMIN_SHARE_RE = re.compile(r"^\\\\[^\\]+\\[^\\]+\$(?:\\|$)")
# Read-only status commands without a second command; output redirection is allowed.
DIAGNOSTIC_ARGUMENTS_RE = re.compile(
    r'(?i)^/c\s+"?(?:ipconfig|ping|hostname|ver)(?:\.exe)?(?=[\s">]|$)[^&|]*$')
SIDE_EVENT_IDS = {7, 11}  # image load, file create
SIDE_EVENT_SECONDS = 60
DNS_EVENT_ID = 22  # evidence only: a query never creates an alert or changes its level
DNS_NAME_LIMIT = 20
PARENT_ACTOR_RULES = {"M2", "R11"}  # raised on the child, so the LOLBin is the parent
# A browser normally downloads these from http(s) links, so the URL alone is weak evidence.
REMOTE_IGNORED_EXTENSIONS = {".exe", ".com"}
# Bare names that Windows resolves from System32 before the current directory.
# Deliberately limited: names outside this set still need a user/UNC directory.
SYSTEM_MODULES = {
    "acproxy.dll", "advapi32.dll", "advpack.dll", "apphelp.dll", "appwiz.cpl",
    "appxdeploymentextensions.onecore.dll", "comctl32.dll", "comsvcs.dll", "cryptext.dll",
    "cryptui.dll", "davclnt.dll", "desk.cpl", "devmgr.dll", "dfshim.dll", "dsquery.dll",
    "edgehtml.dll", "gdi32.dll", "hotplug.dll", "ieadvpack.dll", "ieframe.dll", "inetcpl.cpl",
    "inetres.dll", "iedkcs32.dll", "kernel32.dll", "keymgr.dll", "main.cpl", "mmsys.cpl",
    "mshtml.dll", "ncpa.cpl", "netplwiz.dll", "newdev.dll", "ntdll.dll", "ole32.dll",
    "oobefldr.dll", "pcwutl.dll", "photoviewer.dll", "pla.dll", "powrprof.dll", "printui.dll",
    "pnpui.dll", "rasdlg.dll", "setupapi.dll", "shdocvw.dll", "shell32.dll", "shimgvw.dll",
    "shlwapi.dll", "shwebsvc.dll", "srchadmin.dll", "startupscan.dll", "sti.dll", "syssetup.dll",
    "sysmain.dll", "themecpl.dll", "timedate.cpl", "tcpmonui.dll", "url.dll", "user32.dll",
    "van.dll", "wininet.dll", "windows.storage.applicationdata.dll", "zipfldr.dll",
}
# Two calls that Windows makes by itself under services.exe in public logs. srrstr is the System Restore task.
# Kept out of SYSTEM_MODULES: R1 must still resolve a planted copy against the current directory.
WINDOWS_TASK_CALLS = {("aepdu.dll", "aepdurunupdate"), ("srrstr.dll", "executescheduledsppcreation")}
# Usual 8.3 names of Program Files and Program Files (x86). The name alone proves nothing: Windows assigns
# the number, and known malware runs from PROGRA~2 and PROGRA~3.
SHORT_PROGRAM_FILES_RE = re.compile(r"(?i)^([a-z]:)\\progra~([12])\\")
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


def _plain_path(path: str) -> str:
    """Remove the Win32 device prefix and resolve dot segments, as text only."""
    path = path.strip().strip("\"'").replace("/", "\\")
    if path[:8].casefold() == "\\\\?\\unc\\":
        path = "\\\\" + path[8:]
    elif path.startswith(("\\\\?\\", "\\\\.\\")):
        path = path[4:]
    return ntpath.normpath(path) if "\\." in path else path


def _path_class(path: str) -> str:
    path = path.strip().strip('"').replace("/", "\\").casefold()
    if not path:
        return "unknown"
    if URL_RE.match(path.replace("\\", "/")):
        return "url"
    path = _plain_path(path)
    if path.startswith("\\\\"):
        return "unc"
    if path.startswith((
            "%temp%", "%tmp%", "%appdata%", "%localappdata%", "%userprofile%",
            "%public%", "%programdata%", "%allusersprofile%")):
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


def _suspicious_location(path: str | None) -> str | None:
    """Name why a module, CPL or HTA location needs review; None if ordinary.

    "unusual" covers the drive root, other drives, C:\\PerfLogs-style folders,
    files placed directly in C:\\Windows and its writable subfolders.
    """
    path_class = _path_class(path or "")
    text = _plain_path(path or "").casefold()
    if not re.match(r"^[a-z]:\\", text):
        return path_class if path_class in {"user_writable", "unc"} else None
    if ":" in text[2:]:
        return "alternate_stream"
    if path_class in {"user_writable", "unc"}:
        return path_class
    if (path_class == "other" or WRITABLE_WINDOWS_RE.match(text)
            or ntpath.dirname(text)[1:] == ":\\windows"):
        return "unusual"
    return None


def _is_drop_zone(path: str | None) -> bool:
    """Temp, Public and UNC locations; not the usual home of user shortcuts."""
    text = (path or "").strip().strip('"').replace("/", "\\").casefold()
    return (text.startswith(("\\\\", "%temp%", "%tmp%"))
            or "\\temp\\" in text or re.match(r"^[a-z]:\\users\\public\\", text) is not None)


def _resolve_module(module: str, current_directory: str) -> str | None:
    """Join a relative module to CurrentDirectory without touching the filesystem.

    A bare system name is left unresolved because System32 is searched first.
    Any other bare name may still exist in System32, so this is a review signal.
    """
    name = module.strip().replace("/", "\\")
    if (not name or not current_directory or name.startswith("%")
            or ntpath.splitdrive(name)[0] or URL_RE.match(module)):
        return None
    if "\\" not in name:
        with_extension = name if ntpath.splitext(name)[1] else name + ".dll"
        if with_extension.casefold() in SYSTEM_MODULES:
            return None
    return ntpath.normpath(ntpath.join(current_directory, name))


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


def _rundll_api(module: str | None, export: str | None) -> tuple[str | None, str | None]:
    """Find the handler kind for a module/export pair by name, A/W name or ordinal."""
    if not module or not export:
        return None, None
    apis = RUNDLL_APIS.get(module if ntpath.splitext(module)[1] else module + ".dll", {})
    export = export.casefold()
    if export.startswith("#"):
        ordinal = int(export[1:]) % 65536  # the loader keeps 16 bits
        return next(((kind, name) for name, (kind, ordinals) in apis.items()
                     if ordinal in ordinals), (None, None))
    for name in (export, export[:-1] if export[-1] in "aw" else export):
        if name in apis:
            return apis[name][0], name
    return None, None


def _handler_target(kind: str | None, arguments: str) -> tuple[str | None, str]:
    """Read only the target position for known handlers, without native execution.

    Commas delimit LaunchINFSection/Control_RunDLL parameters. The setup APIs
    take section and numeric mode before the INF. This deliberately limited
    grammar is not CommandLineToArgvW or any DLL's implementation.
    """
    if kind is None:
        return None, "not_applicable"
    if not arguments:
        return None, "missing"
    if kind == "inf_setup":
        prefix = INSTALL_ARGUMENTS_RE.match(arguments)
        return _first_argument(prefix.group("target")) if prefix else (None, "unparsed")
    if kind not in COMMA_TARGET_KINDS:
        return _first_argument(arguments)
    match = COMMA_ARGUMENT_RE.match(arguments)
    if not match:
        return None, "unparsed"
    value = match.group("quoted") or match.group("plain")
    return (value, "parsed") if value.strip() else (None, "unparsed")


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


def _file_handler_extension(target: str | None) -> str | None:
    """Also read file/http(s) URI paths, which URL handlers accept as targets."""
    if not target or not re.match(r"(?i)^(?:file|https?):", target):
        return _local_extension(target)
    try:
        uri = urlsplit(target)
    except ValueError:
        return None
    extension = ntpath.splitext(uri.path)[1].casefold()
    if uri.scheme != "file" and extension in REMOTE_IGNORED_EXTENSIONS:
        return None
    return extension


def _shell_target_needs_review(target: str | None, extension: str | None) -> bool:
    name = _basename(target or "")
    if (name if ntpath.splitext(name)[1] else name + ".exe") in CHILD_NAMES | {"mshta.exe"}:
        return True
    return extension in SCRIPT_EXTENSIONS or (
        extension in ACTIVE_FILE_EXTENSIONS and _suspicious_location(target) is not None)


def _relocated_image(event: dict[str, Any], kind: str | None) -> str | None:
    """Report a renamed copy, or the real name outside Windows system folders."""
    image = _plain_path(_value(event, "Image")).casefold()
    if not kind or not re.match(r"^[a-z]:\\", image):
        return None
    if ntpath.basename(image) != kind + ".exe":
        return "renamed"
    return None if SYSTEM_IMAGE_DIRECTORY_RE.match(ntpath.dirname(image)) else "relocated"


def side_event_finding(event: dict[str, Any]) -> dict[str, Any] | None:
    """Reduce an image-load (7) or file-create (11) event to a reviewable fact.

    Independent of the owning process, so a stream can drop everything else.
    """
    event_id = _event_id(event)
    if event_id == 7:
        loaded = _value(event, "ImageLoaded")
        if not loaded or loaded.casefold() == _value(event, "Image").casefold():
            return None
        signed = (_value(event, "Signed").casefold() == "true"
                  and _value(event, "SignatureStatus").casefold() == "valid")
        if signed and DEFENDER_DIRECTORY_RE.match(_plain_path(loaded).casefold()):
            return None
        location = _suspicious_location(loaded)
        if not location and _basename(loaded) != "scrobj.dll":
            return None
        original = _basename(_value(event, "OriginalFileName"))
        return {"kind": "image", "ImageLoaded": loaded, "location": location,
                "valid_signature": signed,
                # A signed system DLL under another name is not evidence of good faith.
                "signed_under_own_name": signed and original == _basename(loaded),
                "UtcTime": _value(event, "UtcTime")}
    if event_id == 11:
        name = _value(event, "TargetFilename")
        extension = ntpath.splitext(name)[1].casefold()
        wanted = (CACHED_FILE_EXTENSIONS if "\\inetcache\\" in name.casefold()
                  else DROPPED_FILE_EXTENSIONS | {".dmp"})
        if extension in wanted:
            return {"kind": "file", "TargetFilename": name, "extension": extension,
                    "UtcTime": _value(event, "UtcTime")}
    return None


def _msi_unpack_folder(f: dict[str, Any]) -> str | None:
    """Folder where a .NET MSI custom action unpacks its own DLLs: the package path plus "-"."""
    package = _plain_path(f["target_path"] or "").casefold()
    return package + "-" if f["parent_name"] == "msiexec.exe" and MSI_PACKAGE_RE.match(package) else None


def _started_by_webclient(event: dict[str, Any]) -> bool:
    """The WebClient service (svchost) runs DavSetCookie itself; an unknown parent may be that service."""
    folder, name = ntpath.split(_plain_path(_value(event, "ParentImage")).casefold())
    return name in {"", "-"} or (name == "svchost.exe" and SYSTEM_IMAGE_DIRECTORY_RE.match(folder) is not None)


def _side_event_alerts(
    event: dict[str, Any], kind: str, side_events: Iterable[dict[str, Any]], unpack_folder: str | None,
) -> Iterable[dict[str, Any]]:
    start = _utc(_value(event, "UtcTime"))
    images, files = [], []
    for item in filter(None, map(side_event_finding, side_events)):
        if item["kind"] == "image":
            if item["location"] or kind == "mshta":
                images.append(item)
            continue
        when = _utc(item["UtcTime"])
        if (unpack_folder and item["extension"] == ".dll"
                and ntpath.dirname(_plain_path(item["TargetFilename"]).casefold()) == unpack_folder):
            continue
        if (start and when and 0 <= (when - start).total_seconds() <= SIDE_EVENT_SECONDS
                and (item["extension"] != ".dmp" or kind == "rundll32")):
            files.append(item)
    context = {"Image": _value(event, "Image"), "CommandLine": _value(event, "CommandLine")}
    if images:
        located = [i for i in images if i["location"]]
        unsigned = any(not i["valid_signature"] for i in located)
        trusted = len(located) == len(images) and all(i["signed_under_own_name"] for i in located)
        yield _alert("M7" if kind == "mshta" else "R12",
                     f"{kind} nạp DLL từ vị trí đáng ngờ" if any(i["location"] for i in images)
                     else "mshta nạp scrobj.dll để chạy scriptlet",
                     {**context, "image_loads": images},
                     level="high" if unsigned else "low" if trusted else "medium")
    if files:
        dump = any(i["extension"] == ".dmp" for i in files)
        launcher_only = kind == "mshta" and all(i["extension"] in LAUNCHER_EXTENSIONS for i in files)
        yield _alert("M8" if kind == "mshta" else "R13",
                     f"{kind} ghi file thực thi, script hoặc memory dump",
                     {**context, "files_created": files},
                     level="high" if dump else "low" if launcher_only else "medium")


def _is_diagnostic_command(event: dict[str, Any]) -> bool:
    return (_basename(_value(event, "Image")) == "cmd.exe"
            and DIAGNOSTIC_ARGUMENTS_RE.match(_arguments(_value(event, "CommandLine"))) is not None)


def _internal_unc(path: str) -> bool:
    """A UNC path on an internal host that is not an administrative share."""
    path = _plain_path(path)
    host = path[2:].split("\\", 1)[0]
    return (path.startswith("\\\\") and "@" not in host and not ADMIN_SHARE_RE.match(path)
            and _url_scope(f"http://{host}/") != "public")


def _trusted_module(event: dict[str, Any], module: str | None,
                    side_events: Iterable[dict[str, Any]]) -> bool:
    """The module itself was loaded, validly signed and under its original name."""
    loads = [i for i in filter(None, map(side_event_finding, side_events))
             if i["kind"] == "image" and _basename(i["ImageLoaded"]) == _basename(module or "")]
    return bool(loads) and all(i["signed_under_own_name"] for i in loads)


def _incomplete_relative_module(arguments: str) -> str | None:
    """Name why a bare module call is malformed: no export, or not a library name."""
    match = re.match(r'^"?(?P<name>[^\s",:%]+)"?(?P<rest>.*)$', arguments, re.DOTALL)
    if not match or re.match(r"^[\\/]", match["name"]):
        return None
    name = _basename(match["name"])
    extension = ntpath.splitext(name)[1]
    if not extension or name in SYSTEM_MODULES:
        return None
    if extension not in LIBRARY_EXTENSIONS:
        return "unusual_extension"
    return "no_export" if not match["rest"].strip(" ,") else None


def features(event: dict[str, Any]) -> dict[str, Any]:
    """Return transparent features based only on the event's telemetry fields."""
    kind = _binary_kind(event)
    args = _arguments(_value(event, "CommandLine"))
    if kind == "rundll32":
        args = RUNDLL_SWITCH_RE.sub("", args)
    hta = HTA_RE.search(args) if kind == "mshta" else None
    inline_script = bool(re.search(r"(?i)\b(?:javascript|vbscript):", args))
    # A module's filename extension does not establish its format. Parse the
    # module,export call itself; this remains a command-line heuristic, not a
    # check that the named file exists or is a loadable DLL.
    module_call = (
        RUNDLL_SPACE_CALL_RE.match(args) or RUNDLL_CALL_RE.match(args)
        if kind == "rundll32" and not inline_script else None
    )
    target = file_uri_path(hta.group(1) or hta.group(2)) if hta else ""
    if module_call:
        target = (module_call.group("quoted") or module_call.group("plain")).strip()
    module_name = _basename(target) if module_call else None
    export_name = module_call.group("export") if module_call else None
    export_arguments = args[module_call.end():].strip() if module_call else None
    unparsed_module = None
    if kind == "rundll32" and not inline_script and not module_call:
        path_match = RUNDLL_PATH_RE.match(args)
        candidate = next(filter(None, path_match.groups()), "").strip() if path_match else ""
        if re.match(r"(?i)^(?:[a-z]:[\\/]|\\\\|//|%)", candidate):
            unparsed_module = candidate
    api_kind, _ = _rundll_api(module_name, export_name)
    proxy_target, proxy_parse_status = None, "not_applicable"
    handler_target, handler_status, handler_kind = None, "not_applicable", None
    if api_kind == "launch":
        proxy_target, proxy_parse_status = _first_argument(export_arguments or "")
    elif api_kind:
        handler_target, handler_status = _handler_target(api_kind, export_arguments or "")
        handler_kind = "inf" if api_kind == "inf_setup" else api_kind
    resolved_module = (
        _resolve_module(target, _value(event, "CurrentDirectory")) if module_call else None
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
        "rundll_handler_target_extension": (
            _file_handler_extension(handler_target)
            if handler_kind in {"file", "shell_execute", "remote_content"}
            else _local_extension(handler_target)
        ),
        "rundll_handler_target_parse_status": handler_status,
        "parent_name": parent or None,
        "parent_child_pair": f"{parent}->{_basename(_value(event, 'Image'))}" if parent else None,
        "no_arguments": bool(_value(event, "CommandLine")) and not args,
    }
    # Optional keys keep rows without this context identical to earlier output.
    if resolved_module:
        result["rundll_resolved_module_path"] = resolved_module
        result["rundll_resolved_module_path_class"] = _path_class(resolved_module)
    if unparsed_module:
        result["rundll_unparsed_module_path"] = unparsed_module
    com_call = RUNDLL_COM_RE.match(args) if kind == "rundll32" else None
    if com_call:
        result["rundll_com_server"] = com_call.group("server")
        result["rundll_com_switch"] = com_call.group("switch").casefold()
    location = _suspicious_location(target if module_call else unparsed_module)
    if kind == "rundll32" and location in {"unusual", "alternate_stream"}:
        result["rundll_module_location"] = location
    if kind == "rundll32" and args and not inline_script:
        malformed = _incomplete_relative_module(args)
        if malformed:
            result["rundll_relative_module_issue"] = malformed
    if handler_kind in {"file", "clickonce"} and _is_drop_zone(handler_target):
        result["rundll_handler_target_in_drop_zone"] = True
    result.update(supplementary_features(kind, args, _path_class, _suspicious_location))
    if kind == "mshta":
        requires_context, url_scope = _mshta_url_context(args)
        result["mshta_url_scope"] = url_scope
        result["mshta_url_requires_context"] = requires_context
    return result


def _is_system_module(f: dict[str, Any]) -> bool:
    """A parsed call to a known Windows DLL by bare name or from a system folder."""
    if not f["rundll_module_name"]:
        return False
    target = _plain_path(f["target_path"] or "").casefold()
    name = f["rundll_module_name"]
    if "\\" not in target:
        return (name if ntpath.splitext(name)[1] else name + ".dll") in SYSTEM_MODULES
    return SYSTEM_IMAGE_DIRECTORY_RE.match(ntpath.dirname(target)) is not None


def _is_windows_task(event: dict[str, Any], f: dict[str, Any]) -> bool:
    """The exact call of a known Windows task, made by the service manager in the system folder."""
    folder = _plain_path(_value(event, "CurrentDirectory")).casefold().rstrip("\\")
    return (f["parent_name"] == "services.exe" and SYSTEM_IMAGE_DIRECTORY_RE.match(folder) is not None
            and ((f["target_path"] or "").casefold(), (f["rundll_export_name"] or "").casefold()) in WINDOWS_TASK_CALLS)


def _in_own_program_files(event: dict[str, Any], module: str | None) -> bool:
    """A module under a short Program Files name, called by a program in the folder that name usually stands for."""
    short = SHORT_PROGRAM_FILES_RE.match(_plain_path(module or ""))
    if not short:
        return False
    folder = f"{short[1]}\\program files{' (x86)' if short[2] == '2' else ''}\\"
    return _plain_path(_value(event, "ParentImage")).casefold().startswith(folder.casefold())


def _is_document_page(f: dict[str, Any]) -> bool:
    """A local .htm/.html page in an ordinary user folder, not a drop zone or stream."""
    return (f.get("mshta_source_extension") in {".htm", ".html"}
            and f.get("mshta_source_path_class") == "user_writable"
            and not f.get("mshta_source_location")
            and not _is_drop_zone(f.get("mshta_source_target")))


def _alert(rule_id: str, reason: str, evidence: dict[str, Any], *, level: str = "medium") -> dict[str, Any]:
    return {"rule_id": rule_id, "level": level, "match_reason": reason, "evidence": evidence}


def _external_connections(
    event: dict[str, Any], connections: Iterable[dict[str, Any]], seconds: float | None = None,
) -> list[dict[str, Any]]:
    """Initiated connections to global IPs at or after process start."""
    start = _utc(_value(event, "UtcTime"))
    hits = []
    for connection in connections:
        ip = _value(connection, "DestinationIp")
        when = _utc(_value(connection, "UtcTime"))
        if _value(connection, "Initiated").casefold() not in {"true", "1"} or not _external_ip(ip):
            continue
        if not (start and when and when >= start):
            continue
        if seconds is not None and (when - start).total_seconds() > seconds:
            continue
        hits.append({
            "DestinationIp": ip,
            "DestinationPort": _value(connection, "DestinationPort"),
            "UtcTime": _value(connection, "UtcTime"),
        })
    return hits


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
        if ((name in CHILD_NAMES or original in CHILD_NAMES)
                and not _is_diagnostic_command(child)):
            child_hits.append({
                "Image": _value(child, "Image"),
                "ProcessGuid": _value(child, "ProcessGuid"),
                "CommandLine": _value(child, "CommandLine"),
            })

    connection_hits = _external_connections(event, connections)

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


def dns_name(event: dict[str, Any]) -> str:
    name = _value(event, "QueryName").rstrip(".").casefold()
    return "" if name == "-" else name


def dns_names(queries: Iterable[dict[str, Any]]) -> list[str]:
    """Distinct names in a stable order, bounded so DNS tunnelling cannot flood an alert."""
    return sorted({dns_name(q) for q in queries} - {""})[:DNS_NAME_LIMIT]


def detect(events: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Evaluate process rules and correlate network events by host + GUID."""
    records = list(events)
    processes: dict[tuple[str, str], dict[str, Any]] = {}
    networks: dict[tuple[str, str], list[dict[str, Any]]] = {}
    children: dict[tuple[str, str], list[dict[str, Any]]] = {}
    side_events: dict[tuple[str, str], list[dict[str, Any]]] = {}
    dns: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for event in records:
        key = _key(event)
        if key and _event_id(event) == 1:
            processes.setdefault(key, event)
            parent_key = _key(event, "ParentProcessGuid")
            if parent_key and parent_key != key:
                children.setdefault(parent_key, []).append(event)
        elif key and _event_id(event) == 3:
            networks.setdefault(key, []).append(event)
        elif key and _event_id(event) in SIDE_EVENT_IDS:
            side_events.setdefault(key, []).append(event)
        elif key and _event_id(event) == DNS_EVENT_ID:
            dns.setdefault(key, []).append(event)

    return [
        evaluate_process(event, processes.get(_key(event, "ParentProcessGuid")),
                         networks.get(_key(event), ()), children.get(_key(event), ()), side_events.get(_key(event), ()),
                         dns.get(_key(event), ()), dns.get(_key(event, "ParentProcessGuid"), ()))
        for event in records if _event_id(event) == 1
    ]


def evaluate_process(
    event: dict[str, Any],
    parent_event: dict[str, Any] | None,
    connections: Iterable[dict[str, Any]],
    children: Iterable[dict[str, Any]] = (),
    side_events: Iterable[dict[str, Any]] = (),
    dns_queries: Iterable[dict[str, Any]] = (),
    parent_dns_queries: Iterable[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Apply the same rules to a process and its available context."""
    connection_list = [c for c in connections if _same_process(event, c)]
    child_list = [c for c in children if _event_id(c) == 1]
    side_event_list = [e for e in side_events if _same_process(event, e)]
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
        local_hta_connections = (
            _external_connections(event, connection_list, 60)
            if f["target_path_class"] == "user_writable" else []
        )
        if local_hta_connections:
            reasons.append("HTA ở thư mục người dùng kết nối tới IP công cộng")
        if reasons:
            # An internal source alone is how in-house HTAs are deployed: record it,
            # but raise it only with a child, a public connection or another signal.
            unc = f["target_path_class"] == "unc"
            internal_only = (
                not f["inline_script"] and not local_hta_connections
                and (not f["has_url"] or f.get("mshta_url_scope") == "private")
                and (not unc or _internal_unc(f["target_path"] or ""))
            )
            if internal_only:
                corroboration = _mshta_corroboration(event, f, child_list, connection_list)
                if unc and corroboration["other_rule_signals"] == ["unc_hta"]:
                    corroboration["corroborated"] = bool(
                        corroboration["suspicious_children"] or corroboration["external_connections"])
            alerts.append(_alert("M1", "; ".join(reasons), {
                "Image": _value(event, "Image"), "CommandLine": command,
                "target_path": f["target_path"], "target_path_class": f["target_path_class"],
                "url_scope": f.get("mshta_url_scope"),
                "url_context_required": url_requires_context,
                "corroboration": corroboration,
                "local_hta_connections": local_hta_connections,
            }, level="low" if internal_only and not corroboration["corroborated"] else "medium"))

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
        }, level="low" if _is_diagnostic_command(event) and not child_in_user_path
            else "high" if parent_event else "medium"))

    parent_is_rundll = (
        _binary_kind(parent_event) == "rundll32" if parent_event
        else f["parent_name"] == "rundll32.exe"
    )
    if parent_is_rundll and (
        child_name in RUNDLL_CHILD_NAMES or child_original_name in RUNDLL_CHILD_NAMES or child_in_user_path
    ):
        alerts.append(_alert("R11", "rundll32 tạo child là trình thông dịch, LOLBin hoặc file ở thư mục người dùng", {
            "ParentImage": _value(event, "ParentImage"), "ParentProcessGuid": _value(event, "ParentProcessGuid"),
            "parent_CommandLine": _value(event, "ParentCommandLine"),
            "child_Image": _value(event, "Image"), "child_CommandLine": command,
            "relationship": "verified_guid" if parent_event else "parent_field_only",
        }))

    relocation = _relocated_image(event, kind)
    if relocation:
        alerts.append(_alert(
            "M6" if kind == "mshta" else "R10",
            f"{kind} " + ("bị đổi tên" if relocation == "renamed" else "chạy ngoài thư mục hệ thống"),
            {"Image": _value(event, "Image"), "OriginalFileName": _value(event, "OriginalFileName"),
             "CommandLine": command, "ParentImage": _value(event, "ParentImage")},
            level="high" if relocation == "renamed" else "medium"))
    if kind:
        alerts.extend(_side_event_alerts(event, kind, side_event_list, _msi_unpack_folder(f)))

    if kind == "mshta" and f["parent_name"] in OFFICE_NAMES:
        alerts.append(_alert("M9", "mshta được mở từ ứng dụng Office hoặc OneNote", {
            "Image": _value(event, "Image"), "CommandLine": command,
            "ParentImage": _value(event, "ParentImage"),
            "parent_CommandLine": _value(event, "ParentCommandLine"),
        }))

    remote_parent = f["parent_name"] in REMOTE_PARENT_NAMES
    dropped_parent = kind == "mshta" and _is_drop_zone(_plain_path(_value(event, "ParentImage")))
    if kind and (remote_parent or dropped_parent):
        source = f["target_path"] if kind == "rundll32" else f.get("mshta_source_target")
        alerts.append(_alert(
            "M10" if kind == "mshta" else "R15",
            f"{kind} được tạo từ WMI, dịch vụ, WinRM, MMC hoặc spooler" if remote_parent
            else "mshta được tạo từ chương trình trong Temp, Public hoặc UNC", {
                "Image": _value(event, "Image"), "CommandLine": command,
                "ParentImage": _value(event, "ParentImage"),
                "parent_CommandLine": _value(event, "ParentCommandLine"),
            },
            # Printer, driver and software setup is deployed this way; other rules still check the call.
            level="low" if (not dropped_parent and f["parent_name"] != "spoolsv.exe"
                            and (_is_system_module(f) or _is_windows_task(event, f)
                                 or _path_class(source or "") == "program_files"))
            else "medium"))

    if f.get("rundll_relative_module_issue"):
        alerts.append(_alert("R16", {
            "no_export": "rundll32 gọi DLL không có đường dẫn và không có export",
            "unusual_extension": "rundll32 gọi module không có đường dẫn, đuôi file không phải thư viện",
        }[f["rundll_relative_module_issue"]], {
            "Image": _value(event, "Image"), "CommandLine": command,
            "CurrentDirectory": _value(event, "CurrentDirectory"),
            "ParentImage": _value(event, "ParentImage"),
        }, level="low" if f["rundll_relative_module_issue"] == "no_export" else "medium"))

    for rule_id, reason, evidence in supplementary_alerts(kind, f):
        alerts.append(_alert(rule_id, reason, {
            "Image": _value(event, "Image"), "CommandLine": command,
            "ParentImage": _value(event, "ParentImage"), **evidence,
        }, level="low" if rule_id == "M4" and _is_document_page(f) else "medium"))

    if kind == "rundll32" and command:
        reasons = []
        if f["inline_script"]:
            reasons.append("inline script protocol")
        if f["target_path"] and f["target_path_class"] in {"user_writable", "unc"}:
            reasons.append("module từ đường dẫn " + f["target_path_class"])
        relative_class = f.get("rundll_resolved_module_path_class")
        if relative_class in {"user_writable", "unc"}:
            reasons.append("module tương đối, thư mục hiện hành " + relative_class)
        if f.get("rundll_unparsed_module_path"):
            unparsed_class = _path_class(f["rundll_unparsed_module_path"])
            if unparsed_class in {"user_writable", "unc"}:
                reasons.append(f"module từ đường dẫn {unparsed_class}, không đọc được export")
        if f.get("rundll_module_location"):
            reasons.append({"unusual": "module ở vị trí bất thường",
                            "alternate_stream": "module trong NTFS stream"}[f["rundll_module_location"]])
        if f["rundll_handler_kind"] == "html_application":
            reasons.append("gọi trực tiếp mshtml RunHTMLApplication")
        if reasons:
            if f["rundll_export_style"] == "ordinal":
                reasons.append("gọi export bằng ordinal")
            plain_call = not f["inline_script"] and f["rundll_handler_kind"] != "html_application"
            trusted_module = (
                plain_call and f.get("rundll_module_location") != "alternate_stream"
                and _trusted_module(event, f["target_path"], side_event_list)
            )
            installed_module = (
                plain_call and f.get("rundll_module_location") == "unusual"
                and _in_own_program_files(event, f["target_path"])
            )
            alerts.append(_alert("R1", "; ".join(reasons), {
                "Image": _value(event, "Image"), "CommandLine": command,
                "target_path": f["target_path"], "target_path_class": f["target_path_class"],
                "export_style": f["rundll_export_style"], "ParentImage": _value(event, "ParentImage"),
                **({"resolved_module_path": f["rundll_resolved_module_path"]}
                   if relative_class in {"user_writable", "unc"} else {}),
                **({"unparsed_module_path": f["rundll_unparsed_module_path"]}
                   if f.get("rundll_unparsed_module_path") else {}),
                **({"module_signed_under_own_name": True} if trusted_module else {}),
                **({"module_in_own_program_files": True} if installed_module else {}),
            }, level="low" if trusted_module or installed_module else "medium"))

    if kind == "rundll32" and f["no_arguments"]:
        alerts.append(_alert("R14", "rundll32 chạy không có arguments", {
            "Image": _value(event, "Image"), "CommandLine": command,
            "ParentImage": _value(event, "ParentImage"),
            "parent_CommandLine": _value(event, "ParentCommandLine"),
        }))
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

    if f.get("rundll_com_server"):
        by_windows = (f["rundll_com_switch"] == "localserver"
                      and f["rundll_com_server"].strip("{}").casefold() == WINDOWS_COM_SERVER)
        alerts.append(_alert("R17", "rundll32 nạp đối tượng COM theo CLSID hoặc ProgID", {
            "Image": _value(event, "Image"), "CommandLine": command,
            "com_server": f["rundll_com_server"],
            "ParentImage": _value(event, "ParentImage"),
            "parent_CommandLine": _value(event, "ParentCommandLine"),
        }, level="low" if by_windows else "medium"))

    if (kind == "rundll32"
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
        rule, level = None, "medium"
        if handler == "inf" and extension == ".inf":
            rule = ("R4", "rundll32 gọi API cài INF với target INF")
        elif handler == "file" and extension in ACTIVE_FILE_EXTENSIONS:
            rule = ("R5", "rundll32 dùng URL handler mở script hoặc executable cục bộ"
                    if target_class != "url" else "rundll32 dùng URL handler mở script từ URL")
        elif (handler == "file" and extension == ".url"
                and f.get("rundll_handler_target_in_drop_zone")):
            rule = ("R5", "rundll32 mở shortcut .url từ UNC hoặc thư mục tạm/Public")
        elif handler == "shell_execute" and _shell_target_needs_review(
                f["rundll_handler_target"], extension):
            rule = ("R5", "rundll32 ShellExec_RunDLL mở script, trình thông dịch hoặc file ở vị trí đáng ngờ")
        elif handler == "remote_content" and target_class in {"url", "unc"}:
            rule = ("R5", "rundll32 dùng API của Windows mở nội dung từ URL hoặc UNC")
        elif handler == "webdav" and not _started_by_webclient(event):
            rule = ("R5", "rundll32 gọi DavSetCookie để kết nối WebDAV, không phải do dịch vụ WebClient")
        elif handler == "register" and (
                extension not in {".ocx", ".dll"} or _suspicious_location(f["rundll_handler_target"])):
            rule = ("R3", "rundll32 RegisterOCX nhận target không phải OCX/DLL hoặc ở vị trí đáng ngờ")
        elif handler == "control_panel" and extension and (
                extension != ".cpl" or _suspicious_location(f["rundll_handler_target"])):
            rule = ("R6", "rundll32 Control Panel nhận module khác CPL hoặc CPL ở user path/UNC")
        elif handler == "screensaver" and extension == ".scr":
            rule = ("R7", "rundll32 gọi InstallScreenSaver với target SCR")
            if SYSTEM_IMAGE_DIRECTORY_RE.match(
                    ntpath.dirname(_plain_path(f["rundll_handler_target"]).casefold())):
                level = "low"
        elif handler == "memory_dump":
            rule, level = ("R8", "rundll32 gọi comsvcs MiniDump để ghi bộ nhớ tiến trình"), "high"
        elif handler == "clickonce" and (
                target_class == "url" or f.get("rundll_handler_target_in_drop_zone")):
            rule = ("R9", "rundll32 mở ClickOnce từ URL, UNC hoặc thư mục tạm/Public")
            if target_class == "url" and _url_scope(f["rundll_handler_target"]) != "public":
                level = "low"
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
            }, level=level))

    # Added after every rule has decided, so DNS cannot influence the outcome.
    own_names, parent_names = dns_names(dns_queries), dns_names(parent_dns_queries)
    for alert in alerts:
        names = parent_names if alert["rule_id"] in PARENT_ACTOR_RULES else own_names
        if names:
            alert["evidence"]["dns_queries"] = names

    # Low findings are kept for an analyst but do not count as an alert.
    item["alerts"] = [a for a in alerts if a["level"] != "low"]
    low = [a for a in alerts if a["level"] == "low"]
    if low:
        item["low_signals"] = low
    alerts = item["alerts"]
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
