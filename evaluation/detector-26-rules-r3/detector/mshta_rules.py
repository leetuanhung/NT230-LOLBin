"""Supplementary HTA rules, isolated from the existing Rundll32 parser/rules.

Only inspect telemetry strings. No file reads, URI retrieval, variable expansion
or native execution. About decoding uses one percent-decoding pass, optionally
after collapsing doubled percent-hex telemetry tokens. Neither interpretation
claims that the Windows script engine executed that content.
"""
from __future__ import annotations

import ntpath
import re
from typing import Any, Callable
from urllib.parse import unquote


FIRST_TOKEN_RE = re.compile(r'^(?:"(?P<quoted>[^"\r\n]+)"|(?P<plain>[^\s"\r\n]+))(?=\s|$)')
URI_RE = re.compile(r"(?i)^[a-z][a-z0-9+.-]*:")
DRIVE_RE = re.compile(r"(?i)^[a-z]:[\\/]")
ABOUT_RUNDLL_RE = re.compile(
    r'(?is)^about:"\\\.\.\\mshtml(?:\.dll)?\s*,\s*RunHTMLApplication\s+"(?P<html>.*)$'
)
# Opened straight from a browser or mail client without being saved first.
BROWSER_CACHE_RE = re.compile(
    r"(?i)\\(?:inetcache|temporary internet files|content\.(?:ie5|outlook|word|mso))\\")
SCRIPT_TAG_RE = re.compile(r"(?i)<script(?:\s|>)")
HTML_COMMENT_RE = re.compile(r"(?s)<!--.*?(?:-->|$)")
DOUBLED_PERCENT_TOKEN_RE = re.compile(r"(?<!%)%%([0-9a-fA-F]{2})")


def file_uri_path(value: str) -> str:
    """Turn a file: URI into the Windows path it names; leave other text alone."""
    match = re.match(r"(?i)^file:(/*)(.*)$", value)
    if not match:
        return value
    slashes, rest = match.groups()
    rest = unquote(rest).replace("/", "\\")
    if re.match(r"(?i)^[a-z][:|]", rest):
        return rest[0] + ":" + rest[2:]
    return "\\\\" + rest if len(slashes) != 1 else "\\" + rest


def _about_host(kind: str | None, arguments: str) -> tuple[str, str] | None:
    value = arguments.lstrip()
    # Mshta's entire URI argument is commonly enclosed in double quotes.
    if kind == "mshta" and value.startswith('"'):
        value = value[1:]
    if kind == "mshta" and value[:6].casefold() == "about:":
        content, host = value[6:], "mshta"
    elif kind == "rundll32":
        match = ABOUT_RUNDLL_RE.match(value)
        if not match:
            return None
        content, host = match.group("html"), "rundll32_mshtml"
    else:
        return None
    # Do not recursively decode or treat '+' as a space in a JavaScript string.
    decoded = HTML_COMMENT_RE.sub("", unquote(content))
    if SCRIPT_TAG_RE.search(decoded):
        return host, "single_percent_decode_html_markers"
    # Alternate telemetry interpretation inside the verified About host only.
    # Collapse exactly doubled %HH tokens once, without recursive decoding or
    # claiming that Windows executed the resulting HTML.
    normalized = DOUBLED_PERCENT_TOKEN_RE.sub(r"%\1", content)
    if normalized != content:
        decoded = HTML_COMMENT_RE.sub("", unquote(normalized))
        if SCRIPT_TAG_RE.search(decoded):
            return host, "doubled_percent_tokens_then_single_percent_decode_html_markers"
    return None


def supplementary_features(
    kind: str | None, arguments: str, classify_path: Callable[[str], str],
    locate: Callable[[str], str | None] = lambda path: None,
) -> dict[str, Any]:
    about_match = _about_host(kind, arguments)
    host = about_match[0] if about_match else None
    normalization = (
        {"html_normalization": about_match[1]}
        if about_match and about_match[1].startswith("doubled_percent_tokens_") else {}
    )
    if kind != "mshta":
        # Existing Rundll32 feature dictionaries stay byte-for-byte equivalent
        # unless this is the previously unsupported About/MSHTML script shape.
        return ({"html_inline_protocol": "about", "html_script_tag": True,
                 "html_host_kind": host, **normalization} if host else {})

    result: dict[str, Any] = {
        **normalization,
        "html_inline_protocol": "about" if host else None,
        "html_script_tag": bool(host),
        "html_host_kind": host,
        "mshta_source_target": None,
        "mshta_source_path_class": "unknown",
        "mshta_source_extension": None,
        "mshta_source_parse_status": "not_applicable",
        "mshta_source_requires_review": False,
        "mshta_com_activation": False,
    }
    if not arguments:
        return result
    match = FIRST_TOKEN_RE.match(arguments)
    if not match:
        result["mshta_source_parse_status"] = "unparsed"
        return result
    target = match.group("quoted") or match.group("plain")
    if target.casefold() in {"-embedding", "/embedding"}:
        result["mshta_com_activation"] = True
        return result
    target = file_uri_path(target)
    if target.startswith(("-", "/")) or (
        URI_RE.match(target) and not DRIVE_RE.match(target)
    ):
        return result
    extension = ntpath.splitext(target)[1].casefold()
    if not extension:
        return result
    path_class = classify_path(target)
    # Relative HTA inputs lack CWD resolution in the old parser. Keep their
    # uncertainty explicit instead of assigning a fictitious user-writable ACL.
    relative = not ntpath.isabs(target) and not ntpath.splitdrive(target)[0] and not target.startswith("%")
    location = locate(target)
    if location in {"unusual", "alternate_stream"}:
        result["mshta_source_location"] = location
    cached = BROWSER_CACHE_RE.search(target) is not None
    if cached:
        result["mshta_source_browser_cache"] = True
    result.update({
        "mshta_source_target": target,
        "mshta_source_path_class": "relative" if relative else path_class,
        "mshta_source_extension": extension,
        "mshta_source_parse_status": "parsed",
        "mshta_source_requires_review": (
            (path_class in {"user_writable", "unc"} and extension != ".hta")
            or (relative and extension == ".hta")
            or location in {"unusual", "alternate_stream"}
            or cached
        ),
    })
    return result


def supplementary_alerts(kind: str | None, features: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    alerts = []
    if features.get("html_inline_protocol") == "about" and features.get("html_script_tag"):
        alerts.append(("M3", "HTML script inline qua about protocol", {
            "protocol": "about", "html_host_kind": features["html_host_kind"],
            "html_script_tag": True,
            "normalization": features.get("html_normalization", "single_percent_decode_html_markers"),
        }))
    if kind == "mshta" and features.get("mshta_source_requires_review"):
        location = features.get("mshta_source_location")
        alerts.append(("M4", "mshta mở file ở vị trí bất thường hoặc NTFS stream" if location
                       else "mshta mở file từ cache trình duyệt hoặc thư"
                       if features.get("mshta_source_browser_cache") else "mshta nhận file khác HTA ở user/UNC hoặc HTA có đường dẫn tương đối", {
            "source_target": features["mshta_source_target"],
            "source_path_class": features["mshta_source_path_class"],
            "source_extension": features["mshta_source_extension"],
            "source_parse_status": features["mshta_source_parse_status"],
            "content_format_verified": False,
        }))
    if kind == "mshta" and features.get("mshta_com_activation"):
        alerts.append(("M5", "mshta được gọi ở chế độ COM Embedding cần xem xét", {
            "com_activation": True, "remote_lateral_movement_verified": False,
        }))
    return alerts
