"""Mini-engine port lại điều kiện của các rule SigmaHQ chính thức lên telemetry
Sysmon JSONL của corpus đồ án (EID 1 = process_creation, EID 3 = network_connection).

Phạm vi hỗ trợ cố tình nhỏ, chỉ đủ cho bộ rule trong baseline-sigma/rules/:
  - modifiers: contains, contains|all, endswith, startswith, re, cidr
  - selection dạng dict (AND giữa các key) hoặc list of dict (OR giữa các item)
  - giá trị list = OR; kèm modifier ``all`` = AND
  - value đơn (không modifier) so khớp đẳng thức, hỗ trợ wildcard ``*``/``?``
  - condition: tên selection, `all of X`, `any of X`, `1 of X`, wildcard tên
    (``selection_*``), nối bằng and/or/not và ngoặc.

Điểm đã cố tình làm đúng thông lệ Sigma:
  - so khớp chuỗi KHÔNG phân biệt hoa thường (casefold) cho mọi modifier;
  - ``contains`` = substring; ``endswith``/``startswith`` = neo đầu/cuối;
  - regex full-match, IGNORECASE (không rule nào trong bộ này dùng ``re``);
  - event không có field mà selection cần => item đó không khớp (không lỗi);
  - modifier ``cidr`` dùng ipaddress, chấp nhận IPv4/IPv6.

Khác biệt so với backend Sigma thật (ghi rõ trong method.md):
  - so khớp trên string thô của Sysmon JSONL (không qua Winlogbeat/ECS), nên
    tên field giữ nguyên tên Sysmon;
  - DestinationPort trong YAML là số, còn JSONL là chuỗi => so sánh dạng chuỗi
    sau khi chuẩn hoá (casefold trên repr) -- tương đương cho port 443;
  - không cài wildcard ``*`` trong ``contains`` (không rule nào dùng);
  - không cài modifier base64/hashlist/exists.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

# logsource.category -> Sysmon EventID tương ứng trong corpus
CATEGORY_EVENT_ID = {
    "process_creation": 1,
    "network_connection": 3,
}


def _wildcard_to_regex(value: str) -> str:
    """Chuyển giá trị có wildcard ``*``/``?`` thành regex (theo Sigma spec)."""
    out = []
    for ch in value:
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
    return "".join(out)


def _match_one(modifiers: list[str], expected: Any, actual: Any) -> bool:
    """So khớp một giá trị sau khi áp modifier (case-insensitive theo Sigma)."""
    if expected is None:
        # value ``null`` trong YAML: chỉ khớp khi field không có giá trị
        return actual is None
    if actual is None:
        return False
    mods = [m.lower() for m in modifiers]
    if "cidr" in mods:
        try:
            ip = ipaddress.ip_address(str(actual).strip())
        except ValueError:
            return False
        nets = expected if isinstance(expected, list) else [expected]
        for net in nets:
            try:
                if ip in ipaddress.ip_network(str(net), strict=False):
                    return True
            except ValueError:
                return False
        return False
    if "re" in mods:
        try:
            # Sigma: regex khớp toàn bộ giá trị, không phân biệt hoa thường
            return re.fullmatch(str(expected), str(actual), re.IGNORECASE) is not None
        except re.error:
            return False

    a = str(actual).casefold()
    exp = str(expected).casefold()
    if "contains" in mods:
        return exp in a
    if "startswith" in mods:
        return a.startswith(exp)
    if "endswith" in mods:
        return a.endswith(exp)
    # equality: hỗ trợ wildcard khi YAML dùng ``*``/``?``
    if "*" in exp or "?" in exp:
        return re.fullmatch(_wildcard_to_regex(exp), str(actual), re.IGNORECASE) is not None
    return a == exp


def _match_key(modifiers: list[str], expected: Any, actual: Any) -> bool:
    """Một key selection: giá trị scalar hoặc list (list = OR, trừ ``all``)."""
    mods = [m.lower() for m in modifiers]
    if isinstance(expected, list):
        if "all" in mods:
            return all(_match_one(mods, item, actual) for item in expected)
        return any(_match_one(mods, item, actual) for item in expected)
    return _match_one(mods, expected, actual)


def eval_selection(selection: Any, event: dict[str, Any]) -> bool:
    """Đánh giá một selection: dict = AND giữa các key; list = OR giữa items."""
    if isinstance(selection, list):
        return any(eval_selection(item, event) for item in selection)
    if isinstance(selection, dict):
        for key, expected in selection.items():
            parts = key.split("|")
            field_name = parts[0]
            modifiers = parts[1:]
            raw = event.get(field_name)
            if raw is None and expected is not None:
                # Sysmon JSONL thiếu field mà rule cần -> điều kiện này sai
                return False
            if not _match_key(modifiers, expected, raw):
                return False
        return True
    raise ValueError(f"Selection không hỗ trợ: {type(selection)!r}")


def _eval_condition(cond: str, selections: dict[str, Any], event: dict[str, Any]) -> bool:
    """Diễn giải chuỗi ``condition`` của Sigma cho tập selection đã cho."""

    def resolve(pattern: str) -> list[str]:
        if pattern.endswith("*"):
            prefix = pattern[:-1]
            return sorted(n for n in selections if n.startswith(prefix))
        if pattern in selections:
            return [pattern]
        raise KeyError(f"Condition tham chiếu selection không tồn tại: {pattern}")

    def all_of(pattern: str) -> bool:
        names = resolve(pattern)
        return bool(names) and all(eval_selection(selections[n], event) for n in names)

    def any_of(pattern: str) -> bool:
        names = resolve(pattern)
        return bool(names) and any(eval_selection(selections[n], event) for n in names)

    def one_of(pattern: str) -> bool:
        names = resolve(pattern)
        matched = sum(1 for n in names if eval_selection(selections[n], event))
        return matched == 1

    expr = cond.strip()
    # token hoá: 'all of X', 'any of X', '1 of X', tên selection, and/or/not, ngoặc
    token_re = re.compile(
        r"\s*(all of [A-Za-z0-9_]+\*?|any of [A-Za-z0-9_]+\*?|1 of [A-Za-z0-9_]+\*?"
        r"|[A-Za-z0-9_]+|\(|\))"
    )
    tokens: list[str] = []
    pos = 0
    while pos < len(expr):
        m = token_re.match(expr, pos)
        if not m:
            raise ValueError(f"Condition không hiểu tại: {expr[pos:]!r}")
        tokens.append(m.group(1).strip())
        pos = m.end()

    index = 0

    def parse_or() -> bool:
        nonlocal index
        value = parse_and()
        while index < len(tokens) and tokens[index] == "or":
            index += 1
            rhs = parse_and()
            value = value or rhs
        return value

    def parse_and() -> bool:
        nonlocal index
        value = parse_not()
        while index < len(tokens) and tokens[index] == "and":
            index += 1
            rhs = parse_not()
            value = value and rhs
        return value

    def parse_not() -> bool:
        nonlocal index
        if index < len(tokens) and tokens[index] == "not":
            index += 1
            return not parse_not()
        return parse_atom()

    def parse_atom() -> bool:
        nonlocal index
        token = tokens[index]
        if token == "(":
            index += 1
            value = parse_or()
            if index >= len(tokens) or tokens[index] != ")":
                raise ValueError("Condition thiếu dấu )")
            index += 1
            return value
        if token.startswith("all of "):
            index += 1
            return all_of(token[len("all of "):])
        if token.startswith("any of "):
            index += 1
            return any_of(token[len("any of "):])
        if token.startswith("1 of "):
            index += 1
            return one_of(token[len("1 of "):])
        if re.fullmatch(r"[A-Za-z0-9_]+", token):
            index += 1
            names = resolve(token)
            return all(eval_selection(selections[n], event) for n in names)
        raise ValueError(f"Condition token lạ: {token!r}")

    result = parse_or()
    if index != len(tokens):
        raise ValueError(f"Condition thừa token: {tokens[index:]}")
    return result


@dataclass
class SigmaRule:
    name: str
    title: str
    status: str
    level: str
    category: str
    product: str
    detection: dict[str, Any]
    condition: str
    source_url: str
    sha256: str
    tags: list[str] = field(default_factory=list)

    @property
    def event_id(self) -> int:
        return CATEGORY_EVENT_ID[self.category]

    def matches(self, event: dict[str, Any]) -> bool:
        """Rule bắn trên event nào? Chỉ xét event đúng EventID theo logsource."""
        if event.get("EventID") != self.event_id:
            return False
        return _eval_condition(self.condition, self.detection, event)


def load_rule(path: Path, source_url: str, sha256: str) -> SigmaRule:
    """Đọc YAML gốc, giữ nguyên detection/condition; trả về SigmaRule."""
    with path.open(encoding="utf-8") as stream:
        data = yaml.safe_load(stream)
    logsource = data.get("logsource", {})
    category = logsource.get("category")
    if category not in CATEGORY_EVENT_ID:
        raise ValueError(f"{path.name}: category '{category}' ngoài phạm vi engine")
    detection = data.get("detection")
    condition = detection.get("condition")
    if not isinstance(condition, str):
        raise ValueError(f"{path.name}: condition không phải chuỗi đơn")
    return SigmaRule(
        name=path.stem,
        title=str(data.get("title", path.stem)),
        status=str(data.get("status", "unknown")),
        level=str(data.get("level", "unknown")),
        category=category,
        product=str(logsource.get("product", "")),
        detection={k: v for k, v in detection.items() if k != "condition"},
        condition=condition,
        source_url=source_url,
        sha256=sha256,
        tags=list(data.get("tags", [])),
    )
