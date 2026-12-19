#!/usr/bin/env python3
"""Anonymize raw Sysmon JSONL do collect.ps1 thu (benign-collector toolkit).

Nen chay file nay tren CHINH MAY WINDOWS thu thap de tu nhan biet
username/hostname/userprofile can an danh. Output an toan de gui:

- ComputerName khong bao gio xuat hien (collect.ps1 khong ghi tu dau);
  hostname sot lai -> "ANONYMIZED", hostname DNS dich -> tag hash.
- Username/SID -> tag SHA-256 co salt 8 ky tu ("user-1a2b3c4d", "sid-...").
- "C:\\Users\\<ban>\\..." -> "%USERPROFILE%\\..."; user khac -> "C:\\Users\\<user-hash>\\...".
- IP nguon/dich -> nhan lop, kem field moi SourceIpClass/DestinationIpClass
  (loopback | private | public | link-local); port giu nguyen.
- Chi giu cac field can cho rule; field con lai bi bo va duoc dem trong report.

Salt: mac dinh tim/tao o "benign-salt.txt" canh thu muc input. GIU FILE NAY,
KHONG GUI DI. Dung lai cung salt de hash nhat quan giua cac lan chay.

Cach dung:
  python anonymize.py --in collected-raw --out collected-anon --dry-run   # xem truoc
  python anonymize.py --in collected-raw --out collected-anon             # chay that
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import secrets
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

VERSION = "1.0"
HOST_PLACEHOLDER = "ANONYMIZED"
REDACTED = "<REDACTED>"
SALT_FILENAME = "benign-salt.txt"

# Chi giu cac field Sysmon can cho detector/rule; con lai bi bo (va duoc dem).
# Bo LogonGuid/LogonId: khong can cho rule va la token session.
KEEP_FIELDS = {
    1: (
        "UtcTime", "RuleName", "ProcessGuid", "ProcessId", "Image", "FileVersion",
        "Description", "Product", "Company", "OriginalFileName", "CommandLine",
        "CurrentDirectory", "User", "TerminalSessionId", "IntegrityLevel", "Hashes",
        "ParentProcessGuid", "ParentProcessId", "ParentImage", "ParentCommandLine",
        "ParentUser",
    ),
    3: (
        "UtcTime", "RuleName", "ProcessGuid", "ProcessId", "Image", "User", "Protocol",
        "Initiated", "SourceIsIpv6", "SourceIp", "SourceHostname", "SourcePort",
        "SourcePortName", "DestinationIsIpv6", "DestinationIp", "DestinationHostname",
        "DestinationPort", "DestinationPortName",
    ),
}

WELLKNOWN_USERS = {"system", "local service", "network service", "anonymous logon"}
SID_RE = re.compile(r"\bS-1-5-21-\d+-\d+-\d+-\d+\b")
USERDIR_RE = re.compile(r"(?i)([A-Z]:\\Users\\)([^\\\"]+)")
PRIVATE_V4_NETS = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def ip_class(value: str) -> str:
    """Phan lop IP theo spec do an: loopback/private/public/link-local.

    127/8 va ::1 -> loopback; 10/8, 172.16/12, 192.168/16 -> private;
    169.254/16 va fe80::/10 -> link-local; con lai -> public.
    Ngoai le: "-"/rong -> "-", khong parse duoc -> "other", 0.0.0.0/:: -> "unspecified".
    """
    v = (value or "").strip()
    if not v or v == "-":
        return "-"
    try:
        addr = ipaddress.ip_address(v)
    except ValueError:
        return "other"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link-local"
    if addr.version == 4 and any(addr in net for net in PRIVATE_V4_NETS):
        return "private"
    if addr in (ipaddress.ip_address("0.0.0.0"), ipaddress.ip_address("::")):
        return "unspecified"
    return "public"


def short_tag(salt: str, kind: str, value: str) -> str:
    digest = hashlib.sha256(f"{salt}\x00{kind}\x00{value.casefold()}".encode("utf-8")).hexdigest()[:8]
    return f"{kind}-{digest}"


def replace_ci(text: str, needle: str, replacement: str) -> str:
    """Thay chuoi (khong phan biet hoa thuong). Bo qua chuoi qua ngan (<3 ky tu)."""
    if not needle or not text or len(needle) < 3:
        return text
    return re.sub(re.escape(needle), lambda _m: replacement, text, flags=re.IGNORECASE)


class Context:
    """Gia tri nhay cua may thu + salt de sinh tag hash."""

    def __init__(self, salt: str, username: str, hostname: str, domain: str,
                 userprofile: str, extra_redact: list[str]):
        self.salt = salt
        self.username = (username or "").strip()
        self.hostname = (hostname or "").strip()
        self.domain = (domain or "").strip()
        self.userprofile = (userprofile or "").strip().rstrip("\\")
        self.extra_redact = [s for s in (e.strip() for e in extra_redact) if s]
        if self.domain and self.hostname and self.domain.casefold() == self.hostname.casefold():
            self.domain = ""
        self._user_tags: dict[str, str] = {}
        self.sensitive_strings = [
            s for s in (self.username, self.hostname, self.domain, self.userprofile,
                        *self.extra_redact) if s
        ]

    def user_tag(self, name: str) -> str:
        name = name.strip()
        if not name:
            return name
        tag = self._user_tags.get(name.casefold())
        if tag is None:
            tag = short_tag(self.salt, "user", name)
            self._user_tags[name.casefold()] = tag
        return tag

    def scrub_text(self, text):
        """Thay duong dan ca nhan / SID / hostname / username trong chuoi tuy y."""
        if not isinstance(text, str) or not text:
            return text
        out = text
        if self.userprofile:
            out = replace_ci(out, self.userprofile, "%USERPROFILE%")
        out = USERDIR_RE.sub(lambda m: m.group(1) + self.user_tag(m.group(2)), out)
        out = SID_RE.sub(lambda m: short_tag(self.salt, "sid", m.group(0)), out)
        if self.hostname:
            out = replace_ci(out, self.hostname, HOST_PLACEHOLDER)
        if self.domain:
            out = replace_ci(out, self.domain, HOST_PLACEHOLDER)
        if self.username:
            out = replace_ci(out, self.username, REDACTED)
        for s in self.extra_redact:
            out = replace_ci(out, s, REDACTED)
        return out

    def scrub_json(self, obj):
        if isinstance(obj, dict):
            return {k: self.scrub_json(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.scrub_json(v) for v in obj]
        if isinstance(obj, str):
            return self.scrub_text(obj)
        return obj


def anon_user(ctx: Context, value: str) -> str:
    """User field dang DOMAIN\\user -> ANONYMIZED\\user-hash; tai khoan he thong giu nguyen."""
    v = (value or "").strip()
    if not v:
        return v
    if "\\" in v:
        _domain, user = v.rsplit("\\", 1)
    else:
        _domain, user = "", v
    if user.strip().casefold() in WELLKNOWN_USERS:
        return v
    user_part = ctx.user_tag(user)
    return f"{HOST_PLACEHOLDER}\\{user_part}" if _domain else user_part


def anon_hostname(ctx: Context, value: str) -> str:
    v = (value or "").strip()
    if not v or v == "-":
        return v
    if ctx.hostname and ctx.hostname.casefold() in v.casefold():
        return HOST_PLACEHOLDER
    return short_tag(ctx.salt, "dns", v)


def anon_ip(value: str, keep_public: bool) -> tuple[str, str]:
    """Tra ve (gia tri moi, lop). Port do cot khac xu ly, khong nam day."""
    cls = ip_class(value)
    if cls in ("-", "other"):
        return cls, cls
    if cls == "public" and keep_public:
        return value.strip(), cls
    return cls, cls


def transform_event(ctx: Context, event_id: int, fields: dict, keep_public: bool):
    """Tra ve (fields moi, Counter cac field bi bo)."""
    keep = KEEP_FIELDS[event_id]
    out: dict = {}
    dropped_fields: Counter = Counter()
    for name in keep:
        if name in fields:
            out[name] = fields[name]
    for name in fields:
        if name not in keep:
            dropped_fields[name] += 1
    for name in ("Image", "CommandLine", "ParentImage", "ParentCommandLine", "CurrentDirectory"):
        if name in out:
            out[name] = ctx.scrub_text(out[name])
    for name in ("User", "ParentUser"):
        if name in out:
            out[name] = anon_user(ctx, out[name])
    for name in ("SourceHostname", "DestinationHostname"):
        if name in out:
            out[name] = anon_hostname(ctx, out[name])
    for side in ("Source", "Destination"):
        ip_key = f"{side}Ip"
        if ip_key in out:
            out[ip_key], out[f"{side}IpClass"] = anon_ip(out[ip_key], keep_public)
    # Quet chung lan cuoi: bat ky field string con sot chuoi nhay cam
    for name, value in list(out.items()):
        if isinstance(value, str):
            out[name] = ctx.scrub_text(value)
    return out, dropped_fields


def discover_inputs(inp: Path) -> list[Path]:
    if inp.is_file():
        return [inp]
    if inp.is_dir():
        files = [p for p in sorted(inp.glob("*.jsonl")) if p.name != "dropped.jsonl"]
        if not files:
            raise SystemExit(f"[!] Khong thay file .jsonl nao trong {inp}")
        return files
    raise SystemExit(f"[!] Duong dan input khong ton tai: {inp}")


def resolve_salt(args, inp: Path) -> tuple[str, Path | None]:
    if args.salt:
        return args.salt, None
    if args.salt_file:
        path = args.salt_file
    else:
        anchor = inp if inp.is_dir() else inp.parent
        base = anchor.parent if anchor.parent != anchor else Path.cwd()
        path = base / SALT_FILENAME
    if path.exists():
        salt = path.read_text(encoding="utf-8").strip()
        if not salt:
            raise SystemExit(f"[!] File salt rong: {path}")
        print(f"[i] Dung salt co san: {path}")
        return salt, path
    path.parent.mkdir(parents=True, exist_ok=True)
    salt = secrets.token_hex(32)
    path.write_text(salt + "\n", encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    print(f"[!] DA TAO FILE SALT MOI: {path}")
    print("[!] GIU LAI file nay de hash nhat quan giua cac lan chay - TUYET DOI KHONG GUI DI.")
    return salt, path


def build_context(salt: str, args) -> Context:
    username = args.username or os.environ.get("BC_USERNAME") or os.environ.get("USERNAME") or ""
    hostname = args.hostname or os.environ.get("BC_HOSTNAME") or os.environ.get("COMPUTERNAME") or ""
    userprofile = args.userprofile or os.environ.get("BC_USERPROFILE") or os.environ.get("USERPROFILE") or ""
    domain = args.domain or os.environ.get("BC_USERDOMAIN") or os.environ.get("USERDOMAIN") or ""
    if not userprofile:
        print("[!] Khong xac dinh duoc USERPROFILE - duong dan ca nhan se khong duoc thay bang %USERPROFILE%.")
    if not username or not hostname:
        print("[!] Khong xac dinh duoc username/hostname tu moi truong. Neu chay tren Linux, dung "
              "--username/--hostname (hoac bien BC_USERNAME/BC_HOSTNAME).")
    return Context(salt, username, hostname, domain, userprofile, args.extra_redact)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--in", dest="inp", type=Path, required=True,
                        help="File/thu muc JSONL tho tu collect.ps1")
    parser.add_argument("--out", dest="out", type=Path, required=True,
                        help="Thu muc output (khong duoc trung/nam trong --in)")
    parser.add_argument("--dry-run", action="store_true",
                        help="Chi in thong ke + 5 dong mau, KHONG ghi file")
    parser.add_argument("--salt", help="Salt truc tiep (neu khong dung file salt)")
    parser.add_argument("--salt-file", type=Path,
                        help=f"Duong dan file salt (mac dinh: {SALT_FILENAME} canh thu muc input)")
    parser.add_argument("--keep-public-ip", action="store_true",
                        help="Giu nguyen IP public (mac dinh: thay bang nhan lop)")
    parser.add_argument("--event-ids", default="1,3",
                        help="Cac EventID giu lai (mac dinh: 1,3)")
    parser.add_argument("--extra-redact", action="append", default=[], metavar="CHUOI",
                        help="Chuoi nhay cam bo sung can xoa (lap duoc nhieu lan)")
    parser.add_argument("--drop-if-contains", action="append", default=[], metavar="CHUOI",
                        help="Bo han dong neu chua chuoi nay (lap duoc nhieu lan)")
    parser.add_argument("--username", help="Ghi de username (thuong tu nhan tu moi truong)")
    parser.add_argument("--hostname", help="Ghi de hostname")
    parser.add_argument("--userprofile", help="Ghi de duong dan profile")
    parser.add_argument("--domain", help="Ghi de domain/userdomain")
    args = parser.parse_args(argv)

    inp = args.inp.expanduser().resolve()
    out = args.out.expanduser().resolve()
    if inp == out:
        parser.error("--out khong duoc trung voi --in")
    try:
        out.relative_to(inp)
        parser.error("--out khong duoc nam ben trong --in")
    except ValueError:
        pass
    try:
        allowed_ids = {int(x) for x in args.event_ids.split(",") if x.strip()}
    except ValueError:
        parser.error("--event-ids phai la danh sach so, vi du: 1,3")
    if not allowed_ids or not allowed_ids <= {1, 3}:
        parser.error("--event-ids chi ho tro 1 va 3")

    files = discover_inputs(inp)
    salt, salt_path = resolve_salt(args, inp)
    ctx = build_context(salt, args)
    drop_strings = [s for s in (d.strip() for d in args.drop_if_contains) if s]

    totals = Counter()
    per_file: dict[str, dict] = {}
    dropped_fields_total: Counter = Counter()
    ip_class_total: Counter = Counter()
    redactions_total: Counter = Counter()
    dropped_lines: list[dict] = []
    samples: list[str] = []
    written: dict[Path, list[str]] = {}

    for path in files:
        per = Counter()
        out_lines: list[str] = []
        with path.open("r", encoding="utf-8-sig") as stream:
            for line_no, raw_line in enumerate(stream, 1):
                line = raw_line.strip()
                if not line:
                    per["blank"] += 1
                    continue
                lowered = line.casefold()
                if any(s.casefold() in lowered for s in drop_strings):
                    dropped_lines.append({"file": path.name, "line_no": line_no,
                                          "reason": "drop-if-contains",
                                          "preview": ctx.scrub_text(line[:200])})
                    per["dropped"] += 1
                    continue
                try:
                    envelope = json.loads(line)
                    fields = envelope.get("fields") or {}
                except json.JSONDecodeError as error:
                    dropped_lines.append({"file": path.name, "line_no": line_no,
                                          "reason": f"bad_json: {error.msg}",
                                          "preview": ctx.scrub_text(line[:200])})
                    per["dropped"] += 1
                    continue
                try:
                    event_id = int(envelope.get("event_id", fields.get("EventID")))
                except (TypeError, ValueError):
                    event_id = None
                if event_id not in allowed_ids:
                    dropped_lines.append({"file": path.name, "line_no": line_no,
                                          "reason": f"unsupported EventID ({event_id})",
                                          "preview": ctx.scrub_text(line[:120])})
                    per["dropped"] += 1
                    continue
                new_fields, dropped_fields = transform_event(ctx, event_id, fields, args.keep_public_ip)
                dropped_fields_total.update(dropped_fields)
                joined = json.dumps(new_fields, ensure_ascii=False)
                survived = next((s for s in ctx.sensitive_strings
                                 if s.casefold() in joined.casefold()), None)
                if survived:
                    dropped_lines.append({"file": path.name, "line_no": line_no,
                                          "reason": "sensitive-string-survived",
                                          "preview": joined[:200]})
                    per["dropped"] += 1
                    continue
                for category, s in (("username", ctx.username), ("hostname", ctx.hostname),
                                    ("userprofile", ctx.userprofile),
                                    *((f"extra:{i}", e) for i, e in enumerate(ctx.extra_redact))):
                    if s and s.casefold() in lowered:
                        redactions_total[category] += 1
                out_env = {"record_id": envelope.get("record_id"),
                           "event_id": event_id, "fields": new_fields}
                per[f"eid{event_id}"] += 1
                cls = new_fields.get("DestinationIpClass")
                if cls:
                    ip_class_total[cls] += 1
                if args.dry_run and len(samples) < 5:
                    samples.append(json.dumps(out_env, ensure_ascii=False))
                if not args.dry_run:
                    out_lines.append(json.dumps(out_env, ensure_ascii=False))
        per["total"] = per["eid1"] + per["eid3"]
        totals["events"] += per["total"]
        totals["eid1"] += per["eid1"]
        totals["eid3"] += per["eid3"]
        totals["blank"] += per["blank"]
        totals["dropped"] += per["dropped"]
        per_file[path.name] = dict(per)
        if not args.dry_run and out_lines:
            written[out / ("anon-" + path.name)] = out_lines

    if not args.dry_run:
        out.mkdir(parents=True, exist_ok=True)
        for target, lines in written.items():
            target.write_text("\n".join(lines) + "\n", encoding="utf-8")
        report = {
            "tool": "anonymize.py",
            "version": VERSION,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "salt_file": str(salt_path) if salt_path else "(salt tu tham so --salt)",
            "salt_fingerprint": hashlib.sha256(salt.encode("utf-8")).hexdigest()[:8],
            "keep_public_ip": bool(args.keep_public_ip),
            "event_ids": sorted(allowed_ids),
            "totals": dict(totals),
            "per_file": per_file,
            "dropped_fields": dict(dropped_fields_total),
            "ip_class": dict(ip_class_total),
            "redactions": {k: v for k, v in redactions_total.items()},
            "dropped_lines_count": len(dropped_lines),
        }
        # Report nam trong thu muc gui di -> scrub la lan cuoi cho chac
        report = ctx.scrub_json(report)
        (out / "anonymize-report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        if dropped_lines:
            (out / "dropped.jsonl").write_text(
                "".join(json.dumps(d, ensure_ascii=False) + "\n" for d in dropped_lines),
                encoding="utf-8")
        meta_src = inp / "machine-meta.json" if inp.is_dir() else None
        if meta_src and meta_src.exists():
            try:
                meta = json.loads(meta_src.read_text(encoding="utf-8-sig"))
                (out / "collector-meta.json").write_text(
                    json.dumps(ctx.scrub_json(meta), ensure_ascii=False, indent=2),
                    encoding="utf-8")
            except (OSError, json.JSONDecodeError) as error:
                print(f"[!] Khong xu ly duoc machine-meta.json: {error}")

    print()
    print("== THONG KE (dry-run, KHONG ghi file) ==" if args.dry_run
          else "== KET QUA AN DANH ==")
    for name, per in per_file.items():
        print(f"  {name}: {per.get('total', 0)} event (EID1={per.get('eid1', 0)}, "
              f"EID3={per.get('eid3', 0)}), bo {per.get('dropped', 0)} dong, "
              f"{per.get('blank', 0)} dong trong")
    print(f"  Tong: {totals['events']} event | bo (drop): {totals['dropped']} dong")
    if dropped_fields_total:
        top = ", ".join(f"{k}={v}" for k, v in dropped_fields_total.most_common(8))
        print(f"  Field da bo (khong can cho rule): {top}")
    if ip_class_total:
        print(f"  DestinationIpClass: {dict(ip_class_total)}")
    if redactions_total:
        print(f"  So dong co gia tri bi thay (username/hostname/...): {dict(redactions_total)}")
    if samples:
        print("  5 dong mau sau an danh:")
        for i, s in enumerate(samples, 1):
            print(f"   {i}. {s}")
    if args.dry_run:
        print("  Chay lai KHONG co --dry-run de ghi output.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
