"""Correlate Sysmon events across batches using the offline rule engine."""

from argparse import ArgumentParser
from collections import Counter, defaultdict
from hashlib import sha256
import heapq
import json
from pathlib import Path
import sys
from time import sleep

from .detect import (
    DNS_EVENT_ID, PARENT_ACTOR_RULES, SIDE_EVENT_IDS, SIDE_EVENT_SECONDS, _binary_kind, _event_id,
    _key, _utc, dns_name, dns_names, evaluate_process, side_event_finding,
)

R2_SECONDS = 60
CONTEXT_SECONDS = max(R2_SECONDS, SIDE_EVENT_SECONDS)
# Evidence for these rules only accumulates; an expired record must not retract them.
ACCUMULATING_RULES = {"M1", "M7", "M8", "R12", "R13"}
# The module signature can lower R1, so an image load re-evaluates it too.
SIDE_EVENT_RULES = {7: ("M7", "R12", "R1"), 11: ("M8", "R13")}
LEVELS = ("low", "medium", "high")
DEMO_END = {"replay_finished": True}


class StreamDetector:
    def __init__(self, *, parent_seconds=3600, lateness_seconds=10, max_records=50000):
        if parent_seconds < R2_SECONDS or lateness_seconds < 0 or max_records < 1:
            raise ValueError("Invalid context retention settings")
        self.settings = dict(parent_seconds=parent_seconds, lateness_seconds=lateness_seconds,
                             max_records=max_records)
        self.watermark = None
        self.processes = {}
        self.children = defaultdict(set)
        self.networks = defaultdict(dict)
        self.side_events = defaultdict(dict)
        self.dns = defaultdict(dict)
        self.records = {}
        self.expiry = []
        self.serial = 0
        self.alerts = {}
        self.stats = Counter()

    def _remember(self, token, event, timestamp):
        event_id, key, fingerprint = token
        self.records[token] = (event, timestamp)
        self.serial += 1
        # Names of the two binaries must outlive a slow child process. DNS of unknown processes
        # leaves early, so it cannot crowd out process records.
        keep = event_id == 1 or (event_id == DNS_EVENT_ID and (
            key in self.processes or _binary_kind(event)))
        retention = self.settings["parent_seconds"] if keep else CONTEXT_SECONDS
        heapq.heappush(self.expiry, (timestamp + retention + self.settings["lateness_seconds"], self.serial, token))
        if event_id == 1:
            self.processes[key] = event
            parent = _key(event, "ParentProcessGuid")
            if parent:
                self.children[parent].add(key)
        else:
            self._context(event_id)[key][fingerprint] = event

    def _context(self, event_id):
        if event_id == DNS_EVENT_ID:
            return self.dns
        return self.side_events if event_id in SIDE_EVENT_IDS else self.networks

    def _evict(self, token):
        event_id, key, fingerprint = token
        event, _ = self.records.pop(token)
        if event_id == 1:
            del self.processes[key]
            self.alerts.pop(key, None)
            parent = _key(event, "ParentProcessGuid")
            if parent:
                self.children[parent].remove(key)
                if not self.children[parent]:
                    del self.children[parent]
        else:
            context = self._context(event_id)
            del context[key][fingerprint]
            if not context[key]:
                del context[key]

    def _evaluate(self, key, rule=None):
        event = self.processes[key]
        child_events = [self.processes[child] for child in self.children.get(key, ())
                        if child in self.processes]
        row = evaluate_process(event, self.processes.get(_key(event, "ParentProcessGuid")),
                               self.networks.get(key, {}).values(), child_events,
                               self.side_events.get(key, {}).values(), self.dns.get(key, {}).values(),
                               self.dns.get(_key(event, "ParentProcessGuid"), {}).values())
        findings = row["alerts"] + row.get("low_signals", [])
        if rule in (None, "M2") and not self.processes.get(_key(event, "ParentProcessGuid")):
            if any(alert["rule_id"] == "M2" for alert in findings):
                self.stats["m2_parent_field_only"] += 1
        old = self.alerts.get(key, {})
        new = {a["rule_id"]: a for a in findings if rule is None or rule == a["rule_id"]}
        for rule_id in sorted(set(new) | {r for r in old if rule is None or r == rule}):
            previous, current = old.get(rule_id), new.get(rule_id)
            if previous == current:
                continue
            if current is None and rule_id in ACCUMULATING_RULES:
                continue
            if previous and rule_id in ACCUMULATING_RULES:
                gain = LEVELS.index(current["level"]) - LEVELS.index(previous["level"])
                if gain < 0 or (gain == 0 and rule_id != "M1"):
                    continue
            if current is None:
                del old[rule_id]
            else:
                old[rule_id] = current
            yield self._change(key, row, rule_id, current)
        if old:
            self.alerts[key] = old
        else:
            self.alerts.pop(key, None)

    @staticmethod
    def _change(key, event, rule_id, alert):
        return dict(alert_id=sha256(json.dumps([*key, rule_id]).encode()).hexdigest(),
                    action="retract" if not alert else "note" if alert["level"] == "low" else "upsert",
                    Computer=event["Computer"], ProcessGuid=event["ProcessGuid"], UtcTime=event["UtcTime"],
                    rule_id=rule_id, alert=alert)

    def _attach_dns(self, key):
        """Add names to alerts that already exist; rules are not evaluated again."""
        names = dns_names(self.dns[key].values())
        for owner in [key, *sorted(self.children.get(key, set()) - {key})]:
            for rule_id, alert in sorted(self.alerts.get(owner, {}).items()):
                if ((rule_id in PARENT_ACTOR_RULES) != (owner != key)
                        or alert["evidence"].get("dns_queries") == names):
                    continue
                updated = {**alert, "evidence": {**alert["evidence"], "dns_queries": names}}
                self.alerts[owner][rule_id] = updated
                yield self._change(owner, self.processes[owner], rule_id, updated)

    def ingest(self, events):
        changes = []
        for event in events:
            event_id, key = _event_id(event), _key(event)
            time = _utc(str(event.get("UtcTime") or ""))
            if event_id not in {1, 3, DNS_EVENT_ID} | SIDE_EVENT_IDS or not key or not time:
                self.stats["invalid_or_unsupported"] += 1
                continue
            # Image loads and file writes are high volume; keep only reviewable ones.
            if event_id in SIDE_EVENT_IDS and (
                    not side_event_finding(event)
                    or (key in self.processes and not _binary_kind(self.processes[key]))):
                self.stats["side_events_ignored"] += 1
                continue
            if event_id == DNS_EVENT_ID and (
                    not dns_name(event)
                    or (key in self.processes and not _binary_kind(self.processes[key]))):
                self.stats["dns_events_ignored"] += 1
                continue
            timestamp = time.timestamp()
            if self.watermark is not None and timestamp < self.watermark - self.settings["lateness_seconds"]:
                self.stats["too_late"] += 1
                continue
            if self.watermark is not None and timestamp < self.watermark:
                self.stats["out_of_order"] += 1
            self.watermark = max(self.watermark, timestamp) if self.watermark is not None else timestamp
            self._expire()
            # A repeated query for the same name adds nothing.
            fingerprint = None if event_id == 1 else dns_name(event) if event_id == DNS_EVENT_ID else sha256(
                json.dumps(event, sort_keys=True).encode()).hexdigest()
            token = (event_id, key, fingerprint)
            if token in self.records:
                self.stats["duplicate_records"] += 1
                continue
            while len(self.records) >= self.settings["max_records"]:
                _, _, oldest = heapq.heappop(self.expiry)
                self._evict(oldest)
                self.stats["capacity_evictions"] += 1
            self._remember(token, event, timestamp)
            self.stats["accepted"] += 1
            if event_id == 1:
                changes.extend(self._evaluate(key))
                parent_key = _key(event, "ParentProcessGuid")
                if parent_key and parent_key != key and parent_key in self.processes:
                    changes.extend(self._evaluate(parent_key, "M1"))
                for child in sorted(self.children.get(key, set())):
                    if child != key:
                        changes.extend(self._evaluate(child, "M2"))
                        changes.extend(self._evaluate(child, "R11"))
            elif event_id == DNS_EVENT_ID:
                changes.extend(self._attach_dns(key))
            elif event_id in SIDE_EVENT_IDS:
                if key in self.processes:
                    for rule in SIDE_EVENT_RULES[event_id]:
                        changes.extend(self._evaluate(key, rule))
            elif key in self.processes:
                changes.extend(self._evaluate(key, "M1"))
                if "R2" not in self.alerts.get(key, {}):
                    changes.extend(self._evaluate(key, "R2"))
        return changes

    def _expire(self):
        while self.expiry and self.expiry[0][0] < self.watermark:
            _, _, token = heapq.heappop(self.expiry)
            self._evict(token)
            self.stats["expired_records"] += 1

    def snapshot(self):
        return dict(settings=self.settings, watermark=self.watermark,
                    records=[[event_id, list(key), fingerprint, event, timestamp]
                             for (event_id, key, fingerprint), (event, timestamp) in self.records.items()],
                    alerts=[[list(key), alerts] for key, alerts in self.alerts.items()], stats=dict(self.stats))

    @classmethod
    def restore(cls, snapshot):
        engine = cls(**snapshot["settings"])
        engine.watermark = snapshot["watermark"]
        engine.stats.update(snapshot["stats"])
        for event_id, key, fingerprint, event, time in snapshot["records"]:
            engine._remember((event_id, tuple(key), fingerprint), event, time)
        engine.alerts = {tuple(key): alerts for key, alerts in snapshot["alerts"]}
        return engine


def follow_demo(path):
    """Watch a newly created file for one producer's replay events."""
    engine = StreamDetector()
    alert_count = 0
    with path.open("xb"):
        pass
    print(f"[READY] Chờ luồng replay tại {path}", flush=True)
    with path.open("rb") as feed:
        while True:
            position = feed.tell()
            line = feed.readline()
            if not line.endswith(b"\n"):
                feed.seek(position)
                sleep(0.05)
                continue
            event = json.loads(line)
            if event == DEMO_END:
                break
            for change in engine.ingest([event]):
                alert = change["alert"]
                if alert:
                    evidence = alert["evidence"]
                    image = evidence.get("Image") or evidence.get("child_Image") or change["ProcessGuid"]
                    label = "LOW" if change["action"] == "note" else "ALERT"
                    print(f"[{label} {change['rule_id']}] {alert['level']} | {image} | "
                          f"{alert['match_reason']}", flush=True)
                    alert_count += change["action"] == "upsert"
                else:
                    print(f"[RETRACT {change['rule_id']}] {change['ProcessGuid']}", flush=True)
    print(f"[DONE] {alert_count} alert/upsert | {json.dumps(engine.stats)}", flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--batch-size", type=int, default=128)
    parser.add_argument("--follow", type=Path, help="Read a paced demo from a new JSONL file")
    args = parser.parse_args()
    if args.batch_size < 1:
        parser.error("--batch-size must be positive")
    if args.follow:
        try:
            follow_demo(args.follow)
        except KeyboardInterrupt:
            return
        except (OSError, ValueError) as error:
            parser.error(str(error))
        return
    engine = StreamDetector()
    batch = []
    for line in sys.stdin:
        if line.strip():
            batch.append(json.loads(line))
        if len(batch) >= args.batch_size:
            for change in engine.ingest(batch):
                print(json.dumps(change, ensure_ascii=True), flush=True)
            batch.clear()
    for change in engine.ingest(batch):
        print(json.dumps(change, ensure_ascii=True), flush=True)
    print(json.dumps(engine.stats), file=sys.stderr)


if __name__ == "__main__":
    main()
