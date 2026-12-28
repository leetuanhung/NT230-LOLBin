"""Read the local Windows Sysmon channel and persist detector decisions."""

from argparse import ArgumentParser
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

from .stream import StreamDetector

COLLECTOR = Path(__file__).resolve().parents[1] / "tools/watch-sysmon.ps1"
FRAME_PREFIX = "SYSMON-BATCH "


def read_batches(lines, diagnostics):
    for line in lines:
        if not line.startswith(FRAME_PREFIX):
            if line.strip():
                print(line.rstrip(), file=diagnostics, flush=True)
            continue
        try:
            batch = json.loads(line[len(FRAME_PREFIX):])
        except json.JSONDecodeError as error:
            raise ValueError(f"Invalid Sysmon collector batch: {error.msg}") from error
        if not isinstance(batch, dict) or not isinstance(batch.get("events"), list) or not {
            "bookmark", "anchor"
        } <= batch.keys():
            raise ValueError("Sysmon collector batch is missing events or bookmark fields.")
        yield batch


def initialize(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS checkpoint(
            id INTEGER PRIMARY KEY CHECK(id = 1), cursor TEXT, state TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS alerts(
            alert_id TEXT PRIMARY KEY, revision TEXT NOT NULL
        );
    """)
    saved = db.execute("SELECT cursor, state FROM checkpoint WHERE id = 1").fetchone()
    if saved:
        return json.loads(saved[0]), StreamDetector.restore(json.loads(saved[1]))
    return None, StreamDetector()


def record_batch(db, engine, batch):
    cursor = {"bookmark": batch["bookmark"], "anchor": batch["anchor"]} if batch["bookmark"] else None
    changes = engine.ingest(batch["events"])
    with db:
        for change in changes:
            db.execute("INSERT OR REPLACE INTO alerts VALUES (?, ?)",
                       (change["alert_id"], json.dumps(change)))
        db.execute("INSERT OR REPLACE INTO checkpoint VALUES (1, ?, ?)",
                   (json.dumps(cursor), json.dumps(engine.snapshot())))
    return changes


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True, help="Local SQLite checkpoint and latest alerts")
    inspection = parser.add_mutually_exclusive_group()
    inspection.add_argument("--show-alerts", action="store_true", help="Read saved active alerts and exit")
    inspection.add_argument("--status", action="store_true", help="Read collector progress and exit")
    args = parser.parse_args()
    try:
        if args.show_alerts or args.status:
            if not args.state.is_file():
                raise ValueError(f"State file does not exist: {args.state}")
            with closing(sqlite3.connect(args.state)) as db:
                if args.status:
                    cursor, engine = initialize(db)
                    print(json.dumps(dict(cursor=cursor["anchor"] if cursor else None,
                                          retained_records=len(engine.records), stats=engine.stats)))
                else:
                    for (revision,) in db.execute("SELECT revision FROM alerts ORDER BY alert_id"):
                        if json.loads(revision)["action"] == "upsert":
                            print(revision)
            return
        if os.name != "nt":
            raise ValueError("Live Sysmon collection requires Windows")
        with closing(sqlite3.connect(args.state)) as db:
            cursor, engine = initialize(db)
            env = os.environ.copy()
            env.pop("LOLBIN_SYSMON_CURSOR", None)
            if cursor:
                env["LOLBIN_SYSMON_CURSOR"] = json.dumps(cursor)
            with subprocess.Popen(
                ["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(COLLECTOR)],
                env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True,
                encoding="utf-8-sig",
            ) as reader:
                try:
                    ready = False
                    for batch in read_batches(reader.stdout, sys.stderr):
                        for change in record_batch(db, engine, batch):
                            print(json.dumps(change), flush=True)
                        if not ready:
                            print("Reading the local Sysmon channel.", file=sys.stderr, flush=True)
                            ready = True
                    if reader.wait():
                        raise ValueError("Sysmon reader stopped. See the collector error above.")
                    if not ready:
                        raise ValueError("Sysmon reader exited before sending its first batch.")
                finally:
                    if reader.poll() is None:
                        reader.terminate()
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.error(str(error))
    except KeyboardInterrupt:
        return


if __name__ == "__main__":
    main()
