"""Private queue for the authenticated node control session."""

import json
import os
import re
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime
from pathlib import Path
from threading import RLock
from uuid import uuid4

from logger import logger
from torrent_access import ROUTE_START

BURST_SECONDS = 10

LINE = re.compile(
    r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d{1,6})?) from \S+ accepted \S+ "
    + ROUTE_START
    + r"(TORRENT|BOTNET)\](?: email: (\S+))?$"
)


class EventQueue:
    def __init__(self, path):
        self.sync_token = str(uuid4())
        self.path = Path(path)
        self.lock = RLock()
        self.generation = None
        self.log = None
        self.disabled = False
        self.paused = False
        self.registry = None
        self.stream = None
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.transaction() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS events(id TEXT UNIQUE, payload TEXT)"
            )
            # Keep events compatible with older images using INSERT INTO events VALUES(?,?).
            db.execute(
                "CREATE TABLE IF NOT EXISTS open_bursts(key TEXT PRIMARY KEY, event_id TEXT UNIQUE)"
            )
            # Another process/version may have delivered the saved rows before restart.
            db.execute("DELETE FROM open_bursts")
            db.execute(
                "CREATE TABLE IF NOT EXISTS cursor(id INTEGER PRIMARY KEY, generation TEXT, inode INTEGER, pos INTEGER)"
            )

    @contextmanager
    def transaction(self):
        with self.lock, closing(sqlite3.connect(self.path)) as db, db:
            yield db

    def follow(self, path, generation):
        with self.transaction() as db:
            self.generation = generation
            self.disabled = path == "none"
            if self.stream:
                self.stream.close()
                self.stream = None
            self.log = (
                Path(path) if path and path not in ("/dev/stdout", "none") else None
            )
            if self.log:
                try:
                    self.stream = self.log.open("rb")
                except OSError:
                    # Report the failure on polling and retry without restarting Xray.
                    return
                stat = os.fstat(self.stream.fileno())
                row = db.execute("SELECT generation FROM cursor").fetchone()
                if row != (generation,):
                    self.save(db, stat.st_ino, stat.st_size)

    def set_collecting(self, enabled):
        with self.lock:
            if enabled == (not self.paused):
                return
            if enabled:
                self.follow(
                    self.log or ("none" if self.disabled else "/dev/stdout"),
                    self.generation,
                )
            else:
                # A future process may reuse the same topology generation.
                # Start it at EOF, preserving any batches still awaiting ACK.
                with self.transaction() as db:
                    db.execute("DELETE FROM cursor")
                    db.execute("DELETE FROM open_bursts")
            self.paused = not enabled

    def save(self, db, inode, offset):
        db.execute(
            "REPLACE INTO cursor VALUES(1,?,?,?)", (self.generation, inode, offset)
        )

    def _collect(self, db, pending, match):
        stamp, tag, reason, email = match.groups()
        observed = datetime.fromisoformat(stamp.replace("/", "-")).timestamp()
        key = json.dumps([self.generation, tag, reason, email])
        if key not in pending:
            row = db.execute(
                "SELECT payload FROM open_bursts JOIN events ON events.id=open_bursts.event_id WHERE key=?",
                (key,),
            ).fetchone()
            if row:
                pending[key] = json.loads(row[0])
        event = pending.get(key)
        if event:
            if event["last_at"] <= observed < event["observed_at"] + BURST_SECONDS:
                event["last_at"] = observed
                event["detections"] += 1
                return
            self._flush(db, event)
        pending[key] = dict(
            event_id=str(uuid4()),
            generation=self.generation,
            observed_at=observed,
            last_at=observed,
            detections=1,
            inbound_tag=tag,
            outbound_tag=reason,
            email=email,
        )

        # Reserve FIFO position immediately, including when another key rolls over.
        event = pending[key]
        db.execute(
            "INSERT INTO events(id,payload) VALUES(?,?)",
            (event["event_id"], json.dumps(event)),
        )
        db.execute("REPLACE INTO open_bursts VALUES(?,?)", (key, event["event_id"]))

    @staticmethod
    def _flush(db, event):
        if event["detections"] > 1:
            db.execute(
                "UPDATE events SET payload=? WHERE id=?",
                (json.dumps(event), event["event_id"]),
            )

    def stdout(self, line):
        if self.disabled or self.paused or self.log or not self.generation:
            return
        if self.registry and self.registry.ready:
            self.registry.observe(line)
        match = LINE.search(line)
        if match:
            with self.transaction() as db:
                if self.paused:
                    return
                pending = {}
                self._collect(db, pending, match)
                for event in pending.values():
                    self._flush(db, event)

    def _drain(self, db, stream, rotated):
        stat = os.fstat(stream.fileno())
        row = db.execute("SELECT inode,pos FROM cursor").fetchone()
        start = (
            row[1] if row and row[0] == stat.st_ino and row[1] <= stat.st_size else 0
        )
        pending = {}
        stream.seek(start)
        while stream.tell() - start < 33554432:
            line = stream.readline()
            if not line.endswith(b"\n"):
                if not rotated:
                    stream.seek(-len(line), 1)
                break
            if self.registry and self.registry.ready:
                self.registry.observe(line.decode(errors="replace").strip())
            if b"TORRENT]" in line or b"BOTNET]" in line:
                match = LINE.search(line.decode(errors="replace").strip())
                if match:
                    self._collect(db, pending, match)
        for event in pending.values():
            self._flush(db, event)
        if not row or row != (stat.st_ino, stream.tell()):
            self.save(db, stat.st_ino, stream.tell())
        return stream.tell() >= stat.st_size

    def read(self):
        return self.source_status() == "ready"

    def source_status(self):
        with self.lock:
            if self.paused:
                return "paused"
            if self.disabled:
                return "disabled"
            if not self.log:
                return "ready"
            try:
                return "ready" if self._read_file() else "lagging"
            except FileNotFoundError:
                return "missing"
            except OSError:
                return "error"

    def _read_file(self):
        with self.lock:
            if (
                self.stream
                and os.fstat(self.stream.fileno()).st_ino != self.log.stat().st_ino
            ):
                with self.transaction() as db:
                    if not self._drain(db, self.stream, True):
                        return
                self.stream.close()
                self.stream = None
            if not self.stream:
                self.stream = self.log.open("rb")
            with self.transaction() as db:
                return self._drain(db, self.stream, False)

    def batch(self, limit=100):
        return self.delivery(limit)[0]

    def delivery(self, limit=100):
        with self.transaction() as db:
            rows = [
                json.loads(row[0])
                for row in db.execute(
                    "SELECT payload FROM events ORDER BY rowid LIMIT ?", (limit + 1,)
                )
            ]

            # Once offered, a UUID and its payload are immutable even if ACK is lost.
            batch = rows[:limit]
            if batch:
                db.executemany(
                    "DELETE FROM open_bursts WHERE event_id=?",
                    ((e["event_id"],) for e in batch),
                )
            return batch, len(rows) > limit

    def ack(self, ids):
        removed = []
        with self.transaction() as db:
            for event_id in ids:
                if db.execute(
                    "DELETE FROM events WHERE id=?", (str(event_id),)
                ).rowcount:
                    db.execute(
                        "DELETE FROM open_bursts WHERE event_id=?", (str(event_id),)
                    )
                    removed.append(event_id)
        for event_id in removed:
            logger.debug("Torrent acknowledged event=%s", event_id)


def hot_state(config):
    """Keep the live policy and service identifiers, never client UUIDs or TLS keys."""
    return {
        "instance": str(uuid4()),
        "routing": config["routing"],
        "outbounds": sorted(
            o["tag"]
            for o in config.get("outbounds", [])
            if o.get("tag", "").startswith("CASCADE_OUT_p_")
        ),
        "clients": sorted(
            [ib["tag"], c["email"]]
            for ib in config["inbounds"]
            for c in (ib.get("settings") or {}).get("clients", [])
            if (c.get("email") or "").startswith("cascade-")
        ),
        "flows": {
            ib["tag"]: ""
            if (ib.get("streamSettings") or {}).get("network") in ("xhttp", "splithttp")
            else "xtls-rprx-vision"
            for ib in config["inbounds"]
            if ib.get("protocol") == "vless" and ib.get("tag")
        },
    }


def patch_hot(state, patch):
    """Apply ordered list splices without mutating a published snapshot."""
    result = {**state, "routing": dict(state["routing"])}
    for key, change in patch.items():
        if key not in ("clients", "outbounds", "rules", "balancers"):
            raise ValueError("Unknown field")
        parent = result["routing"] if key in ("rules", "balancers") else result
        old = parent.get(key, [])
        if not isinstance(change, list) or len(change) != 3:
            raise ValueError("Invalid splice")
        start, stop, items = change
        if (type(start) is not int or type(stop) is not int
                or not 0 <= start <= stop <= len(old) or not isinstance(items, list)):
            raise ValueError("Invalid range")
        if key == "clients":
            if not all(isinstance(pair, list) and len(pair) == 2 and
                       all(isinstance(v, str) for v in pair) and pair[1].startswith("cascade-") for pair in items):
                raise ValueError("Invalid client")
        elif key == "outbounds":
            if not all(isinstance(tag, str) and tag.startswith("CASCADE_OUT_p_") for tag in items):
                raise ValueError("Invalid outbound")
        elif not all(isinstance(item, dict) for item in items):
            raise ValueError("Invalid routing")
        parent[key] = old[:start] + items + old[stop:]
    return result
