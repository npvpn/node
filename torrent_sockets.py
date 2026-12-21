"""Close only attributable Xray TCP transports. Never accept addresses from the panel."""

import errno
import ipaddress
import logging
import os
import re
import select
import socket
import struct
import threading
import time
from collections import Counter, OrderedDict, defaultdict
from datetime import datetime
from typing import NamedTuple

from torrent_access import ROUTE_START, TAG

LOG = logging.getLogger(__name__)
ACCESS = re.compile(
    r"^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d(?:\.\d{1,6})?) from (?:tcp:)?(\[?[\da-fA-F.:]+\]?):(\d+) accepted \S+ "
    + ROUTE_START
    + TAG
    + r"\](?: email: (\S+))?$"
)
LIMIT = 100000
WINDOW = 60
DIAG, DESTROY = 20, 21


def address(raw):
    ip = ipaddress.ip_address(raw)
    return str(getattr(ip, "ipv4_mapped", None) or ip)


class Transport(NamedTuple):
    family: int
    identity: bytes
    inode: int

    @property
    def key(self):
        local, peer = struct.unpack_from("!HH", self.identity)
        return (
            local,
            address(self.identity[20 : 24 if self.family == socket.AF_INET else 36]),
            peer,
        )


def decode(body):
    if len(body) < 72:
        raise OSError("short inet_diag_msg")
    return Transport(body[0], body[4:52], struct.unpack_from("=I", body, 68)[0])


def messages(sock):
    data, _, flags, sender = sock.recvmsg(262144)
    if sender[0] or flags & socket.MSG_TRUNC:
        raise OSError("invalid netlink source or truncated reply")
    while data:
        length, kind, flags, seq, _ = struct.unpack_from("=IHHII", data)
        if length < 16 or length > len(data) or flags & 16:
            raise OSError("incomplete netlink reply")
        yield kind, seq, data[16:length]
        data = data[(length + 3) & ~3 :]


def diag_socket():
    return socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 4)


def exchange(family, identity=None):
    # inet_diag_req_v2: TCP_ESTABLISHED, followed by the exact kernel sockid (including cookie).
    request = struct.pack("=BBBBI", family, socket.IPPROTO_TCP, 0, 0, 2) + (
        identity or bytes(48)
    )
    kind, flags = (DESTROY, 5) if identity else (DIAG, 0x301)
    with diag_socket() as sock:
        end = time.monotonic() + 2
        sock.sendto(
            struct.pack("=IHHII", 16 + len(request), kind, flags, 1, 0) + request,
            (0, 0),
        )
        while True:
            left = end - time.monotonic()
            if left <= 0:
                raise TimeoutError("socket diagnostic timeout")
            sock.settimeout(left)
            for msg, seq, body in messages(sock):
                if seq != 1:
                    raise OSError("unexpected netlink sequence")
                if msg in (2, 3):
                    code = -struct.unpack_from("=i", body)[0]
                    if code:
                        raise OSError(code, os.strerror(code))
                    if msg != (2 if identity else 3):
                        raise OSError("unexpected netlink ack")
                    return
                if msg != DIAG or identity:
                    raise OSError("unexpected netlink message")
                yield decode(body)


def established():
    for family in (socket.AF_INET, socket.AF_INET6):
        yield from exchange(family)


def owned(proc):
    inodes = set()
    with os.scandir(f"/proc/{proc.pid}/fd") as files:
        for fd in files:
            try:
                link = os.readlink(fd.path)
            except FileNotFoundError:
                continue
            if link.startswith("socket:["):
                inodes.add(int(link[8:-1]))
    if proc.poll() is not None:
        raise OSError("Xray stopped")
    return inodes


def bindings(config):
    ports = Counter(str(i.get("port")) for i in config["inbounds"])
    for inbound in config["inbounds"]:
        stream = inbound.get("streamSettings") or {}
        port = str(inbound.get("port"))
        if (
            not port.isdecimal()
            or ports[port] != 1
            or inbound.get("protocol") != "vless"
        ):
            continue
        if stream.get("network", "tcp") not in ("tcp", "raw", "xhttp", "splithttp"):
            continue
        if any(
            (stream.get(k) or {}).get("acceptProxyProtocol")
            for k in ("sockopt", "tcpSettings", "rawSettings")
        ):
            continue
        if inbound.get("tag"):
            yield inbound["tag"], int(port)


class Registry:
    def __init__(self, config):
        self.ports = dict(bindings(config))
        self.owners = {}
        self.pinned = {}
        self.uncertain = set()
        self.monitor = None
        self.recent = OrderedDict()
        self.lock = threading.RLock()
        self.done = threading.Event()
        self.since = datetime.now().timestamp()
        self.degraded = False
        self.ready = False

    def start(self, proc):
        if not hasattr(socket, "AF_NETLINK"):
            return
        try:
            sock = diag_socket()
            # SKNLGRP_INET_TCP_DESTROY and SKNLGRP_INET6_TCP_DESTROY.
            sock.bind((0, 5))
            sock.setblocking(False)
            self.monitor = sock
        except OSError:
            LOG.warning("TCP close monitoring unavailable", exc_info=True)
            return
        self.ready = True
        threading.Thread(target=self._watch, args=(proc, sock), daemon=True).start()

    def stop(self):
        self.done.set()
        self.ready = False

    def _watch(self, proc, sock):
        try:
            with sock:
                while not self.done.is_set() and proc.poll() is None:
                    if select.select([sock], [], [], 0.5)[0]:
                        with self.lock:
                            self._drain()
        except Exception:
            LOG.exception("TCP ownership tracking stopped")
        finally:
            self.stop()

    def _drain(self):
        # Serialize reading and invalidation so the worker cannot hold an unread
        # notification while an RPC validates a reused tuple.
        if self.monitor is None:
            return
        try:
            for _ in range(4096):
                for msg, _, body in messages(self.monitor):
                    if msg != DIAG:
                        raise OSError("lost socket notification")
                    key = decode(body).key
                    if key[0] in self.ports.values():
                        self.forget(key)
            raise OSError("socket notification backlog")
        except BlockingIOError:
            return
        except Exception:
            self.stop()
            raise

    def _mark(self, owner):
        if len(self.uncertain) >= LIMIT:
            self.stop()
        elif owner:
            self.uncertain.add(owner)

    def pin(self):
        """Bind each batch once. Never substitute a later occupant of this tuple."""
        with self.lock:
            pending = {
                key: value
                for key, value in self.owners.items()
                if value and key not in self.pinned
            }
        if not pending or not self.ready:
            return
        matches = defaultdict(list)
        for item in established():
            if item.key in pending:
                matches[item.key].append(item)
        with self.lock:
            self._drain()
            for key, value in pending.items():
                if self.owners.get(key) != value:
                    continue
                items = matches[key]
                if len(items) != 1:
                    self._mark(value)
                    self.owners[key] = None
                else:
                    self.pinned.setdefault(key, items[0])

    def forget(self, key):
        with self.lock:
            self.owners.pop(key, None)
            self.pinned.pop(key, None)
            self.recent[key] = time.time()
            self.recent.move_to_end(key)
            while (
                self.recent and next(iter(self.recent.values())) < time.time() - WINDOW
            ):
                self.recent.popitem(last=False)
            if len(self.recent) > LIMIT:
                self.since = datetime.now().timestamp()
                self.recent.clear()
                self.degraded = True

    def observe(self, line):
        match = ACCESS.fullmatch(line)
        if not match:
            return
        stamp, peer, port, tag, email = match.groups()
        if tag not in self.ports:
            return
        try:
            key = self.ports[tag], address(peer.strip("[]")), int(port)
            observed = datetime.fromisoformat(stamp.replace("/", "-")).timestamp()
        except ValueError:
            self.degraded = True
            return
        with self.lock:
            now = time.time()
            owner = (tag, email) if email else None
            if observed < self.since:
                return
            if key in self.recent:
                if observed > self.recent[key]:
                    self._mark(owner)
                return
            if not now - WINDOW <= observed <= now + 1:
                self._mark(owner)
                return
            if len(self.owners) >= LIMIT and key not in self.owners:
                self.stop()
                return
            previous = self.owners.setdefault(key, owner)
            if previous != owner:
                self._mark(previous)
                self._mark(owner)
                self.owners[key] = None

    def disconnect(self, proc, tag, email, deadline):
        if (
            not self.ready
            or tag not in self.ports
            or not re.fullmatch(r"[1-9]\d*\.[^\s]+", email)
        ):
            return dict(closed=0, remaining=0, partial=True)
        owner = tag, email
        with self.lock:
            keys = {key for key, value in self.owners.items() if value == owner}
            pinned = {key: self.pinned.get(key) for key in keys}
        candidates = defaultdict(list)
        if keys:
            for item in established():
                if item.key in keys:
                    candidates[item.key].append(item)
        inodes = owned(proc)
        closed = 0
        partial = False
        for key, items in candidates.items():
            item = items[0]
            if pinned[key] is None:
                # A new request between probe and removal. Recheck on the next pass.
                continue
            if (
                len(items) != 1
                or pinned[key] != item
                or item.inode not in inodes
                or item.identity[40:] in (bytes(8), b"\xff" * 8)
            ):
                partial = True
                continue
            with self.lock:
                self._drain()
                if (
                    not self.ready
                    or self.owners.get(key) != owner
                    or self.pinned.get(key) != item
                ):
                    partial = True
                    continue
                if time.time() >= deadline or proc.poll() is not None:
                    raise TimeoutError("stale disconnect")
                try:
                    list(exchange(item.family, item.identity))
                except OSError as exc:
                    if exc.errno not in (errno.ENOENT, errno.ESTALE):
                        raise
                else:
                    closed += 1
                self.forget(key)
        remaining = sum(item.key in keys for item in established()) if candidates else 0
        return dict(
            closed=closed,
            remaining=remaining,
            partial=partial
            or self.degraded
            or owner in self.uncertain
            or not self.ready,
        )
