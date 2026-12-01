"""Per-inbound TCP listeners on an enrolled node. All worker I/O is route-local."""

import fcntl
import hashlib
import os
import socket
import sqlite3
import struct
from contextlib import closing, contextmanager, nullcontext
from ipaddress import IPv4Address, IPv4Network, IPv6Address
from pathlib import Path
from threading import Lock
from typing import Annotated
from uuid import UUID

from pydantic import AfterValidator, Field, StrictBool

from haproxy_pilot import Conflict, Pilot, Rejected
from haproxy_runtime import IP, Model, Port, Revision, Route, Runtime, Target

RouteID = Annotated[int, Field(strict=True, gt=0, le=2**63 - 1)]


def ordered(interval):
    if interval[0] > interval[1]:
        raise ValueError("Invalid port interval")
    return interval


PortRanges = Annotated[
    list[Annotated[tuple[Port, Port], AfterValidator(ordered)]], Field(min_length=1)
]


class DestinationScope(Model):
    network: IPv4Network
    port_ranges: PortRanges


class RoutesPolicy(Model):
    listen_addresses: Annotated[list[IP], Field(min_length=1)]
    listen_port_ranges: PortRanges
    destinations: Annotated[list[DestinationScope], Field(min_length=1)]
    max_routes: Annotated[int, Field(strict=True, ge=1, le=1024)] = 128

    def allows_bind(self, address, port):
        return address in self.listen_addresses and any(
            lo <= port <= hi for lo, hi in self.listen_port_ranges
        )

    def allows_target(self, destination):
        ip = IPv4Address(destination.address)
        return not (ip.is_multicast or ip.is_unspecified or ip.is_reserved) and any(
            ip in scope.network
            and any(lo <= destination.port <= hi for lo, hi in scope.port_ranges)
            for scope in self.destinations
        )


class Binding(Model):
    listen_address: IP
    listen_port: Port


class ManagedCommand(Binding):
    route_id: RouteID
    operation_id: UUID
    expected_revision: Revision
    enabled: StrictBool
    destination: Target


def overlaps(address, other):
    return address == other or "0.0.0.0" in (address, other)


def bind_ip(address):
    if address in (None, "", "::", "0.0.0.0"):
        return "0.0.0.0"
    if address == "localhost":
        return "127.0.0.1"
    if address.startswith(("/", "@")):
        return None
    try:
        if ":" in address:
            mapped = IPv6Address(address).ipv4_mapped
            return str(mapped) if mapped is not None else None
        return str(IPv4Address(address))
    except ValueError:
        # A nonliteral hostname could resolve to any local IPv4 interface.
        return "0.0.0.0"


def tcp_bindings(config):
    for inbound in config.get("inbounds", ()):
        if (inbound.get("streamSettings") or {}).get("network") in (
            "kcp",
            "quic",
            "hysteria",
            "hysteria2",
        ):
            continue
        if (
            inbound.get("protocol") in ("dokodemo-door", "tunnel")
            and (inbound.get("settings") or {}).get("network") == "udp"
        ):
            continue
        address = bind_ip(inbound.get("listen"))
        if address is None:
            continue
        for item in str(inbound.get("port", "")).split(","):
            ends = item.strip().split("-")
            if len(ends) in (1, 2) and all(n.isdecimal() for n in ends):
                yield address, int(ends[0]), int(ends[-1])


def covers(bindings, endpoint):
    return any(
        lo <= endpoint.listen_port <= hi and overlaps(address, endpoint.listen_address)
        for address, lo, hi in bindings
    )


def same_binding(a, b):
    return a.listen_address == b.listen_address and a.listen_port == b.listen_port


def _local_address(address):
    with socket.socket() as sock:
        try:
            sock.bind((address, 0))
            return True
        except OSError:
            return False


def xray_listens(process, binding):
    """Match all overlapping Linux LISTEN socket inodes to the current managed Xray child."""
    if (
        process is None
        or process.poll() is not None
        or Runtime._port(binding) != "external"
    ):
        return False
    proc = Path("/proc") / str(process.pid)
    owned = set()
    try:
        for fd in (proc / "fd").iterdir():
            try:
                owned.add(os.readlink(fd))
            except FileNotFoundError:
                continue
        matches = []
        covers = False
        for table in ("tcp", "tcp6"):
            try:
                lines = (proc / "net" / table).read_text().splitlines()[1:]
            except FileNotFoundError:
                continue
            for line in lines:
                fields = line.split()
                address, port = fields[1].split(":")
                if fields[3] != "0A" or int(port, 16) != binding.listen_port:
                    continue
                packed = b"".join(
                    struct.pack("=I", int(address[i : i + 8], 16))
                    for i in range(0, len(address), 8)
                )
                if table == "tcp6":
                    v6 = IPv6Address(packed)
                    ipv4 = IPv4Address(0) if v6.is_unspecified else v6.ipv4_mapped
                    if ipv4 is None:
                        continue
                else:
                    ipv4 = IPv4Address(packed)
                if overlaps(str(ipv4), binding.listen_address):
                    covers |= ipv4.is_unspecified or str(ipv4) == binding.listen_address
                    matches.append(f"socket:[{fields[9]}]" in owned)
        return covers and all(matches) and process.poll() is None
    except (OSError, ValueError, IndexError):
        return False


def attest_inbound(core, snapshot, request):
    """Prove the queried endpoint and optional configured client on this running child."""
    if not snapshot or snapshot[0] is not core.process:
        return False
    process, inbounds, _ = snapshot
    inbound = inbounds.get(request.inbound_tag)
    if inbound is None:
        return False
    address, port, client_hashes = inbound
    if port not in (request.port, str(request.port)):
        return False
    if address == "::" or ":" in address or address == "localhost":
        address = bind_ip(address)
    if address not in (request.address, "0.0.0.0"):
        return False
    if request.client_id is not None:
        digest = hashlib.sha256(str(request.client_id).encode()).digest()
        if digest not in client_hashes:
            return False
    binding = Binding(listen_address=address, listen_port=request.port)
    return xray_listens(process, binding) and core.process is process


class ManagedRuntime(Runtime):
    def observe(self, route):
        if route.enabled:
            return super().observe(route)
        try:
            marker, listening = self._worker()
        except (OSError, RuntimeError):
            return None, "unknown"
        # While undoing a failed move, the candidate worker may still listen on the
        # new endpoint. Disable that private worker even if Xray now owns the old one.
        return marker, "up" if listening else self._port(route)

    def matches(self, route):
        if route.enabled:
            return super().matches(route)
        marker, listener = self.observe(route)
        return marker == route.marker and listener in ("down", "external")

    def _can_activate(self, route, listener):
        return super()._can_activate(route, listener) or (
            not route.enabled and listener == "external"
        )


class ManagedRoute(Pilot):
    runtime_type = ManagedRuntime
    command_type = ManagedCommand

    def __init__(self, owner, route_id, initial):
        self.owner = owner
        self.route_id = route_id
        self._initialize(owner.directory / str(route_id), initial)

    def _candidate(self, previous, command):
        return Route(
            revision=previous.revision + 1,
            enabled=command.enabled,
            target=str(self.route_id),
            destination=command.destination,
            listen_address=command.listen_address,
            listen_port=command.listen_port,
        )

    def _allowed(self, route):
        return not route.enabled or self.owner.allowed(route)

    def _check_destination(self, previous, candidate):
        if not candidate.enabled:
            if (
                not previous.enabled
                or previous.destination != candidate.destination
                or not same_binding(previous, candidate)
            ):
                raise Rejected(
                    "Disable requires the confirmed active endpoint and destination"
                )
        elif not self.owner.allowed(candidate):
            raise Rejected("Endpoint or destination is outside the node policy")
        elif previous.enabled and not same_binding(previous, candidate):
            raise Rejected("Disable the current endpoint before moving this route")
        if candidate.enabled and self.owner.xray_claims(candidate):
            raise Rejected("This endpoint belongs to the current Xray configuration")
        if candidate.enabled and self.owner.claimed_by_other(self.route_id, candidate):
            raise Rejected("Another route owns this listener")

    def _preflight(self, previous, candidate, require_backend):
        if same_binding(previous, candidate):
            return super()._preflight(previous, candidate, require_backend)
        # A disabled route can move away from a port since reassigned to Xray.
        marker, listening = self.runtime._worker()
        if listening or (marker is not None and marker != previous.marker):
            raise Rejected("The worker does not match the confirmed disabled route")
        if self.runtime._port(candidate) != "down":
            raise Rejected("Requested listener is occupied or unobservable")
        if require_backend and candidate.backend_health() != "up":
            raise Rejected("Proposed backend is unreachable")

    def snapshot(self, binding, process, admission):
        with self._locked(admission) as db:
            self._recover(db)
            route = self._current(db)
            marker, observed = self._observe_confirmed(db, route)
            if binding is None:
                binding = route
            if not same_binding(route, binding):
                observed = Runtime._port(binding)
            elif observed == "up" and (not route.enabled or marker != route.marker):
                observed = "unknown"
            if observed == "external" and xray_listens(process, binding):
                observed = "xray"
            return dict(
                route_id=self.route_id,
                revision=route.revision,
                enabled=route.enabled,
                listen_address=route.listen_address if route.revision else None,
                listen_port=route.listen_port if route.revision else None,
                listener=observed,
                backend=route.backend_health() if self._allowed(route) else "unknown",
                destination=route.destination.model_dump()
                if route.destination
                else None,
            )


class ManagedRoutes:
    def __init__(
        self, policy_path, directory, reserved=(), control_ports=(), core=None
    ):
        self.core = core
        self.policy = RoutesPolicy.model_validate_json(Path(policy_path).read_bytes())
        self.directory = Path(directory).resolve()
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = self.directory.stat()
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise ValueError(
                "Managed routes state directory must be private and owned by the node"
            )
        self.reserved = tuple(reserved)
        self.control_ports = frozenset(control_ports)
        self.controllers = {}
        self.lock = Lock()
        with self._registry() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS routes (id INTEGER PRIMARY KEY, address TEXT NOT NULL, port INTEGER NOT NULL)"
            )
            registered = db.execute("SELECT id,address,port FROM routes").fetchall()
        for route_id, address, port in registered:
            self._controller(route_id, address, port)

    @contextmanager
    def _registry(self):
        with closing(sqlite3.connect(self.directory / "registry.sqlite3")) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    def _controller(self, route_id, address=None, port=None):
        with self.lock:
            if route_id in self.controllers:
                return self.controllers[route_id]
            with self._registry() as db:
                row = db.execute(
                    "SELECT address,port FROM routes WHERE id=?", (route_id,)
                ).fetchone()
                if row is None:
                    if address is None:
                        return None
                    if (
                        db.execute("SELECT count(*) FROM routes").fetchone()[0]
                        >= self.policy.max_routes
                    ):
                        raise Rejected("Managed route limit reached")
                    db.execute(
                        "INSERT INTO routes VALUES (?,?,?)", (route_id, address, port)
                    )
                else:
                    address, port = row
            initial = Route(
                revision=0,
                enabled=False,
                target=None,
                destination=None,
                listen_address=address,
                listen_port=port,
            )
            controller = ManagedRoute(self, route_id, initial)
            self.controllers[route_id] = controller
            return controller

    def allowed_bind(self, address, port):
        return (
            port not in self.control_ports
            and self.policy.allows_bind(address, port)
            and not any(port == p and overlaps(address, a) for a, p in self.reserved)
        )

    def allowed(self, route):
        if not self.allowed_bind(
            route.listen_address, route.listen_port
        ) or not self.policy.allows_target(route.destination):
            return False
        addr, port = route.destination.address, route.destination.port
        if _local_address(addr):
            if port in self.control_ports:
                return False
            if port == route.listen_port and overlaps(route.listen_address, addr):
                return False
        return True

    def _claims(self, route_id):
        # The candidate's TCP port lock covers concurrent admission, including wildcard
        # binds. A confirmed/pending listener stays reserved even if its process died.
        with self._registry() as registry:
            ids = registry.execute(
                "SELECT id FROM routes WHERE id != ?", (route_id,)
            ).fetchall()
        for (other_id,) in ids:
            journal = self.directory / str(other_id) / "journal.sqlite3"
            if not journal.exists():
                continue
            with closing(sqlite3.connect(journal)) as db:
                has_state = db.execute(
                    "SELECT 1 FROM sqlite_master WHERE name='confirmed'"
                ).fetchone()
                if not has_state:
                    continue
                rows = db.execute(
                    "SELECT route FROM confirmed UNION ALL SELECT candidate FROM operations "
                    "WHERE phase IN ('prepared','pending','rollback')"
                )
                for (raw,) in rows:
                    route = Route.model_validate_json(raw)
                    if route.enabled:
                        yield route

    def claimed_by_other(self, route_id, candidate):
        return any(
            r.listen_port == candidate.listen_port
            and overlaps(r.listen_address, candidate.listen_address)
            for r in self._claims(route_id)
        )

    def xray_claims(self, endpoint):
        snapshot = self.core.running_inbounds if self.core else None
        return bool(
            snapshot
            and snapshot[0] is self.core.process
            and snapshot[0].poll() is None
            and covers(snapshot[2], endpoint)
        )

    @contextmanager
    def _handoff(self, mode):
        with (self.directory / "handoff.lock").open("a") as lock:
            fcntl.flock(lock, mode)
            yield

    @contextmanager
    def _port_lock(self, port):
        with (self.directory / f"port-{port}.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    @contextmanager
    def xray_transition(self, config, process):
        # Admission is shared between independent HAProxy routes and exclusive
        # only while replacing the single Xray core. A running core's declared
        # TCP endpoints remain reserved even if its bind is delayed.
        with self._handoff(fcntl.LOCK_EX):
            bindings = list(tcp_bindings(config))
            for address, port in self.reserved:
                if covers(bindings, Binding(listen_address=address, listen_port=port)):
                    raise Conflict(
                        "Xray configuration includes the reserved pilot listener"
                    )
            if any(covers(bindings, route) for route in self._claims(0)):
                raise Conflict("An active managed route owns a requested Xray listener")
            busy_ports = set()
            for table in ("tcp", "tcp6"):
                path = Path("/proc/net") / table
                if path.exists():
                    for row in path.read_text().splitlines()[1:]:
                        busy_ports.add(int(row.split()[1].split(":")[1], 16))
            for addr, lo, hi in bindings:
                if not any(overlaps(addr, a) for a in self.policy.listen_addresses):
                    continue
                candidates = (
                    {lo} if lo == hi else {p for p in busy_ports if lo <= p <= hi}
                )
                for port in candidates:
                    if not any(
                        low <= port <= high
                        for low, high in self.policy.listen_port_ranges
                    ):
                        continue
                    binding = Binding(listen_address=addr, listen_port=port)
                    state = Runtime._port(binding)
                    if state != "down" and not (
                        state == "external" and xray_listens(process, binding)
                    ):
                        raise Conflict(
                            "A requested Xray listener is occupied or unobservable"
                        )
            yield

    def status(
        self,
        route_id,
        listen_address=None,
        listen_port=None,
        *,
        process=None,
        admission=nullcontext,
    ):
        binding = None
        if listen_address is not None or listen_port is not None:
            binding = Binding(listen_address=listen_address, listen_port=listen_port)
            if not self.allowed_bind(binding.listen_address, binding.listen_port):
                raise Rejected("Requested status endpoint is outside the node policy")
        with admission():
            controller = self._controller(route_id)
        if controller:
            return controller.snapshot(binding, process, admission)
        observed = Runtime._port(binding) if binding else "down"
        if observed == "external" and xray_listens(process, binding):
            observed = "xray"
        return dict(
            route_id=route_id,
            revision=0,
            enabled=False,
            listen_address=None,
            listen_port=None,
            listener=observed,
            backend="unknown",
            destination=None,
        )

    def result(self, route_id, operation_id, admission=nullcontext):
        with admission():
            controller = self._controller(route_id)
        return controller.result(operation_id, admission) if controller else None

    def apply(self, payload, admission=nullcontext):
        command = ManagedCommand.model_validate(payload)
        with admission():
            controller = self._controller(command.route_id)
        if controller is None:
            if command.expected_revision:
                raise Conflict("Current revision is 0")
            if not command.enabled or not self.allowed(command):
                raise Rejected("New route requires an allowed listener and destination")
            with admission():
                controller = self._controller(
                    command.route_id, command.listen_address, command.listen_port
                )
        with self._handoff(fcntl.LOCK_SH), self._port_lock(command.listen_port):
            return controller.apply(payload, admission)
