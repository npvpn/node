"""Изоляция TCP-маршрутов и проверка владельца слушающего сокета Xray."""

import json
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4

import pytest
from managed_routes import ManagedRoutes
from haproxy_pilot import Conflict, Rejected
from test_haproxy_pilot import exchange, free_port, server


def command(route_id, listen, dest, revision=0, enabled=True):
    return dict(
        route_id=route_id,
        expected_revision=revision,
        operation_id=str(uuid4()),
        enabled=enabled,
        listen_address="127.0.0.1",
        listen_port=listen,
        destination=dict(
            address="127.0.0.1", port=dest, exit_node_id=9, inbound_tag="TEST"
        ),
    )


@pytest.fixture
def lab():
    if not shutil.which("haproxy"):
        pytest.skip("requires HAProxy")
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="routes-")))
        exits = [stack.enter_context(server(mark)) for mark in (b"A", b"B")]
        ports = []
        while len(ports) < 4:
            port = free_port()
            if port not in ports:
                ports.append(port)
        policy = root / "policy.json"
        policy.write_text(
            json.dumps(
                dict(
                    listen_addresses=["127.0.0.1"],
                    listen_port_ranges=[[p, p] for p in ports],
                    destinations=[
                        dict(
                            network="127.0.0.1/32", port_ranges=[[p, p] for p in exits]
                        )
                    ],
                )
            )
        )
        state = root / "routes"
        manager = ManagedRoutes(policy, state)
        try:
            yield manager, (policy, state), ports, exits
        finally:
            for pid in state.glob("*/master.pid"):
                try:
                    os.kill(int(pid.read_text().strip()), signal.SIGTERM)
                except ProcessLookupError:
                    pass


def test_independent_routes_keep_xray_and_existing_stream(lab):
    manager, files, (a, b, x, new), (first, second) = lab
    exe = shutil.which("xray")
    assert exe, "real Xray required for ownership verification"
    config = dict(
        inbounds=[
            dict(
                listen="127.0.0.1",
                port=x,
                protocol="dokodemo-door",
                settings=dict(network="tcp", address="127.0.0.1", port=first),
            )
        ],
        outbounds=[dict(protocol="freedom")],
    )
    with subprocess.Popen(
        [exe, "run", "-config", "stdin:"], stdin=subprocess.PIPE, text=True
    ) as xray:
        try:
            xray.stdin.write(json.dumps(config))
            xray.stdin.close()
            for _ in range(60):
                if (
                    manager.status(10, "127.0.0.1", x, process=xray)["listener"]
                    == "xray"
                ):
                    break
                time.sleep(0.05)
            assert (
                manager.status(10, "127.0.0.1", x, process=xray)["listener"] == "xray"
            )
            with socket.create_connection(("127.0.0.1", x), timeout=1) as neighbor:
                op = command(11, a, first)
                assert manager.apply(op)["outcome"] == "applied"
                assert manager.apply(command(12, b, second))["outcome"] == "applied"
                with socket.create_connection(("127.0.0.1", b), timeout=1) as untouched:
                    assert (
                        manager.apply(command(11, a, second, 1))["outcome"] == "applied"
                    )
                    with socket.create_connection(
                        ("127.0.0.1", a), timeout=1
                    ) as changed:
                        exchange(changed, b"B")
                    assert (
                        manager.apply(command(11, a, second, 2, False))["outcome"]
                        == "applied"
                    )
                    assert (
                        manager.apply(command(11, new, first, 3))["outcome"]
                        == "applied"
                    )
                    assert manager.apply(command(13, x, first))["outcome"] == "rejected"
                    exchange(untouched, b"B")
                    exchange(neighbor, b"A")
                    with socket.create_connection(
                        ("127.0.0.1", new), timeout=1
                    ) as moved:
                        exchange(moved, b"A")
                manager = ManagedRoutes(*files)
                assert manager.apply(op)["revision"] == 1
                assert manager.status(11)["revision"] == 4
                assert manager.status(12)["revision"] == 1
                assert manager.status(13, "127.0.0.1", x)["listener"] == "external"
                with pytest.raises(Conflict):
                    manager.apply(command(11, new, first))
        finally:
            xray.terminate()


def test_denied_target_and_binding(lab):
    manager, _, (a, b, _, _), (target, _) = lab
    for cmd in (command(1, a, 1), command(1, 1, target)):
        with pytest.raises(Rejected):
            manager.apply(cmd)
    assert manager.status(1)["revision"] == 0
    assert manager.apply(command(2, a, target))["outcome"] == "applied"
    assert manager.apply(command(2, b, target, 1))["outcome"] == "rejected"
    assert manager.apply(command(3, a, target))["outcome"] == "rejected"
    assert manager.status(2)["listener"] == "up"


def test_failed_move_restores_disabled_worker_when_xray_owns_old_port(lab, monkeypatch):
    from managed_routes import ManagedRuntime

    manager, _, (old, new, _, _), (target, _) = lab
    assert manager.apply(command(1, old, target))["outcome"] == "applied"
    assert manager.apply(command(1, old, target, 1, False))["outcome"] == "applied"
    activate = ManagedRuntime.activate

    def interrupt(runtime, route):
        activate(runtime, route)
        if route.revision == 3:
            raise RuntimeError("Simulated failure after reload")

    monkeypatch.setattr(ManagedRuntime, "activate", interrupt)
    with socket.create_server(("127.0.0.1", old)) as xray:
        assert manager.apply(command(1, new, target, 2))["outcome"] == "rejected"
        assert manager.status(1)["revision"] == 2
        assert manager.status(1)["listener"] == "external"
        with socket.create_connection(("127.0.0.1", old), timeout=1):
            xray.accept()[0].close()
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", new), timeout=1)


def test_rest_capability_admission_and_exit_socket(lab, monkeypatch):
    import xray

    monkeypatch.setattr(xray.XRayCore, "get_version", lambda self: "test")
    import rest_service
    from fastapi.testclient import TestClient

    manager, _, (port, _, _, _), (target, _) = lab
    service = rest_service.service
    active = uuid4()
    monkeypatch.setattr(service, "session_id", active)
    monkeypatch.setattr(service, "managed_routes", manager)
    client = TestClient(rest_service.app)
    assert client.post("/").json()["capabilities"]["managed_routes"] == 2
    body = dict(session_id=str(active), route_id=1)
    assert (
        client.post("/managed-routes/status", json=body).json()["listen_port"] is None
    )
    assert (
        client.post(
            "/managed-routes/status", json=dict(body, listen_port=1)
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/managed-routes/status", json=dict(body, session_id=str(uuid4()))
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/managed-routes/result", json=dict(body, operation_id=str(uuid4()))
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/managed-routes/apply",
            json=dict(
                body,
                **{
                    k: v for k, v in command(1, port, target).items() if k != "route_id"
                },
            ),
        ).json()["outcome"]
        == "applied"
    )
    query = dict(
        session_id=str(active), address="127.0.0.1", port=port, inbound_tag="TEST"
    )
    assert client.post("/managed-routes/xray-listener", json=query).json() == {
        "listening": False
    }


def test_xray_attestation_uses_exact_live_child_tag_and_configured_uuid(lab):
    from types import SimpleNamespace
    from managed_routes import attest_inbound
    from xray import XRayCore

    _, _, (port, _, _, _), _ = lab
    uid = uuid4()
    core = XRayCore(executable_path=shutil.which("xray"))
    core.capture_inbounds = True

    class Config(dict):
        def to_json(self):
            return json.dumps(self)

    effective = Config(
        inbounds=[
            dict(
                listen="0.0.0.0",
                port=port,
                protocol="vless",
                tag="exit",
                settings=dict(decryption="none", clients=[dict(id=str(uid))]),
            )
        ],
        outbounds=[dict(protocol="freedom")],
    )
    query = SimpleNamespace(
        address="127.0.0.1", port=port, inbound_tag="exit", client_id=uid
    )
    core.start(effective)
    try:
        snapshot = core.running_inbounds
        for _ in range(60):
            if attest_inbound(core, snapshot, query):
                break
            time.sleep(0.05)
        assert attest_inbound(core, snapshot, query)
        query.client_id = uuid4()
        assert not attest_inbound(core, snapshot, query)
        query.client_id = None
        query.inbound_tag = "absent"
        assert not attest_inbound(core, snapshot, query)
    finally:
        core.stop()
    query.inbound_tag = "exit"
    assert not attest_inbound(core, snapshot, query)


def test_xray_restart_conflict_is_rejected_before_stopping_other_inbounds(
    lab, monkeypatch
):
    import xray

    monkeypatch.setattr(xray.XRayCore, "get_version", lambda self: "test")
    import rest_service
    from fastapi.testclient import TestClient

    manager, _, (port, _, _, _), (target, _) = lab
    service = rest_service.service
    active = uuid4()
    monkeypatch.setattr(service, "session_id", active)
    monkeypatch.setattr(service, "managed_routes", manager)
    monkeypatch.setattr(
        service.core,
        "restart",
        lambda cfg: pytest.fail("Xray restart should not start"),
    )
    assert manager.apply(command(1, port, target))["outcome"] == "applied"
    cfg = dict(
        inbounds=[
            dict(tag="wanted", listen="127.0.0.1", port=port, protocol="dokodemo-door")
        ]
    )
    response = TestClient(rest_service.app).post(
        "/restart", json=dict(session_id=str(active), config=json.dumps(cfg))
    )
    assert response.status_code == 409
    with socket.create_connection(("127.0.0.1", port), timeout=1) as stream:
        exchange(stream, b"A")


def test_xray_v6only_listener_does_not_attest_ipv4(lab):
    from managed_routes import Binding, xray_listens
    from types import SimpleNamespace

    _, _, (port, _, _, _), _ = lab
    with socket.socket(socket.AF_INET6) as sock:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.bind(("::", port))
        sock.listen()
        process = SimpleNamespace(pid=os.getpid(), poll=lambda: None)
        assert not xray_listens(
            process, Binding(listen_address="127.0.0.1", listen_port=port)
        )


def test_xray_pending_mapped_bind_reserves_port_across_handoff(lab):
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from types import SimpleNamespace
    from managed_routes import tcp_bindings

    manager, _, (port, _, _, _), (target, _) = lab
    started = threading.Event()
    release = threading.Event()
    child = SimpleNamespace(pid=os.getpid(), poll=lambda: None)
    manager.core = SimpleNamespace(process=child, running_inbounds=None)
    config = dict(
        inbounds=[dict(listen="::ffff:127.0.0.1", port=port, protocol="vless")]
    )

    def xray_start():
        with manager.xray_transition(config, None):
            started.set()
            assert release.wait(5)
            manager.core.running_inbounds = (child, {}, tuple(tcp_bindings(config)))

    with ThreadPoolExecutor(max_workers=2) as pool:
        restart = pool.submit(xray_start)
        assert started.wait(5)
        future = pool.submit(manager.apply, command(1, port, target))
        release.set()
        restart.result()
        assert future.result()["outcome"] == "rejected"
    manager.core.running_inbounds = None
    assert manager.apply(command(1, port, target))["outcome"] == "applied"
    with pytest.raises(Conflict), manager.xray_transition(config, None):
        pytest.fail("A mapped IPv6 declaration overlaps the IPv4 HAProxy worker")


def test_superseded_session_cannot_restart_xray_after_handoff_wait(lab, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from contextlib import contextmanager
    import threading
    import xray

    monkeypatch.setattr(xray.XRayCore, "get_version", lambda self: "test")
    import rest_service
    from fastapi.testclient import TestClient

    manager, _, _, _ = lab
    service = rest_service.service
    active = uuid4()
    monkeypatch.setattr(service, "session_id", active)
    monkeypatch.setattr(service, "managed_routes", manager)
    entered, release = threading.Event(), threading.Event()

    @contextmanager
    def waiting(config, process):
        entered.set()
        assert release.wait(5)
        yield

    monkeypatch.setattr(manager, "xray_transition", waiting)
    monkeypatch.setattr(
        service.core, "restart", lambda config: pytest.fail("Stale restart")
    )
    client = TestClient(rest_service.app)
    with ThreadPoolExecutor() as pool:
        future = pool.submit(
            client.post, "/restart", json=dict(session_id=str(active), config="{}")
        )
        assert entered.wait(5)
        assert client.post("/connect").status_code == 200
        release.set()
        assert future.result().status_code == 403
