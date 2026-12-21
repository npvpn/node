import os
import socket
import struct
import time
from datetime import datetime
from types import SimpleNamespace

import pytest

from torrent_sockets import Registry, established

CONFIG = {
    "inbounds": [
        {
            "tag": tag,
            "protocol": "vless",
            "port": port,
            "streamSettings": {"network": "xhttp"},
        }
        for tag, port in (("nl", 443), ("de", 8443))
    ]
}


def line(port, tag="nl", email="1.alice"):
    return f"{datetime.now():%Y/%m/%d %H:%M:%S.%f} from tcp:127.0.0.1:{port} accepted udp:example.org:53 [{tag} -> BLOCK] email: {email}"


def test_shared_and_reused_port():
    reg = Registry(CONFIG)
    reg.observe(line(1234))
    reg.observe(line(1234, email="2.bob"))
    reg.observe(line(1234))
    assert reg.owners[(443, "127.0.0.1", 1234)] is None
    reg.forget((443, "127.0.0.1", 1234))
    reg.observe(line(1234))
    assert (443, "127.0.0.1", 1234) not in reg.owners
    assert (
        reg.conflicts[(443, "127.0.0.1", 1234)][("nl", "1.alice")] == "recently_reused"
    )


@pytest.mark.skipif(
    os.getenv("ISOLATED_TCP_TEST") != "1",
    reason="requires isolated Linux network namespace",
)
def test_only_confirmed_sockets():
    reg = Registry(CONFIG)
    proc = SimpleNamespace(pid=os.getpid(), poll=lambda: None)
    reg.start(proc)
    clients = []
    servers = []
    for tag, port in (("nl", 443), ("de", 8443)):
        with socket.socket(socket.AF_INET6) as listener:
            listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            listener.bind(("::", port))
            listener.listen()
            for user in ("1.alice", "1.alice", "2.bob"):
                client = socket.create_connection(("127.0.0.1", port))
                clients.append(client)
                servers.append(listener.accept()[0])
                reg.observe(line(client.getsockname()[1], tag, user))
    reg.pin()
    assert reg.disconnect(proc, "nl", "1.alice", time.time() + 10) == dict(
        closed=2, remaining=0, partial=False
    )
    assert {s.key[2] for s in established()} & {
        c.getsockname()[1] for c in clients
    } == {c.getsockname()[1] for c in clients[2:]}
    key = (443, "127.0.0.1", clients[2].getsockname()[1])
    clients[2].setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    clients[2].close()
    servers[2].close()
    for _ in range(50):
        if key in reg.recent:
            break
        time.sleep(0.02)
    assert reg.ready and key in reg.recent and key not in reg.owners
    for c in servers + clients:
        c.close()
    reg.stop()


@pytest.mark.parametrize(
    "replacement", ["cookie", "inode", "foreign", "ambiguous", "expired"]
)
def test_never_destroy_unconfirmed_transport(monkeypatch, replacement):
    import torrent_sockets as tcp

    reg = Registry(CONFIG)
    reg.ready = True
    reg.observe(line(1234))
    assert (443, "127.0.0.1", 1234) in reg.owners
    raw = (
        struct.pack("!HH", 443, 1234)
        + bytes(16)
        + socket.inet_aton("127.0.0.1")
        + bytes(16)
    )
    old = tcp.Transport(socket.AF_INET, raw + bytes([1]) * 8, 44)
    current = [old]
    monkeypatch.setattr(tcp, "established", lambda: current)
    monkeypatch.setattr(
        tcp, "owned", lambda proc: {44, 45} if replacement != "foreign" else set()
    )
    monkeypatch.setattr(tcp, "exchange", lambda *a: pytest.fail("unexpected destroy"))
    reg.pin()
    if replacement == "cookie":
        current[0] = old._replace(identity=raw + bytes([2]) * 8)
    if replacement == "inode":
        current[0] = old._replace(inode=45)
    if replacement == "ambiguous":
        current.append(old)
    reg.pin()
    proc = SimpleNamespace(poll=lambda: None)
    if replacement == "expired":
        with pytest.raises(TimeoutError):
            reg.disconnect(proc, "nl", "1.alice", 0)
    else:
        assert reg.disconnect(proc, "nl", "1.alice", time.time() + 1)["partial"]


def test_closed_before_pin_is_not_partial(monkeypatch):
    import torrent_sockets as tcp

    reg = Registry(CONFIG)
    reg.ready = True
    reg.observe(line(1234))
    monkeypatch.setattr(tcp, "established", lambda: [])
    monkeypatch.setattr(tcp, "owned", lambda proc: set())
    reg.pin()
    assert reg.disconnect(None, "nl", "1.alice", time.time() + 1) == dict(
        closed=0, remaining=0, partial=False
    )
    assert (443, "127.0.0.1", 1234) not in reg.owners


def test_conflict_lasts_until_socket_closes_and_cannot_be_rebound(monkeypatch):
    import torrent_sockets as tcp

    reg = Registry(CONFIG)
    reg.ready = True
    key = (443, "127.0.0.1", 1234)
    reg.observe(line(1234))
    reg.observe(line(1234, email="2.bob"))
    monkeypatch.setattr(tcp, "owned", lambda proc: set())
    monkeypatch.setattr(tcp, "established", lambda: [SimpleNamespace(key=key)])
    monkeypatch.setattr(tcp, "exchange", lambda *a: pytest.fail("shared socket"))

    def check(user):
        return reg.disconnect(None, "nl", user, time.time() + 1)

    assert check("1.alice")["reasons"] == ["owner_conflict"]
    later = time.monotonic() + tcp.WINDOW + 1
    monkeypatch.setattr(time, "monotonic", lambda: later)
    reg.observe(line(1234))
    assert reg.owners[key] is None
    assert check("2.bob")["partial"]
    assert not check("3.carl")["partial"]
    reg.forget(key)
    assert not check("1.alice")["partial"]
    assert not check("2.bob")["partial"]


def test_bad_address_is_scoped_and_expires(monkeypatch):
    import torrent_sockets as tcp

    reg = Registry(CONFIG)
    reg.ready = True
    monkeypatch.setattr(tcp, "owned", lambda proc: set())
    reg.observe(line(1234).replace("127.0.0.1", "999.0.0.1"))
    reg.observe(line(1235).split(" email:")[0].replace("127.0.0.1", "999.0.0.1"))
    assert not reg.disconnect(None, "de", "1.alice", time.time() + 1)["partial"]
    assert reg.disconnect(None, "nl", "1.alice", time.time() + 1)["reasons"] == [
        "invalid_record"
    ]
    later = time.monotonic() + tcp.WINDOW + 1
    monkeypatch.setattr(time, "monotonic", lambda: later)
    assert not reg.disconnect(None, "nl", "1.alice", time.time() + 1)["partial"]
