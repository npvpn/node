from torrent_events import EventQueue


def test_exact_tag_restart_rotation_and_ack(tmp_path):
    log = tmp_path / "access"
    log.touch()
    queue = EventQueue(tmp_path / "queue")
    queue.follow(log, "one")
    line = "2026/12/15 10:11:12 from tcp:127.0.0.1:42 accepted udp:TORRENT.org:53 [entry >> {}] email: 1.user\n"
    log.write_text(line.format("BLOCK") + line.format("TORRENT"))
    queue.read()
    (first,) = queue.batch()
    assert first["email"] == "1.user" and first["generation"] == "one"
    queue = EventQueue(tmp_path / "queue")
    queue.follow(log, "one")
    log.rename(tmp_path / "old")
    log.write_text(line.format("BOTNET").replace(">>", "->").split(" email")[0] + "\n")
    queue.read()
    assert queue.batch()[1]["email"] is None
    queue.ack([first["event_id"]])
    queue.ack([first["event_id"]])
    assert [r["outbound_tag"] for r in queue.batch()] == ["BOTNET"]


def test_unread_rotation_tail_keeps_original_time(tmp_path):
    import datetime

    queue = EventQueue(tmp_path / "events")
    path = tmp_path / "access.log"
    path.touch()
    queue.follow(path, "old")
    line = "2026/12/14 11:22:33.123456 from 10.1.1.1:42 accepted tcp:a:443 [in -> TORRENT] email: 1.a\n"
    path.write_text(line)
    path.rename(tmp_path / "access.log.1")
    path.write_text(line.replace("1.a", "2.b"))
    queue.read()
    events = queue.batch()
    assert [e["email"] for e in events] == ["1.a", "2.b"]
    assert (
        events[0]["observed_at"]
        == datetime.datetime(2026, 12, 14, 11, 22, 33, 123456).timestamp()
    )


def test_truncated_file_resumes_at_zero(tmp_path):
    log = tmp_path / "access"
    log.write_bytes(b"old" * 100)
    queue = EventQueue(tmp_path / "events")
    queue.follow(log, "one")
    log.write_text(
        "2026/12/14 11:22:33 from 10.1.1.1:42 accepted tcp:a:443 [in -> BOTNET] email: 1.a\n"
    )
    queue.read()
    queue.read()
    assert [r["email"] for r in queue.batch()] == ["1.a"]


def test_rest_session_protects_queue_and_reports_backlog(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from uuid import uuid4

    import xray

    monkeypatch.setattr(xray.XRayCore, "get_version", lambda self: "test")
    import rest_service
    from fastapi.testclient import TestClient

    queue = EventQueue(tmp_path / "events")
    queue.follow("/dev/stdout", "one")
    queue.revision = "loaded"
    for _ in range(101):
        queue.stdout(
            "2026/12/14 11:22:33 from 10.1.1.1:42 accepted tcp:a:443 [in -> TORRENT] email: 1.a"
        )
    active = uuid4()
    service = rest_service.service
    monkeypatch.setattr(service, "session_id", active)
    monkeypatch.setattr(service, "core", SimpleNamespace(events=queue, started=True))
    client = TestClient(rest_service.app)
    assert client.post("/").json()["capabilities"]["torrent_events"] == 1

    def read(session, ack):
        return client.post(
            "/torrent-events", json=dict(session_id=str(session), ack=ack)
        )

    first = read(active, []).json()
    assert len(first["events"]) == 100
    ids = [row["event_id"] for row in first["events"]]
    assert read(uuid4(), ids).status_code == 403
    assert read(active, []).json() == first
    assert first["backlog"]
    assert not read(active, ids).json()["backlog"]
    assert len(read(active, ids).json()["events"]) == 1


def test_hot_commit_requires_current_process_and_revision(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from uuid import uuid4

    import xray

    monkeypatch.setattr(xray.XRayCore, "get_version", lambda self: "test")
    import rest_service
    from fastapi.testclient import TestClient

    active = uuid4()
    service = rest_service.service
    queue = EventQueue(tmp_path / "events")
    queue.follow("/dev/stdout", "gen")
    queue.revision = "gen.one"
    queue.hot = {
        "instance": str(uuid4()),
        "routing": {},
        "clients": [],
        "outbounds": [],
    }
    monkeypatch.setattr(service, "session_id", active)
    monkeypatch.setattr(service, "core", SimpleNamespace(events=queue, started=True))
    client = TestClient(rest_service.app)
    payload = {"session_id": str(active), "expected": "gen.one"}

    def post(**extra):
        return client.post("/torrent-sync", json={**payload, **extra})

    assert post(session_id=str(uuid4())).status_code == 403
    state = post().json()
    assert state == queue.hot
    assert post(state=state, revision="old.two").status_code == 409
    assert (
        post(state={**state, "instance": str(uuid4())}, revision="gen.two").status_code
        == 409
    )
    assert post(state=state, revision="gen.two").status_code == 200
    assert post().status_code == 409
    assert queue.revision == "gen.two"


def test_hot_state_preserves_only_cascade_identifiers():
    from torrent_events import hot_state

    state = hot_state(
        {
            "routing": {"rules": []},
            "inbounds": [
                {
                    "tag": "exit",
                    "protocol": "vless",
                    "streamSettings": {"network": "xhttp"},
                    "settings": {
                        "clients": [
                            {"email": "1.direct", "id": "secret"},
                            {"email": "cascade-a", "id": "private"},
                        ]
                    },
                }
            ],
            "outbounds": [
                {"tag": "DIRECT"},
                {"tag": "CASCADE_OUT_p_opaque"},
                {"tag": "CASCADE_OUT_2_exit"},
            ],
        }
    )
    assert state["outbounds"] == ["CASCADE_OUT_p_opaque"]
    assert state["clients"] == [["exit", "cascade-a"]]
    assert state["flows"] == {"exit": ""}
    assert "private" not in repr(state) and "secret" not in repr(state)


def test_disconnect_requires_live_session_generation_process_and_log(
    tmp_path, monkeypatch, caplog
):
    import time
    from types import SimpleNamespace
    from uuid import uuid4
    import xray

    monkeypatch.setattr(xray.XRayCore, "get_version", lambda self: "test")
    import rest_service
    from fastapi.testclient import TestClient

    queue = EventQueue(tmp_path / "events")
    queue.follow("/dev/stdout", "current")
    queue.hot = {"instance": "live"}
    calls = []
    queue.registry = SimpleNamespace(
        ready=True,
        pin=lambda: None,
        disconnect=lambda *args: (
            calls.append(args) or dict(closed=1, remaining=0, partial=False)
        ),
    )
    active = uuid4()
    service = rest_service.service
    monkeypatch.setattr(service, "session_id", active)
    monkeypatch.setattr(
        service, "core", SimpleNamespace(events=queue, started=True, process="process")
    )
    client = TestClient(rest_service.app)

    def post(**changes):
        data = dict(
            session_id=str(active),
            generation="current",
            instance="live",
            email="1.alice",
            inbound_tag="nl",
            deadline=time.time() + 4,
        )
        return client.post("/torrent-disconnect", json={**data, **changes})

    assert post(instance="", email="", inbound_tag="").json() == {"instance": "live"}
    assert post(session_id=str(uuid4())).status_code == 403
    assert post(generation="old").status_code == 409
    assert post(instance="old").status_code == 409
    assert post(deadline=1).status_code == 409
    monkeypatch.setattr(queue, "read", lambda: False)
    assert post().status_code == 503
    assert not calls
    monkeypatch.setattr(queue, "read", lambda: True)
    assert post().json()["closed"] == 1 and calls[0][:3] == ("process", "nl", "1.alice")
    assert (
        "Torrent TCP user=1 inbound='nl' closed=1 remaining=0 partial=False"
        in caplog.text
    )

    def denied(*args):
        raise PermissionError

    queue.registry.disconnect = denied
    assert post().json() == {
        "partial": True,
        "closed": 0,
        "remaining": 0,
        "reasons": ["permission_denied"],
    }
    assert "partial=True reasons=permission_denied" in caplog.text


def test_access_sources_track_ordinary_traffic_without_queueing_it(tmp_path):
    from datetime import datetime
    from torrent_sockets import Registry

    for source in ("/dev/stdout", str(tmp_path / "access.log")):
        queue = EventQueue(tmp_path / "events")
        queue.follow(source, "current")
        tracker = queue.registry = Registry(
            {"inbounds": [{"tag": "entry", "protocol": "vless", "port": 443}]}
        )
        tracker.ready = True
        line = f"{datetime.now():%Y/%m/%d %H:%M:%S.%f} from 127.0.0.1:1234 accepted tcp:example.org:443 [entry >> DIRECT] email: 1.user"
        if queue.log:
            queue.log.write_text(line + "\n")
            assert queue.read()
        else:
            queue.stdout(line)
        assert tracker.owners == {(443, "127.0.0.1", 1234): ("entry", "1.user")}
        assert not queue.batch()


def test_spaced_route_tags_preserve_owner_and_exact_reason(tmp_path):
    from datetime import datetime
    from torrent_sockets import Registry

    tag = "VLESS TCP REALITY 2"
    for source in ("/dev/stdout", str(tmp_path / "access.log")):
        queue = EventQueue(
            tmp_path / ("stdout.db" if source == "/dev/stdout" else "file.db")
        )
        queue.follow(source, "current")
        tracker = queue.registry = Registry(
            {"inbounds": [{"tag": tag, "protocol": "vless", "port": 443}]}
        )
        tracker.ready = True
        stamp = datetime.now().strftime("%Y/%m/%d %H:%M:%S.%f")
        lines = [
            f"{stamp} from 192.0.2.1:{port} accepted tcp:example.org:443 [{tag} {route}] email: 98.test"
            for port, route in enumerate(
                (
                    ">> DIRECT",
                    "-> TORRENT",
                    ">> BOTNET",
                    "-> OTHER TORRENT",
                    "-> OTHER -> TORRENT",
                ),
                5000,
            )
        ]
        if queue.log:
            queue.log.write_text("\n".join(lines) + "\n")
            assert queue.read()
        else:
            for line in lines:
                queue.stdout(line)
        assert [
            (row["inbound_tag"], row["outbound_tag"], row["email"])
            for row in queue.batch()
        ] == [(tag, "TORRENT", "98.test"), (tag, "BOTNET", "98.test")]
        assert tracker.owners == {
            (443, "192.0.2.1", port): (tag, "98.test") for port in range(5000, 5004)
        }


def test_delivery_logs_correlate_only_committed_ack(tmp_path, monkeypatch, caplog):
    import logging
    from types import SimpleNamespace
    from uuid import uuid4

    import xray

    monkeypatch.setattr(xray.XRayCore, "get_version", lambda self: "test")
    import rest_service
    from fastapi.testclient import TestClient

    queue = EventQueue(tmp_path / "events")
    queue.follow("/dev/stdout", "one")
    queue.revision = "loaded"
    session = uuid4()
    service = rest_service.service
    monkeypatch.setattr(service, "session_id", session)
    monkeypatch.setattr(service, "core", SimpleNamespace(events=queue, started=True))
    client = TestClient(rest_service.app)
    caplog.set_level(logging.INFO, logger="logger")

    def poll(ack):
        return client.post(
            "/torrent-events", json={"session_id": str(session), "ack": ack}
        ).json()

    assert poll([])["events"] == []
    assert "Torrent" not in caplog.text
    queue.stdout(
        "2026/12/14 11:22:33 from 192.0.2.1:42 accepted tcp:example.org:443 [VLESS TCP REALITY 2 -> TORRENT] email: 98.private"
    )
    event = poll([])["events"][0]["event_id"]
    assert (
        f"Torrent detected event={event} user=98 inbound='VLESS TCP REALITY 2' reason=TORRENT"
        in caplog.text
    )
    assert "Torrent delivery count=1" in caplog.text
    assert "Torrent acknowledged" not in caplog.text
    poll([event])
    poll([event])
    assert caplog.text.count(f"Torrent acknowledged event={event}") == 1
    assert all(
        value not in caplog.text
        for value in ("192.0.2.1", "example.org", "98.private", str(session))
    )
