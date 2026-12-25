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
    for uid in range(101):
        queue.stdout(
            f"2026/12/14 11:22:33 from 10.1.1.1:42 accepted tcp:a:443 [in -> TORRENT] email: {uid}.a"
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
    token = state.pop("sync_token")
    assert state == queue.hot
    assert post(state=state, revision="old.two").status_code == 409
    assert (
        post(state={**state, "instance": str(uuid4())}, revision="gen.two").status_code
        == 409
    )
    assert post(state=state, revision="gen.two").status_code == 200
    assert post().status_code == 409
    assert queue.revision == "gen.two"
    payload["expected"] = "gen.two"
    fresh = post(known_token=token).json()
    assert fresh["sync_token"] != token
    patch = {"clients": [0, 0, [["a", "cascade-test"]]]}
    assert post(revision="gen.three", known_token=token, patch=patch).status_code == 409
    token = fresh["sync_token"]
    assert post(known_token=token).json() == {"unchanged": True, "sync_token": token}
    assert post(revision="gen.three", known_token=token, patch={**patch, "rules": [0, 1, []]}).status_code == 422
    assert queue.hot["clients"] == [] and queue.revision == "gen.two"
    result = post(revision="gen.three", known_token=token, patch=patch).json()
    assert result["sync_token"] != token and queue.hot["clients"] == [["a", "cascade-test"]]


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
    log = tmp_path / "access"
    log.touch()
    queue.follow(log, "one")
    queue.revision = "loaded"
    session = uuid4()
    service = rest_service.service
    monkeypatch.setattr(service, "session_id", session)
    monkeypatch.setattr(service, "core", SimpleNamespace(events=queue, started=True))
    client = TestClient(rest_service.app)
    caplog.set_level(logging.DEBUG, logger="logger")

    def poll(ack):
        return client.post(
            "/torrent-events", json={"session_id": str(session), "ack": ack}
        ).json()

    assert poll([])["events"] == []
    assert "Torrent" not in caplog.text
    line = "2026/12/14 11:22:33 from 192.0.2.1:42 accepted tcp:example.org:443 [VLESS TCP REALITY 2 -> TORRENT] email: 98.private"
    log.write_text((line + "\n") * 217)
    event = poll([])["events"][0]["event_id"]
    assert (
        f"Torrent detected event={event} user=98 inbound='VLESS TCP REALITY 2' reason=TORRENT"
        in caplog.text
    )
    assert "Torrent delivery events=1 detections=217" in caplog.text
    assert "Torrent acknowledged" not in caplog.text
    poll([event])
    poll([event])
    assert caplog.text.count(f"Torrent acknowledged event={event}") == 1
    info = [
        r.getMessage()
        for r in caplog.records
        if r.name == "logger" and r.levelno >= logging.INFO
    ]
    assert info == [
        "Torrent delivery events=1 detections=217 backlog=False user=98 inbound='VLESS TCP REALITY 2' reason=TORRENT"
    ]
    with log.open("a") as out:
        out.write(line.replace("98.private", "cascade-private") + "\n")
    payload = {"session_id": str(session), "ack": [event], "ack_only": True}
    assert client.post("/torrent-events", json=payload).json()["events"] == []
    with log.open("a") as out:
        out.write(line.replace("98.private", "cascade-private") + "\n")
    assert poll([])["events"][0]["detections"] == 2
    assert "identity=cascade" in caplog.text and "cascade-private" not in caplog.text
    assert all(
        value not in caplog.text
        for value in ("192.0.2.1", "example.org", "98.private", str(session))
    )


def test_burst_is_one_durable_event_and_ack_does_not_eat_new_hits(tmp_path):
    """Пакет не меняется между отправкой и ACK даже после рестарта."""
    log = tmp_path / "access"
    log.touch()
    queue = EventQueue(tmp_path / "events")
    queue.follow(log, "one")
    line = "2026/12/14 11:22:33.{:06d} from 10.1.1.1:42 accepted tcp:a:443 [in -> TORRENT] email: 1.a\n"
    log.write_text("".join(line.format(i * 1000) for i in range(217)))
    queue.read()
    (first,) = queue.batch()
    assert first["detections"] == 217
    assert round(first["last_at"] - first["observed_at"], 3) == 0.216
    queue = EventQueue(tmp_path / "events")
    queue.follow(log, "one")
    with log.open("a") as out:
        out.write(line.format(300000))
    queue.read()
    assert queue.batch(1) == [first]
    queue.ack([first["event_id"]])
    (second,) = queue.batch()
    assert second["event_id"] != first["event_id"] and second["detections"] == 1


def test_stdout_groups_only_same_scope_and_window(tmp_path):
    queue = EventQueue(tmp_path / "events")
    queue.follow("/dev/stdout", "one")
    line = "2026/12/14 11:22:33 from 10.1.1.1:42 accepted tcp:a:443 [in -> TORRENT] email: cascade-secret"
    for hit in (
        line,
        line,
        line.replace("secret", "other"),
        line.replace("[in", "[out"),
        line.replace("TORRENT", "BOTNET"),
        line.replace(":33 ", ":45 "),
    ):
        queue.stdout(hit)
    queue.follow("/dev/stdout", "two")
    queue.stdout(line)
    assert [r["detections"] for r in queue.batch()] == [2, 1, 1, 1, 1, 1]


def test_file_bursts_keep_first_reason_in_fifo_order(tmp_path):
    queue = EventQueue(tmp_path / "events")
    log = tmp_path / "access"
    log.touch()
    queue.follow(log, "one")
    line = "2026/12/14 11:22:{} from 10.1.1.1:42 accepted tcp:a:443 [in -> {}] email: 1.a\n"
    log.write_text(
        line.format(10, "BOTNET")
        + line.format(11, "TORRENT")
        + line.format(21, "TORRENT")
    )
    queue.read()
    assert [r["outbound_tag"] for r in queue.batch()] == [
        "BOTNET",
        "TORRENT",
        "TORRENT",
    ]


def test_queue_accepts_old_writer_on_rollback(tmp_path):
    import json
    import sqlite3

    path = tmp_path / "events"
    queue = EventQueue(path)
    queue.follow("/dev/stdout", "one")
    line = "2026/12/14 11:22:33 from 10.1.1.1:42 accepted tcp:a:443 [in -> TORRENT] email: 1.a"
    queue.stdout(line)
    with sqlite3.connect(path) as db:
        db.execute("DELETE FROM events")
        db.execute(
            "INSERT INTO events VALUES(?,?)", ("old", json.dumps({"event_id": "old"}))
        )
    queue = EventQueue(path)
    queue.follow("/dev/stdout", "one")
    queue.stdout(line)
    old, new = queue.batch()
    assert old == {"event_id": "old"} and new["detections"] == 1


def test_source_recovery_and_pause_keep_unacked_events(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from uuid import uuid4

    import xray

    monkeypatch.setattr(xray.XRayCore, "get_version", lambda self: "test")
    import rest_service
    from fastapi.testclient import TestClient

    queue = EventQueue(tmp_path / "events")
    log = tmp_path / "access"
    queue.follow(log, "one")
    queue.revision = "loaded"
    session = uuid4()
    service = rest_service.service
    monkeypatch.setattr(service, "session_id", session)
    monkeypatch.setattr(service, "core", SimpleNamespace(events=queue, started=True))
    client = TestClient(rest_service.app)

    def poll(**kwargs):
        return client.post(
            "/torrent-events", json=dict(session_id=str(session), **kwargs)
        ).json()

    line = "2026/12/14 11:22:33 from 10.1.1.1:42 accepted tcp:a:443 [in -> TORRENT] email: {}.a\n"
    assert poll()["source_status"] == "missing"
    log.write_text(line.format(1))
    first = poll()
    assert first["source_status"] == "ready"
    log.unlink()
    assert poll()["source_status"] == "missing"
    log.touch()
    assert poll()["source_status"] == "ready"
    with monkeypatch.context() as patch:
        patch.setattr(queue, "_drain", lambda *_: False)
        assert poll()["source_status"] == "lagging"
    assert poll(collect=False)["source_status"] == "paused"
    log.write_text("".join(line.format(i) for i in range(500)))
    assert poll()["events"] == first["events"]
    assert poll(ack=[first["events"][0]["event_id"]], collect=True)["events"] == []
    with log.open("a") as out:
        out.write(line.format(999))
    assert [row["email"] for row in poll()["events"]] == ["999.a"]
    queue.follow("none", "two")
    assert poll()["source_status"] == "disabled"
    queue.follow("/dev/stdout", "three")
    poll(collect=False)
    for i in range(500):
        queue.stdout(line.format(i))
    assert len(poll()["events"]) == 1
    poll(collect=True)
    queue.stdout(line.format(1000))
    assert [row["email"] for row in poll()["events"]] == ["999.a", "1000.a"]


def test_access_timezone_matches_xray_child(tmp_path, monkeypatch):
    import os
    import subprocess
    import sys
    import time

    from xray import XRayCore

    monkeypatch.setattr(XRayCore, "get_version", lambda self: "test")
    monkeypatch.delenv("TZ", raising=False)
    assert "TZ" not in XRayCore()._env
    timestamp = 1780000000
    try:
        with monkeypatch.context() as env:
            env.setenv(
                "TZ", "Europe/Moscow" if time.gmtime(timestamp).tm_hour == time.localtime(timestamp).tm_hour else "UTC"
            )
            time.tzset()
            child = XRayCore()
            stamp = subprocess.check_output(
                [
                    sys.executable,
                    "-c",
                    f"import time; print(time.strftime('%Y/%m/%d %H:%M:%S', time.localtime({timestamp})))",
                ],
                env=child._env,
                text=True,
            ).strip()
            log = tmp_path / "access"
            log.touch()
            queue = EventQueue(tmp_path / "events")
            queue.follow(log, "one")
            log.write_text(f"{stamp} from 10.1.1.1:42 accepted tcp:a:443 [in -> TORRENT] email: 1.a\n")
            queue.read()
            assert queue.batch()[0]["observed_at"] == timestamp
            assert child._env["TZ"] == os.environ["TZ"]
    finally:
        time.tzset()
