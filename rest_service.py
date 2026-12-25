import asyncio
import json
import time
from contextlib import asynccontextmanager, contextmanager, nullcontext
from functools import partial
from threading import Lock
from uuid import UUID, uuid4

from fastapi import (APIRouter, Body, FastAPI, HTTPException, Request,
                     WebSocket, status)
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.websockets import WebSocketDisconnect

from config import (HAPROXY_PILOT_POLICY, HAPROXY_PILOT_STATE_DIR, HAPROXY_ROUTES_POLICY,
                    HAPROXY_ROUTES_STATE_DIR, INBOUNDS, SERVICE_PORT, XRAY_API_PORT, XRAY_ASSETS_PATH, XRAY_EXECUTABLE_PATH)
from haproxy_pilot import Conflict, Pilot, Rejected
from haproxy_runtime import Command, Model, IP, Port
from managed_routes import ManagedCommand, ManagedRoutes, RouteID, attest_inbound
from pydantic import model_validator
from logger import logger
from torrent_access import log_user
from torrent_events import patch_hot
from xray import XRayConfig, XRayCore

@asynccontextmanager
async def lifespan(app):
    service.enable_pilot()
    service.enable_managed_routes()
    yield


app = FastAPI(lifespan=lifespan)


@app.exception_handler(RequestValidationError)
def validation_exception_handler(request: Request, exc: RequestValidationError):
    details = {}
    for error in exc.errors():
        details[error["loc"][-1]] = error.get("msg")
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content=jsonable_encoder({"detail": details}),
    )


class PilotSession(Model):
    session_id: UUID


class PilotCommand(Command, PilotSession):
    pass


class PilotResult(PilotSession):
    operation_id: UUID


class RouteSession(PilotSession):
    route_id: RouteID


class ManagedStatus(RouteSession):
    listen_address: IP | None = None
    listen_port: Port | None = None

    @model_validator(mode="after")
    def check_binding(self):
        if (self.listen_address is None) != (self.listen_port is None):
            raise ValueError("Both listen_address and listen_port are required for an endpoint observation")
        return self


class ManagedApply(ManagedCommand, PilotSession):
    pass


class XrayListener(PilotSession):
    address: IP
    port: Port
    inbound_tag: str
    client_id: UUID | None = None


class ManagedResult(RouteSession):
    operation_id: UUID


class Service(object):
    def __init__(self):
        self.router = APIRouter()

        self.connected = False
        self.client_ip = None
        self.session_id = None
        self.core = XRayCore(
            executable_path=XRAY_EXECUTABLE_PATH,
            assets_path=XRAY_ASSETS_PATH
        )
        self.core_version = self.core.get_version()
        self.config = None
        self.pilot = None
        self.managed_routes = None
        self._session_lock = Lock()
        self._core_lock = Lock()

        self.router.add_api_route("/", self.base, methods=["POST"])
        self.router.add_api_route("/ping", self.ping, methods=["POST"])
        self.router.add_api_route("/connect", self.connect, methods=["POST"])
        self.router.add_api_route("/disconnect", self.disconnect, methods=["POST"])
        self.router.add_api_route("/start", self.start, methods=["POST"])
        self.router.add_api_route("/stop", self.stop, methods=["POST"])
        self.router.add_api_route("/restart", self.restart, methods=["POST"])

        self.router.add_api_route("/haproxy-pilot/status", self.pilot_status, methods=["POST"])
        self.router.add_api_route("/haproxy-pilot/validate", self.pilot_validate, methods=["POST"])
        self.router.add_api_route("/haproxy-pilot/apply", self.pilot_apply, methods=["POST"])
        self.router.add_api_route("/haproxy-pilot/result", self.pilot_result, methods=["POST"])

        self.router.add_api_route("/managed-routes/xray-listener", self.xray_listener, methods=["POST"])
        self.router.add_api_route("/managed-routes/status", self.managed_status, methods=["POST"])
        self.router.add_api_route("/managed-routes/apply", self.managed_apply, methods=["POST"])
        self.router.add_api_route("/managed-routes/result", self.managed_result, methods=["POST"])

        self.router.add_api_route("/torrent-sync", self.torrent_sync, methods=["POST"])
        self.router.add_api_route("/torrent-disconnect", self.torrent_disconnect, methods=["POST"])
        self.router.add_api_route("/torrent-events", self.torrent_events, methods=["POST"])
        self.router.add_websocket_route("/logs", self.logs)

    def match_session_id(self, session_id: UUID):
        if session_id != self.session_id:
            raise HTTPException(
                status_code=403,
                detail="Session ID mismatch."
            )
        return True

    def response(self, **kwargs):
        return {
            "connected": self.connected,
            "started": self.core.started,
            "core_version": self.core_version,
            **kwargs
        }

    def torrent_sync(self, session_id: UUID = Body(embed=True), expected: str = Body(embed=True),
                     revision: str | None = Body(default=None), state: dict | None = Body(default=None),
                     known_token: str | None = Body(default=None), patch: dict | None = Body(default=None)):
        with self._core_lock:
            self.match_session_id(session_id)
            events = self.core.events
            if not events or not self.core.started or events.revision != expected:
                raise HTTPException(409, "Xray revision changed")
            if revision is None:
                if known_token == events.sync_token:
                    return {"unchanged": True, "sync_token": events.sync_token}
                return {**events.hot, "sync_token": events.sync_token}
            if not revision.startswith(events.generation + "."):
                raise HTTPException(409, "Xray generation changed")
            if patch is not None:
                if known_token != events.sync_token or state is not None:
                    raise HTTPException(409, "Xray snapshot changed")
                try:
                    updated = patch_hot(events.hot, patch)
                except ValueError as exc:
                    raise HTTPException(422, "Invalid snapshot patch") from exc
            else:
                if not state or state.get("instance") != events.hot["instance"]:
                    raise HTTPException(409, "Xray instance changed")
                updated = {**events.hot, **{key: state[key] for key in ("routing","clients","outbounds")}}
            events.hot = updated
            events.revision = revision
            events.sync_token = str(uuid4())
            return {"revision": revision, "sync_token": events.sync_token}

    def torrent_disconnect(self, session_id: UUID = Body(embed=True), generation: str = Body(embed=True),
                           instance: str = Body(default="", embed=True), email: str = Body(default="", embed=True),
                           inbound_tag: str = Body(default="", embed=True), deadline: float = Body(default=0, embed=True)):
        with self._core_lock:
            self.match_session_id(session_id)
            events = self.core.events
            if not events or not self.core.started or generation != events.generation:
                raise HTTPException(409, "Configuration changed")
            if not instance and not email and not inbound_tag:
                if events.registry and events.registry.ready:
                    if not events.read():
                        raise HTTPException(503, "Access log not caught up")
                    events.registry.pin()
                return {"instance": events.hot["instance"]}
            if instance != events.hot["instance"] or not time.time() < deadline <= time.time() + 30:
                raise HTTPException(409, "Stale disconnect")
            if not events.read():
                raise HTTPException(503, "Access log not caught up")
            try:
                if events.registry:
                    result = events.registry.disconnect(self.core.process, inbound_tag, email, deadline)
                else:
                    result = dict(partial=True, closed=0, remaining=0, reasons=["monitor_unavailable"])
            except PermissionError:
                logger.warning("Cannot disconnect TCP sockets, check NET_ADMIN")
                result = dict(partial=True, closed=0, remaining=0, reasons=["permission_denied"])
            except OSError as exc:
                logger.exception("Could not verify Xray sockets")
                raise HTTPException(503, "Socket check failed") from exc
            logger.info(
                "Torrent TCP user=%s inbound=%r closed=%s remaining=%s partial=%s reasons=%s",
                log_user(email), inbound_tag, result["closed"], result["remaining"], result["partial"],
                ",".join(result.get("reasons", [])) or "-",
            )
            return result

    def torrent_events(
        self,
        session_id: UUID = Body(embed=True),
        ack: list[UUID] = Body(default=[], embed=True),
        ack_only: bool = Body(default=False, embed=True),
        collect: bool | None = Body(default=None, embed=True),
    ):
        with self._core_lock:
            self.match_session_id(session_id)
            events = self.core.events
            if not events or not self.core.started:
                return {"events": [], "generation": None}
            if ack:
                events.ack(ack)
                if ack_only:
                    return {"events": [], "generation": events.generation, "revision": events.revision}
            if collect is not None:
                events.set_collecting(collect)
            source = events.source_status()
            if events.registry and events.registry.ready:
                try:
                    events.registry.pin()
                except OSError:
                    events.registry.stop()
                    logger.exception("Could not bind Xray TCP sockets")
            batch, backlog = events.delivery()
            if batch and not ack:
                summary = "identity=batch"
                for event in batch:
                    email = event.get("email") or ""
                    identity = "identity=cascade" if email.startswith("cascade-") else f"user={log_user(email)}"
                    if len(batch) == 1:
                        summary = f"{identity} inbound={event['inbound_tag']!r} reason={event['outbound_tag']}"
                    logger.debug(
                        "Torrent detected event=%s %s inbound=%r reason=%s detections=%s",
                        event["event_id"], identity, event["inbound_tag"], event["outbound_tag"],
                        event.get("detections", 1),
                    )
                logger.info(
                    "Torrent delivery events=%s detections=%s backlog=%s %s",
                    len(batch), sum(e.get("detections", 1) for e in batch), backlog, summary,
                )
            return {
                "events": batch, "backlog": backlog, "source_status": source,
                "generation": events.generation, "revision": events.revision,
            }

    def base(self):
        capabilities = {"torrent_control": 1, "torrent_events": 1, "torrent_hot": 1, "torrent_disconnect": 1}
        if self.pilot:
            capabilities["haproxy_pilot"] = 1
        if self.managed_routes:
            capabilities["managed_routes"] = 2
        report = {"capabilities": capabilities} if capabilities else {}
        if self.managed_routes:
            report["effective_inbound_tags"] = list(INBOUNDS) if INBOUNDS else None
        return self.response(**report)

    def enable_pilot(self):
        if HAPROXY_PILOT_POLICY:
            try:
                self.pilot = Pilot(HAPROXY_PILOT_POLICY, HAPROXY_PILOT_STATE_DIR)
            except Exception:
                logger.exception("Could not initialize HAProxy pilot")

    def enable_managed_routes(self):
        if HAPROXY_ROUTES_POLICY:
            try:
                if HAPROXY_PILOT_POLICY and not self.pilot:
                    raise ValueError("Cannot verify the reserved pilot listener")
                reserved = [(self.pilot.policy.listen_address, self.pilot.policy.listen_port)] if self.pilot else []
                self.managed_routes = ManagedRoutes(
                    HAPROXY_ROUTES_POLICY, HAPROXY_ROUTES_STATE_DIR, reserved, (SERVICE_PORT, XRAY_API_PORT), self.core
                )
                self.core.capture_inbounds = True
            except Exception:
                logger.exception("Could not initialize managed HAProxy routes")

    @contextmanager
    def _managed(self, request):
        self.match_session_id(request.session_id)
        if self.managed_routes is None:
            raise HTTPException(404, "Managed HAProxy routes are disabled")
        try:
            yield self.managed_routes, partial(self._pilot_admission, request.session_id)
        except Conflict as error:
            raise HTTPException(409, str(error)) from error
        except Rejected as error:
            raise HTTPException(422, str(error)) from error

    def xray_listener(self, request: XrayListener):
        with self._managed(request) as (_, admission):
            with admission():
                snapshot = self.core.running_inbounds
            listening = attest_inbound(self.core, snapshot, request)
            return {"listening": listening}

    def managed_status(self, request: ManagedStatus):
        with self._managed(request) as (routes, admission):
            return routes.status(request.route_id, request.listen_address, request.listen_port,
                                 process=self.core.process, admission=admission)

    def managed_apply(self, request: ManagedApply):
        with self._managed(request) as (routes, admission):
            return routes.apply(request.model_dump(exclude={"session_id"}), admission)

    def managed_result(self, request: ManagedResult):
        with self._managed(request) as (routes, admission):
            result = routes.result(request.route_id, request.operation_id, admission)
            if result is None:
                raise HTTPException(404, "Unknown operation")
            return result

    def _session_pilot(self, session):
        self.match_session_id(session.session_id)
        if self.pilot is None:
            raise HTTPException(404, "HAProxy pilot is disabled")
        return self.pilot

    @contextmanager
    def _pilot_admission(self, session_id):
        with self._session_lock:
            self.match_session_id(session_id)
            yield

    def pilot_status(self, request: PilotSession):
        return self._session_pilot(request).status(partial(self._pilot_admission, request.session_id))

    def _pilot_command(self, request, validate):
        pilot = self._session_pilot(request)
        command = request.model_dump(exclude={"session_id"})
        try:
            method = pilot.validate if validate else pilot.apply
            return method(command, partial(self._pilot_admission, request.session_id))
        except Conflict as error:
            raise HTTPException(409, str(error)) from error
        except Rejected as error:
            raise HTTPException(422, str(error)) from error

    def pilot_validate(self, request: PilotCommand):
        return self._pilot_command(request, validate=True)

    def pilot_apply(self, request: PilotCommand):
        return self._pilot_command(request, validate=False)

    def pilot_result(self, request: PilotResult):
        result = self._session_pilot(request).result(request.operation_id, partial(self._pilot_admission, request.session_id))
        if result is None:
            raise HTTPException(404, "Unknown operation")
        return result

    def connect(self, request: Request):
        with self._core_lock:
            return self._connect(request)

    def _connect(self, request: Request):
        with self._session_lock:
            self.session_id = uuid4()
            self.client_ip = request.client.host

        if self.connected:
            logger.warning(
                f'New connection from {self.client_ip}, Core control access was taken away from previous client.')
            if self.core.started:
                try:
                    self.core.stop()
                except RuntimeError:
                    pass

        self.connected = True
        logger.info(f'{self.client_ip} connected, Session ID = "{self.session_id}".')

        return self.response(
            session_id=self.session_id
        )

    def disconnect(self):
        with self._core_lock:
            return self._disconnect()

    def _disconnect(self):
        if self.connected:
            logger.info(f'{self.client_ip} disconnected, Session ID = "{self.session_id}".')

        with self._session_lock:
            self.session_id = None
            self.client_ip = None
            self.connected = False

        if self.core.started:
            try:
                self.core.stop()
            except RuntimeError:
                pass

        return self.response()

    def ping(self, session_id: UUID = Body(embed=True)):
        self.match_session_id(session_id)
        return {}

    @contextmanager
    def _xray_transition(self, config, session_id):
        transition = self.managed_routes.xray_transition(config, self.core.process) if self.managed_routes else nullcontext()
        with transition, self._core_lock:
            self.match_session_id(session_id)
            yield

    def start(self, session_id: UUID = Body(embed=True), config: str = Body(embed=True)):
        self.match_session_id(session_id)

        # Core уже запущен — возвращаем успех, избегая 503 и цепочки restart
        if self.core.started:
            return self.response()
        
        try:
            config = XRayConfig(config, self.client_ip)
        except json.decoder.JSONDecodeError as exc:
            raise HTTPException(
                status_code=422,
                detail={
                    "config": f'Failed to decode config: {exc}'
                }
            )

        with self.core.get_logs() as logs:
            try:
                with self._xray_transition(config, session_id):
                    self.core.start(config)

                start_time = time.time()
                end_time = start_time + 3
                last_log = ''
                while time.time() < end_time:
                    while logs:
                        log = logs.popleft()
                        if log:
                            last_log = log
                        if f'Xray {self.core_version} started' in log:
                            break
                    time.sleep(0.1)

            except HTTPException:
                raise
            except Conflict as exc:
                raise HTTPException(409, str(exc)) from exc
            except Exception as exc:
                logger.error(f"Failed to start core: {exc}")
                raise HTTPException(
                    status_code=503,
                    detail=str(exc)
                )

        if not self.core.started:
            raise HTTPException(
                status_code=503,
                detail=last_log
            )

        return self.response()

    def stop(self, session_id: UUID = Body(embed=True)):
        with self._core_lock:
            return self._stop(session_id)

    def _stop(self, session_id: UUID = Body(embed=True)):
        self.match_session_id(session_id)

        try:
            self.core.stop()

        except RuntimeError:
            pass

        return self.response()

    def restart(self, session_id: UUID = Body(embed=True), config: str = Body(embed=True)):
        self.match_session_id(session_id)

        try:
            config = XRayConfig(config, self.client_ip)
        except json.decoder.JSONDecodeError as exc:
            raise HTTPException(
                status_code=422,
                detail={
                    "config": f'Failed to decode config: {exc}'
                }
            )

        try:
            with self.core.get_logs() as logs:
                with self._xray_transition(config, session_id):
                    self.core.restart(config)

                start_time = time.time()
                end_time = start_time + 3
                last_log = ''
                while time.time() < end_time:
                    while logs:
                        log = logs.popleft()
                        if log:
                            last_log = log
                        if f'Xray {self.core_version} started' in log:
                            break
                    time.sleep(0.1)

        except HTTPException:
            raise
        except Conflict as exc:
            raise HTTPException(409, str(exc)) from exc
        except Exception as exc:
            logger.error(f"Failed to restart core: {exc}")
            raise HTTPException(
                status_code=503,
                detail=str(exc)
            )

        if not self.core.started:
            raise HTTPException(
                status_code=503,
                detail=last_log
            )

        return self.response()

    async def logs(self, websocket: WebSocket):
        session_id = websocket.query_params.get('session_id')
        interval = websocket.query_params.get('interval')

        try:
            session_id = UUID(session_id)
            if session_id != self.session_id:
                return await websocket.close(reason="Session ID mismatch.", code=4403)

        except ValueError:
            return await websocket.close(reason="session_id should be a valid UUID.", code=4400)

        if interval:
            try:
                interval = float(interval)

            except ValueError:
                return await websocket.close(reason="Invalid interval value.", code=4400)

            if interval > 10:
                return await websocket.close(reason="Interval must be more than 0 and at most 10 seconds.", code=4400)

        await websocket.accept()

        cache = ''
        last_sent_ts = 0
        with self.core.get_logs() as logs:
            while session_id == self.session_id:
                if interval and time.time() - last_sent_ts >= interval and cache:
                    try:
                        await websocket.send_text(cache)
                    except (WebSocketDisconnect, RuntimeError):
                        break
                    cache = ''
                    last_sent_ts = time.time()

                if not logs:
                    try:
                        await asyncio.wait_for(websocket.receive(), timeout=0.2)
                        continue
                    except asyncio.TimeoutError:
                        continue
                    except (WebSocketDisconnect, RuntimeError):
                        break

                log = logs.popleft()

                if interval:
                    cache += f'{log}\n'
                    continue

                try:
                    await websocket.send_text(log)
                except (WebSocketDisconnect, RuntimeError):
                    break

        await websocket.close()


service = Service()
app.include_router(service.router)
