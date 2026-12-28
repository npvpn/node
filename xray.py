import atexit
from torrent_sockets import Registry
from torrent_events import EventQueue, hot_state
import hashlib
import json
import os
import re
import subprocess
import threading
from collections import deque
from contextlib import contextmanager

from config import DEBUG, SSL_CERT_FILE, SSL_KEY_FILE, XRAY_API_HOST, XRAY_API_PORT, INBOUNDS
from logger import logger

# Сколько ждать выхода xray после SIGTERM, прежде чем слать SIGKILL.
XRAY_STOP_TIMEOUT_SECONDS = 5


class XRayConfig(dict):
    """
    Loads Xray config json
    config must contain an inbound with the API_INBOUND tag name which handles API requests
    """

    def __init__(self, config: str, peer_ip: str):
        config = json.loads(config)

        self.api_host = XRAY_API_HOST
        self.api_port = XRAY_API_PORT
        self.ssl_cert = SSL_CERT_FILE
        self.ssl_key = SSL_KEY_FILE
        self.peer_ip = peer_ip

        self.torrent_revision = config.pop("torrentRevision", None)
        self.torrent_generation = config.pop("torrentGeneration", None)
        super().__init__(config)
        self._apply_logging()
        self._apply_api()

    def to_json(self, **json_kwargs):
        return json.dumps(self, **json_kwargs)

    def _apply_logging(self):
        # Ensure logs go to stdout by default so /logs can stream "accepted ..." lines
        log = self.get("log") or {}
        if not self.get("log"):
            self["log"] = log
        # Standardize log level field and default to warning if unset
        if not log.get("loglevel") and not log.get("logLevel"):
            log["loglevel"] = "warning"
        if log.get("loglevel") and not log.get("logLevel"):
            log["logLevel"] = log["loglevel"]
        # Default sinks if not provided. Error shares stdout so /logs drains it
        # and a full stderr pipe cannot block the process.
        if not log.get("access"):
            log["access"] = "/dev/stdout"
        if not log.get("error"):
            log["error"] = "/dev/stdout"

    def _apply_api(self):
        for inbound in self.get('inbounds', []).copy():
            if inbound.get('protocol') == 'dokodemo-door' and inbound.get('tag') == 'API_INBOUND':
                self['inbounds'].remove(inbound)
                
            elif INBOUNDS and inbound.get('tag') not in INBOUNDS:
                self['inbounds'].remove(inbound)

        for rule in self.get('routing', {}).get("rules", []):
            api_tag = self.get('api', {}).get('tag')
            if api_tag and rule.get('outboundTag') == api_tag:
                self['routing']['rules'].remove(rule)

        self["api"] = {
            "services": [
                "HandlerService",
                "StatsService",
                "LoggerService"
            ],
            "tag": "API"
        }
        if self.torrent_generation:
            self["api"]["services"].append("RoutingService")
        self["stats"] = {}
        inbound = {
            "listen": self.api_host,
            "port": self.api_port,
            "protocol": "dokodemo-door",
            "settings": {
                "address": "127.0.0.1"
            },
            "streamSettings": {
                "security": "tls",
                "tlsSettings": {
                    "certificates": [
                        {
                            "certificateFile": self.ssl_cert,
                            "keyFile": self.ssl_key
                        }
                    ]
                }
            },
            "tag": "API_INBOUND"
        }
        try:
            self["inbounds"].insert(0, inbound)
        except KeyError:
            self["inbounds"] = []
            self["inbounds"].insert(0, inbound)

        rule = {
            "inboundTag": [
                "API_INBOUND"
            ],
            "source": [
                "127.0.0.1",
                self.peer_ip
            ],
            "outboundTag": "API",
            "type": "field"
        }
        try:
            self["routing"]["rules"].insert(0, rule)
        except KeyError:
            self["routing"] = {"rules": []}
            self["routing"]["rules"].insert(0, rule)


def summarize_inbounds(config):
    """Keep only filterable listener attributes and hashes of configured client IDs."""
    summary = {}
    for inbound in config.get("inbounds", ()):
        clients = (inbound.get("settings") or {}).get("clients") or ()
        client_hashes = frozenset(
            hashlib.sha256(client["id"].lower().encode()).digest() for client in clients
            if isinstance(client, dict) and isinstance(client.get("id"), str)
        )
        summary[inbound.get("tag")] = (inbound.get("listen") or "0.0.0.0", inbound.get("port"), client_hashes)
    return summary


class XRayCore:
    def __init__(self,
                 executable_path: str = "/usr/bin/xray",
                 assets_path: str = "/usr/share/xray"):
        self.executable_path = executable_path
        self.assets_path = assets_path

        self.version = self.get_version()
        self.process = None
        self.running_inbounds = None
        self.capture_inbounds = False
        self.restarting = False

        self.events = None
        self._logs_buffer = deque(maxlen=100)
        self._temp_log_buffers = {}
        self._on_start_funcs = []
        self._on_stop_funcs = []
        self._env = {
            "XRAY_LOCATION_ASSET": assets_path
        }

        # Access log timestamps have no UTC offset. Match the reader's local time.
        if "TZ" in os.environ:
            self._env["TZ"] = os.environ["TZ"]

        atexit.register(lambda: self.stop() if self.started else None)

    def get_version(self):
        cmd = [self.executable_path, "version"]
        output = subprocess.check_output(
            cmd, stderr=subprocess.STDOUT).decode('utf-8')
        m = re.match(r'^Xray (\d+\.\d+\.\d+)', output)
        if m:
            return m.groups()[0]

    def __capture_process_logs(self):
        events = self.events
        process = self.process
        def capture_and_debug_log():
            while self.process is process:
                output = process.stdout.readline()
                if output:
                    output = output.strip()
                    if events and not events.log:
                        try:
                            events.stdout(output)
                        except Exception:
                            logger.exception("Could not save Xray event")
                    self._logs_buffer.append(output)
                    for buf in list(self._temp_log_buffers.values()):
                        buf.append(output)
                    logger.debug(output)

                elif not self.process or self.process.poll() is not None:
                    break

        def capture_only():
            while self.process is process:
                output = process.stdout.readline()
                if output:
                    output = output.strip()
                    if events and not events.log:
                        try:
                            events.stdout(output)
                        except Exception:
                            logger.exception("Could not save Xray event")
                    self._logs_buffer.append(output)
                    for buf in list(self._temp_log_buffers.values()):
                        buf.append(output)

                elif not self.process or self.process.poll() is not None:
                    break

        if DEBUG:
            threading.Thread(target=capture_and_debug_log).start()
        else:
            threading.Thread(target=capture_only).start()

    @contextmanager
    def get_logs(self):
        buf = deque(self._logs_buffer, maxlen=100)
        buf_id = id(buf)
        try:
            self._temp_log_buffers[buf_id] = buf
            yield buf
        except (EOFError, TimeoutError):
            pass
        finally:
            del self._temp_log_buffers[buf_id]
            del buf

    @property
    def started(self):
        if not self.process:
            return False

        if self.process.poll() is None:
            return True

        return False

    def start(self, config: XRayConfig):
        if self.started is True:
            raise RuntimeError("Xray is started already")

        if config.get('log', {}).get('logLevel') in ('none', 'error'):
            config['log']['logLevel'] = 'warning'

        cmd = [
            self.executable_path,
            "run",
            '-config',
            'stdin:'
        ]
        self.events = None
        if getattr(config, "torrent_generation", None):
            queue = EventQueue("/var/lib/marzban-node/torrent-events.sqlite3")
            queue.hot = hot_state(config)
            queue.revision = config.torrent_revision
            queue.follow(config["log"]["access"], config.torrent_generation)
            self.events = queue
        self.process = subprocess.Popen(
            cmd,
            env=self._env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True
        )
        process = self.process
        if self.events:
            self.events.registry = Registry(config)
            self.events.registry.start(process)
        self.process.stdin.write(config.to_json())
        self.process.stdin.flush()
        self.process.stdin.close()
        if self.capture_inbounds:
            from managed_routes import tcp_bindings
            self.running_inbounds = (process, summarize_inbounds(config), tuple(tcp_bindings(config)))

        self.__capture_process_logs()

        # execute on start functions
        for func in self._on_start_funcs:
            threading.Thread(target=func).start()

    def stop(self):
        process = self.process
        if process is None:
            return

        if process.poll() is None:
            try:
                process.terminate()
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=XRAY_STOP_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
                process.wait()
        else:
            process.wait()

        self.process = None
        self.running_inbounds = None
        logger.warning("Xray core stopped")

        # execute on stop functions
        for func in self._on_stop_funcs:
            threading.Thread(target=func).start()

    def restart(self, config: XRayConfig):
        if self.restarting is True:
            return

        self.restarting = True
        try:
            logger.warning("Restarting Xray core...")
            self.stop()
            self.start(config)
        finally:
            self.restarting = False

    def on_start(self, func: callable):
        self._on_start_funcs.append(func)
        return func

    def on_stop(self, func: callable):
        self._on_stop_funcs.append(func)
        return func
