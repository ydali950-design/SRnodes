#!/usr/bin/env python3
"""Standalone integration fixture. Never import into the production runtime."""
import argparse
import copy
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import select
import shlex
import shutil
import signal
import socket
import socketserver
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse


NODE_ID = 901
USER_IDS = (1101, 1102)
USER_AGENT = "JZ-Speed-Cloud-Node/0.1.0"
AUTH_PROTOCOLS = ("auth_aes128_md5", "auth_aes128_sha1")
MIHOMO_RUNNING_MARKER = b"srnodes-mihomo-running-v1\n"
HEALTH_FIELDS = {
    "ready", "listeners", "users", "config_revision", "last_sync_age_seconds",
    "active_connections", "shutting_down",
}


class Failure(Exception):
    pass


def require(value, name):
    if not value:
        raise Failure(name)


def private_write(path, data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def mihomo_post_up_command(path):
    # Mihomo v1.19.34 ExecShell uses sh -c on Linux and waits for completion.
    return "printf '%s\\n' 'srnodes-mihomo-running-v1' > " + shlex.quote(str(path))


def mihomo_running_marker(fd, path):
    opened = os.fstat(fd)
    current = path.lstat()
    require(stat.S_ISREG(current.st_mode)
            and stat.S_IMODE(current.st_mode) == 0o600
            and (opened.st_dev, opened.st_ino) == (current.st_dev, current.st_ino),
            "client_running_marker_identity")
    return os.pread(fd, len(MIHOMO_RUNNING_MARKER) + 1, 0) == MIHOMO_RUNNING_MARKER


def json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def recv_exact(stream, size):
    result = bytearray()
    while len(result) < size:
        part = stream.recv(size - len(result))
        if not part:
            raise EOFError("stream_closed")
        result.extend(part)
    return bytes(result)


def socks_reply(stream):
    header = recv_exact(stream, 4)
    require(header[:3] == b"\x05\x00\x00", "socks_reply_rejected")
    if header[3] == 1:
        address = socket.inet_ntop(socket.AF_INET, recv_exact(stream, 4))
    elif header[3] == 4:
        address = socket.inet_ntop(socket.AF_INET6, recv_exact(stream, 16))
    elif header[3] == 3:
        address = recv_exact(stream, recv_exact(stream, 1)[0]).decode("ascii")
    else:
        raise Failure("socks_address_type")
    return address, struct.unpack("!H", recv_exact(stream, 2))[0]


def socks_open(port, command, target_port=0):
    stream = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        stream.sendall(b"\x05\x01\x00")
        require(recv_exact(stream, 2) == b"\x05\x00", "socks_negotiation")
        address = "127.0.0.1" if command == 1 else "0.0.0.0"
        stream.sendall(bytes((5, command, 0, 1)) + socket.inet_aton(address)
                       + struct.pack("!H", target_port))
        peer = socks_reply(stream)
        return stream, peer
    except BaseException:
        stream.close()
        raise


class QuietServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False

    def handle_error(self, request, client_address):
        self.fixture.record("server_error", error="handler_exception")


class ApiHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    @property
    def fixture(self):
        return self.server.fixture

    def respond(self, status, data, ret=1):
        body = json_bytes({"ret": ret, "data": data})
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def handle_api(self, method):
        f = self.fixture
        with f.lock:
            f.active_api_requests += 1
        try:
            parsed = urllib.parse.urlsplit(self.path)
            params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            path = parsed.path
            query_keys = sorted(params)
            valid_key = params.get("key") == [f.api_key]
            with f.lock:
                state = copy.deepcopy(f.state)
            node_path = "/mod_mu/nodes/901/info"
            allowed_get = {node_path, "/mod_mu/users", "/mod_mu/func/detect_rules"}
            allowed_post = {node_path, "/mod_mu/users/traffic", "/mod_mu/users/aliveip",
                            "/mod_mu/users/detectlog"}
            node_query = method == "POST" or path == "/mod_mu/users"
            wanted = ["key", "node_id"] if node_query else ["key"]
            contract = (valid_key and query_keys == wanted
                        and all(len(values) == 1 for values in params.values())
                        and (not node_query or params.get("node_id") == [str(NODE_ID)])
                        and path in (allowed_get if method == "GET" else allowed_post))
            request = f.record("request", method=method, path=path,
                               generation=state["generation"], query_keys=query_keys,
                               user_agent=self.headers.get("User-Agent", ""),
                               contract=contract)
            if not contract:
                self.respond(400, f.sentinel, ret=0)
                return
            if method == "GET":
                delay = state["users_delay"] if path == "/mod_mu/users" else 0
                if delay:
                    f.record("fault_hit", request=request, fault="users_delay", seconds=delay,
                             generation=state["generation"])
                    f.server_stop.wait(delay)
                if path == node_path:
                    data = state["node"]
                elif path == "/mod_mu/users":
                    data = state["users"]
                elif state["rules_status"] != 200:
                    f.record("fault_hit", request=request, fault="rules_503",
                             generation=state["generation"])
                    self.respond(503, f.sentinel, ret=0)
                    f.record("response", request=request, generation=state["generation"],
                             path=path, status=503)
                    return
                else:
                    data = []
                f.record("get_response_attempt", request=request, generation=state["generation"], path=path)
                self.respond(200, data)
                f.record("response", request=request, generation=state["generation"], path=path,
                         status=200, users=None if data is None else
                         len(data) if path == "/mod_mu/users" else -1)
                return
            length = self.headers.get("Content-Length", "")
            require(length.isdecimal() and 0 <= int(length) <= 8 * 1024 * 1024,
                    "request_length")
            body = json.loads(self.rfile.read(int(length)))
            require(type(body) is dict, "request_body")
            body_keys = sorted(body)
            rows = body.get("data", [])
            if path == "/mod_mu/users/traffic":
                valid = (body_keys == ["data"] and type(rows) is list
                         and all(type(row) is dict and set(row) == {"u", "d", "user_id"}
                                 and all(type(value) is int and value >= 0 for value in row.values())
                                 and row["user_id"] in USER_IDS for row in rows))
            elif path == node_path:
                valid = body_keys == ["load", "uptime"]
            elif path == "/mod_mu/users/aliveip":
                valid = (body_keys == ["data"] and type(rows) is list
                         and all(type(row) is dict and set(row) == {"ip", "user_id"}
                                 and row["user_id"] in USER_IDS for row in rows))
            else:
                valid = (body_keys == ["data"] and type(rows) is list
                         and all(type(row) is dict and set(row) == {"list_id", "user_id"}
                                 and row["user_id"] in USER_IDS for row in rows))
            if not valid:
                f.record("contract_error", request=request, path=path, body_keys=body_keys)
                self.respond(400, f.sentinel, ret=0)
                return
            mode = "ok"
            if path == "/mod_mu/users/traffic":
                with f.lock:
                    mode = f.state["traffic_mode"]
                    if mode in ("drop_next_nonzero", "reject_next_nonzero"):
                        if any(row["u"] > 0 for row in rows):
                            f.state["traffic_mode"] = "ok"
                        else:
                            mode = "ok"
                f.record("traffic", request=request, rows=rows, body_keys=body_keys,
                         query_keys=query_keys, fault=mode, generation=state["generation"])
            else:
                f.record("report", request=request, path=path, body_keys=body_keys)
            if mode == "drop_next_nonzero":
                f.record("fault_hit", request=request, fault="drop_after_body")
                self.close_connection = True
                self.connection.shutdown(socket.SHUT_RDWR)
                self.connection.close()
                return
            if mode == "slow":
                f.record("fault_hit", request=request, fault="slow_post", seconds=3)
                f.server_stop.wait(3)
            if mode == "reject_next_nonzero":
                f.record("fault_hit", request=request, fault="traffic_rejected")
                self.respond(200, f.sentinel, ret=0)
            else:
                self.respond(200, "ok")
            f.record("post_complete", request=request, fault=mode)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, ssl.SSLError, OSError):
            f.record("response_connection_closed", method=method)
        except Exception:
            f.record("contract_error", error="handler_failed")
            try:
                self.respond(400, f.sentinel, ret=0)
            except OSError:
                pass
        finally:
            with f.lock:
                f.active_api_requests -= 1

    def do_GET(self):
        self.handle_api("GET")

    def do_POST(self):
        self.handle_api("POST")


class TcpEcho(socketserver.ThreadingTCPServer):
    allow_reuse_address = False
    daemon_threads = True
    block_on_close = False

    def handle_error(self, request, client_address):
        pass


class EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        f, uid = self.server.fixture, self.server.uid
        with f.lock:
            f.target_connections.add(self.request)
        f.record("target_accept", user_id=uid)
        self.request.settimeout(0.5)
        try:
            while not f.server_stop.is_set():
                try:
                    data = self.request.recv(32768)
                except socket.timeout:
                    continue
                if not data:
                    return
                f.target_received(uid, "tcp", len(data))
                self.request.sendall(data)
        except OSError:
            return
        finally:
            with f.lock:
                f.target_connections.discard(self.request)


class Fixture:
    def __init__(self, binary, client, output, protocol="auth_aes128_md5"):
        require(protocol in AUTH_PROTOCOLS, "unsupported_auth_protocol")
        self.protocol = protocol
        self.binary, self.client, self.output = binary, client, output
        self.phase = "initialization"
        self.lock = threading.RLock()
        self.server_stop = threading.Event()
        self.events = []
        self.active_api_requests = 0
        self.processes = []
        self.streams = []
        self.servers = []
        self.threads = []
        self.udp_sockets = []
        self.reservations = []
        self.target_connections = set()
        self.target_counts = {uid: {"tcp": 0, "udp": 0} for uid in USER_IDS}
        self.targets = {}
        self.client_info = {}
        self.client_serial = 0
        self.runtime = None
        self.runtime_dir = None
        self.api_key = secrets.token_hex(24)
        self.sentinel = "fixture-response-" + secrets.token_hex(24)
        self.sensitive = [self.api_key, self.sentinel]
        self.result = {"status": "running", "checks": [], "started": time.time(),
                       "scope": "isolated_loopback_actual_binary_and_mihomo",
                       "protocol": protocol,
                       "python_version": list(sys.version_info[:3]),
                       "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                       "client_sha256": hashlib.sha256(client.read_bytes()).hexdigest()}
        self.state = {"generation": 0, "users_delay": 0, "rules_status": 200,
                      "traffic_mode": "ok", "node": {"node_speedlimit": 0,
                      "traffic_rate": 1, "mu_only": 0, "sort": 0}, "users": []}
        self.save()

    def save(self):
        temp = self.output / "result.new"
        private_write(temp, json.dumps(self.result, indent=2))
        os.replace(temp, self.output / "result.json")

    def check(self, name, condition=True, **evidence):
        self.result["checks"].append({"name": name, "status": "passed" if condition else "failed",
                                      "evidence": evidence})
        self.save()
        require(condition, name)

    def record(self, kind, **fields):
        with self.lock:
            number = len(self.events)
            event = {"id": number, "at": time.monotonic(), "kind": kind, **fields}
            self.events.append(event)
            with (self.output / "events.jsonl").open("ab") as stream:
                stream.write(json_bytes(event) + b"\n")
            return number

    def event_list(self, kind=None, after=-1):
        with self.lock:
            return [copy.deepcopy(event) for event in self.events
                    if event["id"] > after and (kind is None or event["kind"] == kind)]

    def mark(self):
        with self.lock:
            return len(self.events) - 1

    def update(self, **changes):
        with self.lock:
            self.state.update(copy.deepcopy(changes))
            self.state["generation"] += 1
            return self.state["generation"]

    def wait(self, predicate, name, seconds=15):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            value = predicate()
            if value:
                return value
            if self.runtime is not None and self.runtime.poll() is not None:
                raise Failure("runtime_exited_" + name)
            time.sleep(0.05)
        raise Failure("timeout_" + name)

    def command(self, name, args, env=None, data=None, expected=0, seconds=20):
        try:
            completed = subprocess.run(args, input=data, env=env, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, timeout=seconds, check=False)
        except subprocess.TimeoutExpired as error:
            private_write(self.output / (name + ".stdout.log"), error.stdout or b"")
            private_write(self.output / (name + ".stderr.log"), error.stderr or b"")
            raise Failure(name + "_command_timeout") from None
        private_write(self.output / (name + ".stdout.log"), completed.stdout)
        private_write(self.output / (name + ".stderr.log"), completed.stderr)
        require((completed.returncode == 0) if expected == 0 else completed.returncode != 0,
                name + "_exit_status")
        return completed.stdout

    def spawn(self, name, args, env=None):
        stdout = (self.output / (name + ".stdout.log")).open("xb")
        stderr = (self.output / (name + ".stderr.log")).open("xb")
        self.streams.extend((stdout, stderr))
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                   env=env, close_fds=True)
        self.processes.append((name, process))
        return process

    def stop(self, process, seconds=45):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=seconds)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
                raise Failure("process_required_kill")
        else:
            process.wait(timeout=1)

    def reserve(self):
        for _ in range(32):
            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                tcp.bind(("127.0.0.1", 0))
                port = tcp.getsockname()[1]
                udp.bind(("127.0.0.1", port))
                tcp.listen()
                self.reservations.append((tcp, udp))
                return port, (tcp, udp)
            except OSError:
                tcp.close()
                udp.close()
        raise Failure("port_reservation")

    def secret(self):
        value = secrets.token_hex(24)
        self.sensitive.append(value)
        return value

    def row(self, uid, port, method, mode=0):
        return {"id": uid, "port": port, "passwd": self.secret(), "method": method,
                "protocol": self.protocol, "obfs": "tls1.2_ticket_auth",
                "protocol_param": "", "obfs_param": "", "is_multi_user": mode,
                "forbidden_ip": "", "forbidden_port": "", "disconnect_ip": "",
                "node_speedlimit": 0, "u": 0, "d": 0}

    def isolation(self):
        self.phase = "isolation"
        require(sys.platform == "linux", "linux_required")
        names = [line.split(":", 1)[0].strip()
                 for line in Path("/proc/net/dev").read_text().splitlines()[2:] if ":" in line]
        routes = Path("/proc/net/route").read_text().splitlines()[1:]
        routes = [line for line in routes if line.strip()]
        ipv6 = Path("/proc/net/ipv6_route").read_text().splitlines()
        # Linux installs local/unreachable IPv6 loopback entries even in a fresh
        # namespace. No route on another interface, nonzero gateway or nonlocal
        # usable prefix is allowed; IPv4 route table must be completely empty.
        ipv6_safe = True
        for line in ipv6:
            fields = line.split()
            if not fields:
                continue
            require(len(fields) == 10, "ipv6_route_shape")
            destination, prefix, gateway, flags, interface = fields[0], fields[1], fields[4], fields[8], fields[9]
            local = destination == "0" * 31 + "1" and prefix == "80"
            reject = bool(int(flags, 16) & 0x200)
            ipv6_safe &= interface == "lo" and gateway == "0" * 32 and (local or reject)
        self.check("network_namespace_loopback_only_no_external_route",
                   names == ["lo"] and not routes and ipv6_safe,
                   interfaces=names, ipv4_routes=len(routes), ipv6_local_or_reject_routes=len(ipv6))

    def setup(self):
        self.isolation()
        self.phase = "fixture_setup"
        openssl = shutil.which("openssl")
        require(openssl is not None, "openssl_required")
        tls = self.output / "tls"
        tls.mkdir(mode=0o700)
        ca = tls / "ca.pem"
        self.command("openssl_ca", [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                     "-days", "1", "-subj", "/CN=JZ fixture CA", "-keyout", str(tls / "ca.key"),
                     "-out", str(ca), "-addext", "basicConstraints=critical,CA:TRUE",
                     "-addext", "keyUsage=critical,keyCertSign,cRLSign"], seconds=45)
        self.command("openssl_request", [openssl, "req", "-newkey", "rsa:2048", "-nodes",
                     "-subj", "/CN=localhost", "-keyout", str(tls / "server.key"),
                     "-out", str(tls / "server.csr")], seconds=45)
        private_write(tls / "server.ext", "basicConstraints=critical,CA:FALSE\n"
                      "keyUsage=critical,digitalSignature,keyEncipherment\n"
                      "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n")
        self.command("openssl_sign", [openssl, "x509", "-req", "-days", "1",
                     "-in", str(tls / "server.csr"), "-CA", str(ca), "-CAkey", str(tls / "ca.key"),
                     "-set_serial", "1", "-extfile", str(tls / "server.ext"),
                     "-out", str(tls / "server.pem")])
        self.api = QuietServer(("127.0.0.1", 0), ApiHandler)
        self.api.fixture = self
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(tls / "server.pem", tls / "server.key")
        self.api.socket = context.wrap_socket(self.api.socket, server_side=True)
        self.servers.append(self.api)
        thread = threading.Thread(target=self.api.serve_forever, daemon=True)
        thread.start()
        self.threads.append(thread)
        self.url = "https://127.0.0.1:" + str(self.api.server_address[1])
        self.sensitive.append(self.url)
        self.env = dict(os.environ)
        for key in ("WEBAPI_URL", "WEBAPI_TOKEN", "NODE_ID", "SSL_CERT_FILE", "SSL_CERT_DIR"):
            self.env.pop(key, None)
        self.env["SSL_CERT_FILE"] = str(ca)
        self.runtime_dir = Path(tempfile.mkdtemp(prefix="jzrt-", dir="/tmp"))
        os.chmod(self.runtime_dir, 0o700)
        self.runtime_identity = (self.runtime_dir.stat().st_dev, self.runtime_dir.stat().st_ino)
        self.control = self.runtime_dir / str(NODE_ID) / "control.sock"
        ports = [self.reserve()[0] for _ in range(4)]
        self.rows = [self.row(1101, ports[0], "chacha20-ietf"),
                     self.row(1102, ports[1], "aes-256-cfb"),
                     self.row(2101, ports[2], "aes-256-cfb", 1),
                     self.row(2102, ports[3], "chacha20-ietf", 2)]
        self.update(users=self.rows)
        self.config = self.output / "runtime.json"
        private_write(self.config, json_bytes({"WEBAPI_URL": self.url, "WEBAPI_TOKEN": self.api_key,
                      "NODE_ID": NODE_ID, "API_UPDATE_TIME": 1, "MU_SUFFIX": "fixture.test",
                      "BIND_IPV4": "127.0.0.1", "BIND_IPV6": None,
                      "DNS1": "127.0.0.1", "DNS2": "127.0.0.1",
                      "RUNTIME_DIR": str(self.runtime_dir)}))
        for uid in USER_IDS:
            self.start_target(uid)

    def target_received(self, uid, transport, amount):
        with self.lock:
            self.target_counts[uid][transport] += amount
        self.record("target_received", user_id=uid, transport=transport, bytes=amount)

    def start_target(self, uid):
        server = TcpEcho(("127.0.0.1", 0), EchoHandler)
        server.fixture, server.uid = self, uid
        self.servers.append(server)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.threads.append(thread)
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(0.2)
        self.udp_sockets.append(udp)
        self.targets[uid] = {"tcp": server.server_address[1], "udp": udp.getsockname()[1]}

        def loop():
            while not self.server_stop.is_set():
                try:
                    data, peer = udp.recvfrom(65535)
                    self.target_received(uid, "udp", len(data))
                    udp.sendto(data, peer)
                except socket.timeout:
                    continue
                except OSError:
                    return
        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        self.threads.append(thread)

    def health(self):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
                stream.settimeout(0.8)
                stream.connect(str(self.control))
                data = bytearray()
                while len(data) <= 4096:
                    part = stream.recv(4097 - len(data))
                    if not part:
                        break
                    data.extend(part)
                value = json.loads(data)
                require(type(value) is dict and set(value) == HEALTH_FIELDS, "health_contract")
                return value
        except (OSError, ValueError):
            return None

    def ready(self, users=2, listeners=4, after_revision=-1):
        value = self.health()
        return value if (value and value["ready"] and not value["shutting_down"]
                         and value["users"] == users and value["listeners"] == listeners
                         and value["config_revision"] > after_revision) else None

    def profile(self, logical, carrier=None):
        wire = carrier or logical
        proxy = {"name": "fixture", "type": "ssr", "server": "127.0.0.1",
                 "port": wire["port"], "cipher": wire["method"], "password": wire["passwd"],
                 "protocol": wire["protocol"], "obfs": wire["obfs"], "udp": True}
        if carrier:
            digest_input = (str(logical["id"]) + logical["passwd"] + logical["method"]
                            + logical["obfs"] + logical["protocol"])
            digest = hashlib.md5(digest_input.encode(), usedforsecurity=False).hexdigest()
            proxy["obfs-param"] = digest[:5] + str(logical["id"]) + ".fixture.test"
            proxy["protocol-param"] = str(logical["id"]) + ":" + logical["passwd"]
        return proxy

    def start_client(self, name, logical, carrier=None, *, require_running=False):
        previous = self.client_info.get(name)
        if previous:
            self.stop(previous["process"], seconds=8)
        self.client_serial += 1
        stem = "client-" + name + "-" + str(self.client_serial)
        folder = self.output / stem
        folder.mkdir(mode=0o700)
        socks_port, reservation = self.reserve()
        config = folder / "config.json"
        private_write(config, json_bytes({"socks-port": socks_port, "allow-lan": False,
                      "bind-address": "127.0.0.1", "mode": "rule", "log-level": "warning",
                      "ipv6": False, "dns": {"enable": False},
                      "proxies": [self.profile(logical, carrier)], "rules": ["MATCH,fixture"]}))
        self.command(stem + "-validate", [str(self.client), "-t", "-d", str(folder), "-f", str(config)])
        for reserved in reservation:
            reserved.close()
        args = [str(self.client), "-d", str(folder), "-f", str(config)]
        marker = folder / "running.marker"
        marker_fd = None
        marker_identity = None
        try:
            if require_running:
                marker_fd = os.open(marker, os.O_RDONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                    0o600)
                marker_identity = os.fstat(marker_fd)
                args.extend(["-post-up", mihomo_post_up_command(marker)])
            process = self.spawn(stem, args)
            info = {"process": process, "port": socks_port, "uid": logical["id"]}
            self.client_info[name] = info

            def listening():
                if process.poll() is not None:
                    raise Failure("client_exited")
                if require_running and not mihomo_running_marker(marker_fd, marker):
                    return False
                try:
                    with socket.create_connection(("127.0.0.1", socks_port), timeout=0.2):
                        return True
                except OSError:
                    return False
            self.wait(listening, stem + "_socks", seconds=10)
            if require_running:
                self.record("client_running_barrier", post_up_verified=True, listener_verified=True)
            return info
        finally:
            if marker_fd is not None:
                os.close(marker_fd)
            if marker_identity is not None:
                try:
                    current = marker.lstat()
                except FileNotFoundError:
                    pass
                else:
                    if ((current.st_dev, current.st_ino)
                            == (marker_identity.st_dev, marker_identity.st_ino)):
                        marker.unlink()

    def tcp(self, name, payload, keep=False, wait_for_target=True):
        info = self.client_info[name]
        cursor = self.mark()
        stream, _ = socks_open(info["port"], 1, self.targets[info["uid"]]["tcp"])
        retained = False
        try:
            if wait_for_target:
                accepted = self.wait(
                    lambda: next((event for event in self.event_list("target_accept", cursor)
                                  if event["user_id"] == info["uid"]), None),
                    "tcp_target_accept", seconds=5)
                self.record("tcp_target_barrier", user_id=info["uid"],
                            target_event=accepted["id"], bytes=len(payload))
            stream.sendall(payload)
            require(recv_exact(stream, len(payload)) == payload, "tcp_payload_mismatch")
            if keep:
                self.streams.append(stream)
                retained = True
                return stream
        finally:
            if not retained:
                stream.close()

    def echo(self, stream, label):
        payload = ("fixture-" + label + "-" + secrets.token_hex(12)).encode()
        stream.settimeout(3)
        stream.sendall(payload)
        require(recv_exact(stream, len(payload)) == payload, "persistent_echo")

    def udp(self, name, payload, timeout=5):
        info = self.client_info[name]
        target = self.targets[info["uid"]]["udp"]
        control, peer = socks_open(info["port"], 3)
        try:
            address, port = peer
            require(address in ("0.0.0.0", "127.0.0.1"), "udp_relay_not_loopback")
            header = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", target)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.bind(("127.0.0.1", 0))
                udp.settimeout(timeout)
                udp.sendto(header + payload, ("127.0.0.1", port))
                response, _ = udp.recvfrom(65535)
                require(response == header + payload, "udp_payload_mismatch")
        finally:
            control.close()

    def closed(self, stream):
        stream.settimeout(0.15)
        try:
            data = stream.recv(1)
            require(not data, "unexpected_pending_payload")
            return True
        except socket.timeout:
            return False
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            return True

    def port_closed(self, port):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                return False
        except ConnectionRefusedError:
            return True

    def traffic_total(self, field="u"):
        totals = {uid: 0 for uid in USER_IDS}
        for event in self.event_list("traffic"):
            for row in event["rows"]:
                totals[row["user_id"]] += row[field]
        return totals

    def target_total(self):
        with self.lock:
            return {uid: sum(counts.values()) for uid, counts in self.target_counts.items()}

    def quiet(self, count=3):
        start = self.mark()

        def consecutive_empty():
            empty = []
            for event in self.event_list("traffic", start):
                if any(row["u"] or row["d"] for row in event["rows"]):
                    empty = []
                else:
                    empty.append(event)
            return empty if len(empty) >= count else None
        return self.wait(consecutive_empty, "empty_periodic_reports", seconds=12)

    def seen(self, generation, path="/mod_mu/users", status=200):
        return [event for event in self.event_list("response")
                if event["generation"] == generation and event["path"] == path
                and event["status"] == status]

    def restore(self):
        old = self.health()
        self.update(users=self.rows, node={"node_speedlimit": 0, "traffic_rate": 1,
                    "mu_only": 0, "sort": 0}, rules_status=200, users_delay=0, traffic_mode="ok")
        return self.wait(lambda: self.ready(after_revision=old["config_revision"] if old else -1),
                         "configuration_restored")

    def logs(self):
        return (self.output / "runtime.stderr.log").read_bytes()

    def cleanup(self):
        errors = []
        for name, process in reversed(self.processes):
            try:
                self.stop(process, seconds=45 if name == "runtime" else 8)
            except Exception:
                errors.append(name)
        self.server_stop.set()
        with self.lock:
            targets = list(self.target_connections)
        for stream in targets:
            try:
                stream.shutdown(socket.SHUT_RDWR)
                stream.close()
            except OSError:
                pass
        for server in self.servers:
            try:
                server.shutdown()
                server.server_close()
            except Exception:
                errors.append("server_cleanup")
        for udp in self.udp_sockets:
            udp.close()
        for thread in self.threads:
            thread.join(timeout=3)
            if thread.is_alive():
                errors.append("server_thread_alive")
        deadline = time.monotonic() + 3
        while self.active_api_requests and time.monotonic() < deadline:
            time.sleep(0.01)
        if self.active_api_requests:
            errors.append("api_handlers_alive")
        for reservation in self.reservations:
            for stream in reservation:
                stream.close()
        for stream in self.streams:
            try:
                stream.close()
            except OSError:
                pass
        if self.runtime_dir and self.runtime_dir.exists():
            current = self.runtime_dir.lstat()
            if (stat.S_ISDIR(current.st_mode) and not self.runtime_dir.is_symlink()
                    and (current.st_dev, current.st_ino) == self.runtime_identity):
                shutil.rmtree(self.runtime_dir)
            else:
                errors.append("runtime_directory_identity")
        self.result["processes"] = [{"name": name, "exit_code": process.returncode}
                                    for name, process in self.processes]
        self.result["cleanup_errors"] = errors
        return not errors


def connection_diagnostics(f):
    """Exercise real connection endings before any SSR client is started."""
    f.phase = "connection_diagnostics"
    offset = len(f.logs())
    port = f.rows[0]["port"]
    for payload in [b""] * 7 + [b"\x16"] * 2:
        with socket.create_connection(("127.0.0.1", port), timeout=2) as stream:
            stream.settimeout(2)
            if payload:
                stream.sendall(payload)
            stream.shutdown(socket.SHUT_WR)
            require(stream.recv(1) == b"", "incomplete_connection_closed")
    start = time.monotonic()
    with socket.create_connection(("127.0.0.1", port), timeout=2) as stream:
        stream.settimeout(14)
        require(stream.recv(1) == b"", "silent_handshake_closed")
    silent_elapsed = time.monotonic() - start

    def summaries():
        rows = []
        for line in f.logs()[offset:].splitlines(keepends=True):
            if line.endswith(b"\n") and line.startswith(b"event=connection_summary "):
                fields = dict(item.split(b"=", 1) for item in line.split())
                rows.append(fields)
        return rows

    expected = {
        (b"handshake", b"closed", b"transport_empty_input"): 7,
        (b"handshake", b"failure", b"runtime_session_obfs:obfs_input_truncated"): 2,
        (b"handshake", b"failure", b"transport_timed_out"): 1,
    }

    def complete():
        totals = {}
        for row in summaries():
            key = row[b"stage"], row[b"outcome"], row[b"reason"]
            totals[key] = totals.get(key, 0) + int(row[b"count"])
        return totals == expected

    f.wait(complete, "connection_summary_without_further_errors", seconds=8)
    rows = summaries()
    timeout_rows = [row for row in rows if row[b"reason"] == b"transport_timed_out"]
    f.check("empty_partial_and_silent_connections_have_distinct_exact_counts",
            complete() and all(int(row[b"timed_count"]) == int(row[b"count"])
                               for row in rows)
            and len(timeout_rows) == 1
            and 9000 <= int(timeout_rows[0][b"elapsed_ms_max"]) < 14000
            and timeout_rows[0][b"elapsed_ms_total"] == timeout_rows[0][b"elapsed_ms_max"]
            and 9 <= silent_elapsed < 14,
            empty_closes=7, partial_input_failures=2, handshake_timeouts=1,
            silent_elapsed_seconds=silent_elapsed)
    f.wait(lambda: (f.health() or {}).get("active_connections") == 0,
           "unauthenticated_connections_drained")
    f.quiet(count=2)
    f.check("unauthenticated_diagnostics_keep_runtime_ready_without_billing",
            f.ready() is not None and not any(f.target_total().values())
            and not any(f.traffic_total().values())
            and not any(f.traffic_total("d").values()))


def shutdown_connection_diagnostics(f):
    """Only shutdown can end this fresh daemon's accepted, silent probes."""
    f.phase = "shutdown_connection_diagnostics"
    require(f.runtime is None, "tail_previous_runtime_stopped")
    # Old clients may reconnect automatically; stop them before starting the
    # fresh daemon, whose log and counters cannot include an old pending bucket.
    for info in f.client_info.values():
        f.stop(info["process"], seconds=8)

    def previous_targets_drained():
        with f.lock:
            return not f.target_connections

    f.wait(previous_targets_drained, "tail_previous_targets_drained", seconds=3)
    f.update(users_delay=0)
    before_u, before_d, before_target = f.traffic_total(), f.traffic_total("d"), f.target_total()
    runtime = f.spawn("runtime-tail", [str(f.binary), "run", "--config", str(f.config)], env=f.env)
    f.runtime = runtime
    snapshot = f.wait(lambda: f.ready(), "tail_runtime_ready", seconds=18)
    require(snapshot["active_connections"] == 0, "tail_runtime_empty_baseline")
    log_path = f.output / "runtime-tail.stderr.log"
    probes = []
    try:
        prepared_at = time.monotonic()
        for _ in range(3):
            stream = socket.create_connection(("127.0.0.1", f.rows[0]["port"]), timeout=2)
            probes.append(stream)
        accepted = f.wait(
            lambda: (value if (value := f.ready()) and value["active_connections"] == len(probes) else None),
            "tail_connections_accepted", seconds=3)
        prepared_seconds = time.monotonic() - prepared_at
        require(prepared_seconds < 8, "tail_handshake_deadline_not_reached")
        require(not select.select(probes, [], [], 0)[0], "tail_connections_open_before_stop")
        require(b"event=connection_summary" not in log_path.read_bytes(), "tail_no_summary_before_stop")
        started = time.monotonic()
        runtime.terminate()
        runtime.wait(timeout=8)
        elapsed = time.monotonic() - started
        require(runtime.returncode == 0, "tail_cancel_exit_status")
        f.runtime = None
        for stream in probes:
            stream.settimeout(2)
            require(stream.recv(1) == b"", "tail_connection_closed_after_stop")

        logs = log_path.read_bytes()
        rows = []
        for line in logs.splitlines(keepends=True):
            if line.startswith(b"event=connection_summary"):
                require(line.endswith(b"\n"), "tail_summary_complete_line")
                fields = dict(item.split(b"=", 1) for item in line.split())
                rows.append(fields)
        keys = [(row[b"stage"], row[b"outcome"], row[b"reason"]) for row in rows]
        allowed = {(stage, b"cancelled", b"transport_cancelled")
                   for stage in (b"tcp_setup", b"handshake")}
        counts = [int(row[b"count"]) for row in rows]
        f.check("shutdown_flushes_accepted_connection_cancellations_once",
                bool(rows) and set(keys) <= allowed and len(keys) == len(set(keys))
                and all(count > 0 for count in counts) and sum(counts) == len(probes)
                and all(int(row[b"timed_count"]) == int(row[b"count"]) for row in rows)
                and all(0 <= int(row[b"elapsed_ms_max"]) <= int(row[b"elapsed_ms_total"])
                        <= int(row[b"count"]) * int(row[b"elapsed_ms_max"]) for row in rows)
                and logs.splitlines().count(b"event=runtime_stopped result=ok") == 1,
                accepted_connections=accepted["active_connections"], reported_cancellations=sum(counts),
                summary_lines=len(rows), stages=[key[0].decode("ascii") for key in keys if key in allowed],
                prepared_seconds=prepared_seconds, exit_seconds=elapsed)
        f.check("shutdown_diagnostic_probes_leave_no_billing_or_listener",
                elapsed < 8 and f.health() is None and all(f.port_closed(row["port"]) for row in f.rows)
                and f.target_total() == before_target and f.traffic_total() == before_u
                and f.traffic_total("d") == before_d)
    finally:
        for stream in probes:
            stream.close()


def synthetic_carrier(f):
    f.phase = "mu_only_two_synthetic_carrier"
    f.quiet()
    port, reservation = f.reserve()
    carrier = f.row(2101, port, "aes-256-cfb", 1)
    # node.method is the exact five-field format in synthesize_carriers.
    node = dict(f.state["node"], mu_only=2,
                method=",".join((str(port), carrier["passwd"], carrier["method"],
                                 carrier["protocol"], carrier["obfs"])))
    revision = f.health()["config_revision"]
    for stream in reservation:
        stream.close()
    generation = f.update(users=f.rows[:2], node=node)
    f.wait(lambda: f.seen(generation) and f.ready(users=2, listeners=1, after_revision=revision),
           "synthetic_carrier_ready")
    f.wait(lambda: all(f.port_closed(row["port"]) for row in f.rows),
           "synthetic_carrier_only_listener")
    # profile() derives mu_host from the logical account, not the carrier.
    f.start_client("synthetic", f.rows[0], carrier, require_running=True)
    payload = b"synthetic-carrier-tcp-" * 4096
    datagram = b"synthetic-carrier-udp-" * 31
    stream = f.tcp("synthetic", payload, keep=True)
    f.udp("synthetic", datagram)
    expected = f.target_total()
    f.wait(lambda: f.traffic_total() == expected, "synthetic_carrier_upload_accounting")
    f.quiet()
    accounting = f.traffic_total() == expected and all(
        row["user_id"] in USER_IDS for event in f.event_list("traffic") for row in event["rows"])
    f.restore()
    f.wait(lambda: f.port_closed(port) and f.closed(stream), "synthetic_carrier_revoked")
    stream.close()
    f.stop(f.client_info["synthetic"]["process"], seconds=8)
    f.check("mu_only_two_synthetic_carrier_tcp_udp_accounting_and_revocation", accounting,
            generation=generation, protocol=carrier["protocol"], method=carrier["method"],
            tcp_bytes=len(payload), udp_bytes=len(datagram), reported=f.traffic_total(),
            target_received=expected)


def execute(f):
    f.setup()
    f.phase = "cli_contract"
    f.command("binary_version", [str(f.binary), "--version"], env=f.env)
    f.command("client_version", [str(f.client), "-v"])
    configured = f.output / "configured.json"
    three_lines = (f.url + "\n" + f.api_key + "\n" + str(NODE_ID) + "\n").encode()
    f.command("configure", [str(f.binary), "configure", "--config", str(configured)], data=three_lines)
    original = configured.read_bytes()
    identity = f.command("identity", [str(f.binary), "identity", "--config", str(configured)])
    f.check("configure_0600_and_exact_identity",
            stat.S_IMODE(configured.stat().st_mode) == 0o600
            and identity == (str(NODE_ID) + "\n" + hashlib.sha256(f.url.encode()).hexdigest() + "\n").encode())
    f.command("configure_exists", [str(f.binary), "configure", "--config", str(configured)],
              data=three_lines, expected=1)
    f.check("configure_existing_preserved", configured.read_bytes() == original)
    start = f.mark()
    f.command("check", [str(f.binary), "check", "--config", str(f.config)], env=f.env)
    f.check("check_uses_get_only_no_proxy_start",
            all(event["method"] == "GET" for event in f.event_list("request", start))
            and f.health() is None,
            requests=len(f.event_list("request", start)))
    for reservation in f.reservations:
        for stream in reservation:
            stream.close()
    f.runtime = f.spawn("runtime", [str(f.binary), "run", "--config", str(f.config)], env=f.env)
    snapshot = f.wait(lambda: f.ready(), "runtime_ready", seconds=18)
    f.command("health", [str(f.binary), "health", "--config", str(f.config)], env=f.env)
    f.check("runtime_ready_two_users_four_listeners", snapshot=snapshot)
    connection_diagnostics(f)
    f.phase = "client_startup"
    f.start_client("chacha", f.rows[0], require_running=True)
    f.start_client("aes256", f.rows[1], require_running=True)
    f.start_client("host", f.rows[0], f.rows[2], require_running=True)
    f.start_client("protocol", f.rows[1], f.rows[3], require_running=True)

    f.phase = "stable_interoperability"
    for name in ("chacha", "aes256", "host", "protocol"):
        payload = (name.encode() + b"-fixture-payload-") * 8192
        f.tcp(name, payload)
        f.check(name + "_tcp_actual_mihomo_echo", bytes=len(payload))
        datagram = (name.encode() + b"-udp-") * 71
        f.udp(name, datagram)
        f.check(name + "_udp_actual_mihomo_echo", bytes=len(datagram))
    expected = f.target_total()
    f.wait(lambda: f.traffic_total() == expected, "stable_upload_accounting", seconds=12)
    idle = f.quiet()
    f.check("stable_upload_equals_actual_target_received", f.traffic_total() == expected,
            reported=f.traffic_total(), target_received=expected)
    f.check("carrier_ids_never_billed", all(row["user_id"] in USER_IDS
            for event in f.event_list("traffic") for row in event["rows"]))
    f.check("idle_traffic_empty_each_refresh",
            all(0.2 < right["at"] - left["at"] < 2.5 for left, right in zip(idle, idle[1:])),
            request_ids=[event["request"] for event in idle])

    f.phase = "authentication_failure"
    before_u, before_d, before_target = f.traffic_total(), f.traffic_total("d"), f.target_total()
    wrong = copy.deepcopy(f.rows[0])
    wrong["passwd"] = f.secret()
    f.start_client("wrong", wrong, require_running=True)
    rejected_tcp = rejected_udp = False
    try:
        f.tcp("wrong", b"must-not-reach-target", wait_for_target=False)
    except (OSError, EOFError, Failure):
        rejected_tcp = True
    try:
        f.udp("wrong", b"must-not-reach-udp-target", timeout=2)
    except (OSError, EOFError, Failure):
        rejected_udp = True
    f.stop(f.client_info["wrong"]["process"], seconds=8)
    f.quiet()
    f.check("authentication_failure_not_billed_to_other_users",
            rejected_tcp and rejected_udp and f.target_total() == before_target
            and f.traffic_total() == before_u and f.traffic_total("d") == before_d,
            tcp_rejected=rejected_tcp, udp_rejected=rejected_udp,
            upload_before=before_u, upload_after=f.traffic_total(),
            download_before=before_d, download_after=f.traffic_total("d"),
            target_before=before_target, target_after=f.target_total())

    f.phase = "users_get_timeout"
    kept = f.tcp("chacha", b"before-get-timeout", keep=True)
    log_offset = len(f.logs())
    generation = f.update(users_delay=11.5)
    hits = f.wait(lambda: [event for event in f.event_list("fault_hit")
                          if event.get("generation") == generation
                          and event["fault"] == "users_delay"], "get_timeout_hit")
    f.echo(kept, "during-get-timeout")
    f.wait(lambda: b"api_request_timeout" in f.logs()[log_offset:], "actual_get_deadline", seconds=14)
    f.echo(kept, "after-get-timeout")
    f.check("get_timeout_preserves_established_echo", request_ids=[event["request"] for event in hits])
    kept.close()
    f.restore()

    for empty, name in (([], "empty_array"), (None, "null")):
        f.phase = "users_revoke_" + name
        stream = f.tcp("chacha", b"before-revocation", keep=True)
        generation = f.update(users=empty)
        f.wait(lambda: f.seen(generation), "successful_empty_users")
        f.wait(lambda: f.ready(users=0, listeners=0), "all_users_revoked")
        f.wait(lambda: f.closed(stream), "old_connection_closed")
        f.check("successful_users_" + name + "_revokes", generation=generation)
        stream.close()
        f.restore()

    for index, client_name, action in ((2, "host", "delete"), (3, "protocol", "change")):
        f.phase = "rules_failure_carrier_" + action
        keeper_name = "chacha" if index == 2 else "aes256"
        keeper = f.tcp(keeper_name, b"unchanged-logical-account", keep=True)
        retired = f.tcp(client_name, b"carrier-before-restriction", keep=True)
        restricted = copy.deepcopy(f.rows)
        if action == "delete":
            restricted.pop(index)
        else:
            restricted[index]["passwd"] = f.secret()
        generation = f.update(users=restricted, rules_status=503)
        f.wait(lambda: f.seen(generation) and f.seen(generation, "/mod_mu/func/detect_rules", 503),
               "rules_failure_and_users_success_hit")
        f.wait(lambda: f.port_closed(f.rows[index]["port"]), "old_carrier_listener_stopped")
        f.wait(lambda: f.closed(retired), "old_carrier_connection_closed")
        f.echo(keeper, "logical-account-preserved")
        f.wait(lambda: f.ready(users=2, listeners=3), "restricted_health_snapshot")
        f.check("rules_503_carrier_" + action + "_revokes_only_carrier",
                bool(f.ready(users=2, listeners=3)), generation=generation)
        retired.close()
        keeper.close()
        if action == "change":
            f.rows = restricted
        f.restore()
        f.start_client(client_name, f.rows[0 if index == 2 else 1], f.rows[index],
                       require_running=True)
        f.tcp(client_name, b"carrier-restored-after-complete-pull")
        f.udp(client_name, b"carrier-restored-udp")

    f.phase = "rules_failure_logical_user_delete"
    keeper = f.tcp("chacha", b"logical-user-kept", keep=True)
    retired = f.tcp("aes256", b"logical-user-removed", keep=True)
    generation = f.update(users=[row for row in f.rows if row["id"] != 1102], rules_status=503)
    f.wait(lambda: f.seen(generation) and f.seen(generation, "/mod_mu/func/detect_rules", 503),
           "logical_delete_hit")
    f.wait(lambda: f.closed(retired), "deleted_user_closed")
    f.echo(keeper, "other-logical-user-kept")
    f.check("rules_503_successful_users_delete_revokes_account", generation=generation)
    retired.close()
    keeper.close()
    f.restore()

    f.phase = "credential_rotation"
    retired = f.tcp("chacha", b"before-credential-change", keep=True)
    keeper = f.tcp("aes256", b"other-credential-unchanged", keep=True)
    f.rows[0]["passwd"] = f.secret()
    revision = f.health()["config_revision"]
    generation = f.update(users=f.rows)
    f.wait(lambda: f.seen(generation) and f.ready(after_revision=revision), "credential_publish")
    f.wait(lambda: f.closed(retired), "old_credential_connection_closed")
    f.echo(keeper, "unchanged-credential")
    old_rejected = False
    old_target_before = f.target_total()
    try:
        f.tcp("chacha", b"old-credential-must-fail", wait_for_target=False)
    except (OSError, EOFError, Failure):
        old_rejected = True
    old_rejected = old_rejected and f.target_total() == old_target_before
    f.start_client("chacha", f.rows[0], require_running=True)
    f.start_client("host", f.rows[0], f.rows[2], require_running=True)
    f.tcp("chacha", b"new-credential-works")
    f.udp("chacha", b"new-credential-udp")
    f.tcp("host", b"new-logical-credential-on-host")
    f.check("credential_change_closes_old_and_accepts_new", old_rejected, generation=generation)
    keeper.close()
    retired.close()

    f.phase = "invalid_update_preserves_old"
    keeper = f.tcp("aes256", b"before-invalid-node", keep=True)
    offset = len(f.logs())
    invalid_node = dict(f.state["node"], sort=10)
    generation = f.update(node=invalid_node)
    f.wait(lambda: f.seen(generation, "/mod_mu/nodes/901/info"), "invalid_node_received")
    f.wait(lambda: b"configuration_preserved" in f.logs()[offset:], "invalid_node_rejected")
    f.echo(keeper, "invalid-node-old-connection")
    f.check("unsupported_node_update_preserves_old", bool(f.ready()), generation=generation)
    f.restore()
    occupied_port, reservation = f.reserve()
    extra = f.row(1300, occupied_port, "aes-256-cfb")
    offset = len(f.logs())
    generation = f.update(users=f.rows + [extra])
    f.wait(lambda: f.seen(generation), "occupied_listener_update_received")
    f.wait(lambda: b"configuration_preserved" in f.logs()[offset:], "occupied_listener_rejected")
    f.echo(keeper, "occupied-port-old-connection")
    f.check("occupied_new_listener_preserves_old", bool(f.ready()), generation=generation)
    for stream in reservation:
        stream.close()
    f.restore()
    keeper.close()

    synthetic_carrier(f)

    for mode, fault in (("drop_next_nonzero", "drop_after_body"),
                        ("reject_next_nonzero", "traffic_rejected")):
        f.phase = fault
        f.quiet()
        before = f.traffic_total()
        target_before = f.target_total()
        mark = f.mark()
        f.update(traffic_mode=mode)
        payload = b"single-attempt-traffic-" + secrets.token_bytes(4096)
        f.tcp("chacha", payload)
        hit = f.wait(lambda: [event for event in f.event_list("fault_hit", mark)
                             if event["fault"] == fault], "report_fault_actually_hit")
        target_after = f.target_total()
        wanted = {uid: before[uid] + target_after[uid] - target_before[uid] for uid in USER_IDS}
        f.wait(lambda: f.traffic_total() == wanted, "fault_batch_observed_once")
        f.quiet()
        f.check(fault + "_nonzero_not_replayed", f.traffic_total() == wanted,
                request_ids=[event["request"] for event in hit], reported=f.traffic_total())

    f.phase = "slow_post_independent_get_and_health"
    mark = f.mark()
    revision = f.health()["config_revision"]
    f.update(traffic_mode="slow")
    first = f.wait(lambda: next((event for event in f.event_list("fault_hit", mark)
                                if event["fault"] == "slow_post"), None), "slow_post_started")
    start = time.monotonic()
    snapshot = f.health()
    latency = time.monotonic() - start
    f.wait(lambda: f.ready(after_revision=revision + 1), "get_updates_during_slow_post", seconds=4)
    f.update(traffic_mode="ok")
    complete = f.wait(lambda: next((event for event in f.event_list("post_complete", first["id"])
                                   if event["request"] == first["request"]), None), "slow_post_completed")
    gets = [event for event in f.event_list("request") if event["method"] == "GET"
            and first["at"] < event["at"] < complete["at"]]
    f.check("slow_post_does_not_block_get_or_health", snapshot is not None and latency < 1
            and len(gets) >= 3 and complete["at"] - first["at"] >= 2.8,
            request=first["request"], gets_while_pending=len(gets), health_seconds=latency)
    f.quiet()

    f.phase = "cancel_during_get"
    generation = f.update(users_delay=12)
    hit = f.wait(lambda: next((event for event in f.event_list("fault_hit")
                              if event.get("generation") == generation
                              and event["fault"] == "users_delay"), None), "cancel_get_hit")
    start = time.monotonic()
    runtime = f.runtime
    runtime.terminate()
    runtime.wait(timeout=8)
    f.runtime = None
    elapsed = time.monotonic() - start
    require(runtime.returncode == 0, "cancel_exit_status")
    late = f.wait(lambda: next((event for event in f.event_list("get_response_attempt", hit["id"])
                               if event["request"] == hit["request"]), None),
                  "late_get_response_attempt", seconds=14)
    f.check("cancel_during_get_timely_no_late_listener_revival",
            elapsed < 8 and f.health() is None and all(f.port_closed(row["port"]) for row in f.rows),
            request=hit["request"], late_response_event=late["id"], exit_seconds=elapsed)
    shutdown_connection_diagnostics(f)


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        raise Failure("arguments")


def parse_arguments(argv=None):
    parser = SafeParser(description="Loopback-only actual Rust/Mihomo acceptance fixture",
                        allow_abbrev=False, add_help=False)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--client", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--protocol", choices=AUTH_PROTOCOLS, default="auth_aes128_md5")
    return parser.parse_args(argv)


def main():
    os.umask(0o077)
    fixture = None
    output = None
    output_created = False
    phase = "arguments"

    def terminate(signum, frame):
        raise InterruptedError("fixture_termination")
    signal.signal(signal.SIGTERM, terminate)
    try:
        args = parse_arguments()
        phase = "output_directory"
        output = args.output.absolute()
        require(not output.exists() and not output.is_symlink(), "output_must_be_new")
        require(output.parent.is_dir(), "output_parent_missing")
        for parent in (output.parent, *output.parent.parents):
            info = parent.lstat()
            require(stat.S_ISDIR(info.st_mode) and not parent.is_symlink()
                    and info.st_uid in (0, os.geteuid())
                    and (not info.st_mode & 0o022 or info.st_mode & stat.S_ISVTX),
                    "output_ancestor_permissions")
        output.mkdir(mode=0o700)
        output_created = True
        require(stat.S_IMODE(output.stat().st_mode) == 0o700, "output_permissions")
        phase = "binary_paths"
        binary, client = args.binary.resolve(strict=True), args.client.resolve(strict=True)
        require(binary.is_file() and client.is_file() and os.access(binary, os.X_OK)
                and os.access(client, os.X_OK), "executables_required")
        fixture = Fixture(binary, client, output, protocol=args.protocol)
        execute(fixture)
        fixture.result["status"] = "passed"
    except BaseException as error:
        if fixture is not None:
            phase = fixture.phase
            fixture.result["status"] = "failed"
            fixture.result["failed_stage"] = phase
            fixture.result["failure_type"] = type(error).__name__
            if isinstance(error, Failure):
                fixture.result["failure_code"] = str(error)
            private_write(fixture.output / "failure.private.txt", traceback.format_exc())
        elif output_created:
            private_write(output / "result.json", json_bytes({"status": "failed",
                          "failed_stage": phase, "checks": [], "protocol": args.protocol,
                          "failure_type": type(error).__name__}))
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        if fixture is not None:
            phase = fixture.phase
            try:
                cleaned = fixture.cleanup()
            except Exception:
                cleaned = False
            if not cleaned:
                fixture.result["status"] = "failed"
                fixture.result["failed_stage"] = "cleanup"
                phase = "cleanup"
            try:
                logs = b"\n".join(path.read_bytes() for path in fixture.output.glob("*.log"))
                fixture.check("logs_redact_url_token_proxy_password_and_response_body",
                              all(value.encode() not in logs for value in fixture.sensitive))
                requests = fixture.event_list("request")
                fixture.check("all_requests_use_branded_user_agent",
                              bool(requests) and all(event["user_agent"] == USER_AGENT for event in requests),
                              expected=USER_AGENT, requests=len(requests))
                fixture.check("exact_api_contract_no_sequence_ack_or_reliable_endpoint",
                              bool(requests) and all(event["contract"] for event in requests)
                              and not fixture.event_list("contract_error"), requests=len(requests))
            except Exception:
                fixture.result["status"] = "failed"
                fixture.result.setdefault("failed_stage", "final_contract_or_redaction")
                phase = fixture.result["failed_stage"]
            fixture.result["finished"] = time.time()
            fixture.result["events"] = len(fixture.events)
            fixture.save()
    if fixture is not None and fixture.result["status"] == "passed":
        print("PASSED standalone_acceptance")
        return 0
    if fixture is not None:
        phase = fixture.result.get("failed_stage", phase)
    print("FAILED " + phase)
    return 1


if __name__ == "__main__":
    sys.exit(main())
