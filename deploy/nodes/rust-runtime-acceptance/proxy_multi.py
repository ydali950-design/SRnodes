#!/usr/bin/env python3
"""Isolated real-runtime/Mihomo forwarding and multi-instance acceptance."""
import argparse
import importlib.util
import io
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import socketserver
import stat
import struct
import sys
import threading
import time


SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"
FORWARDING_LIMIT = 64


class Failure(Exception):
    pass


def require(condition, code):
    if not condition:
        raise Failure(code)


def write_private(path, data):
    if isinstance(data, str):
        data = data.encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def save_json(path, value):
    temp = path.with_name(path.name + ".new")
    write_private(temp, json.dumps(value, indent=2))
    os.replace(temp, path)


def load_fixture(node_id):
    """Independent globals keep the existing exact node_id query validation."""
    path = Path(__file__).with_name("run.py")
    spec = importlib.util.spec_from_file_location("srnodes_proxy_fixture_" + str(node_id), path)
    require(spec is not None and spec.loader is not None, "fixture_import")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.NODE_ID = node_id
    original = module.ApiHandler

    class Handler(original):
        def handle_api(self, method):
            # run.py intentionally tests node 901. Adapt only its fixed info
            # path after checking the actual wire path for this distinct node.
            real_path = self.path
            parsed = module.urllib.parse.urlsplit(real_path)
            info_path = "/mod_mu/nodes/" + str(node_id) + "/info"
            common_paths = {"/mod_mu/users", "/mod_mu/func/detect_rules",
                            "/mod_mu/users/traffic", "/mod_mu/users/aliveip",
                            "/mod_mu/users/detectlog"}
            if parsed.path not in common_paths | {info_path}:
                self.fixture.record("wire_contract_error", method=method)
                self.respond(400, self.fixture.sentinel, ret=0)
                return
            self.fixture.record("wire_request", method=method, path=parsed.path, node_id=node_id)
            self.alive_body = None
            original_reader = self.rfile
            try:
                if method == "POST" and parsed.path == "/mod_mu/users/aliveip":
                    length = self.headers.get("Content-Length", "")
                    if not length.isdecimal() or not 0 <= int(length) <= 8 * 1024 * 1024:
                        self.respond(400, self.fixture.sentinel, ret=0)
                        return
                    body = self.rfile.read(int(length))
                    self.rfile = io.BytesIO(body)
                    try:
                        self.alive_body = json.loads(body)
                    except (ValueError, UnicodeError):
                        pass
                if parsed.path == info_path:
                    self.path = "/mod_mu/nodes/901/info" + ("?" + parsed.query if parsed.query else "")
                super().handle_api(method)
            finally:
                self.path = real_path
                self.rfile = original_reader

        def respond(self, status, data, ret=1):
            super().respond(status, data, ret)
            body = getattr(self, "alive_body", None)
            if status == 200 and ret == 1 and type(body) is dict and set(body) == {"data"}:
                rows = body["data"]
                if type(rows) is list:
                    safe = []
                    for row in rows:
                        if type(row) is dict and set(row) == {"ip", "user_id"}:
                            # Store only the synthetic expected claim, never arbitrary input.
                            item = {"user_id": row["user_id"],
                                    "source_matches": row["ip"] == self.fixture.expected_source}
                            labels = getattr(self.fixture, "expected_source_labels", None)
                            if labels is not None:
                                item["source_label"] = labels.get(row["ip"], "unexpected")
                            safe.append(item)
                    self.fixture.record("proxy_alive", rows=safe)

    module.ApiHandler = Handler
    return module


class Forwarder:
    """Adds transport metadata to opaque SSR bytes; no SSR implementation."""
    def __init__(self, fixture, backend, source, tcp_version, mode="valid"):
        self.fixture, self.backend, self.source = fixture, backend, source
        self.tcp_version, self.mode = tcp_version, mode
        self.cancel = threading.Event()
        self.lock = threading.RLock()
        self.connections = set()
        self.counts = {"tcp_headers": 0, "udp_headers": 0}
        self.errors = []
        owner = self

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = False
            daemon_threads = False
            block_on_close = True

            def handle_error(self, request, client_address):
                owner.fail("tcp_handler")

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                owner.tcp(self.request, self.client_address)

        port, reservation = fixture.reserve()
        for reserved in reservation:
            reserved.close()
        self.server = Server(("127.0.0.1", port), Handler)
        self.port = self.server.server_address[1]
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.udp.bind(("127.0.0.1", self.port))
        except BaseException:
            self.udp.close()
            self.server.server_close()
            raise
        self.udp.setblocking(False)
        self.upstreams = {}
        self.tcp_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.udp_thread = threading.Thread(target=self.udp_loop, daemon=True)
        self.tcp_thread.start()
        self.udp_thread.start()

    def fail(self, code):
        if not self.cancel.is_set():
            with self.lock:
                self.errors.append(code)

    def header(self, transport, source_port):
        if self.mode == "missing":
            return b""
        if self.mode == "malformed":
            return (b"PROXY TCP4 invalid 127.0.0.1 1 1\r\n" if transport == "tcp" else
                    SIGNATURE + bytes((0x2f, 0x12, 0, 0)))
        if transport == "tcp" and self.tcp_version == 1:
            return ("PROXY TCP4 " + self.source + " " + self.backend[0] + " "
                    + str(source_port) + " " + str(self.backend[1]) + "\r\n").encode("ascii")
        addresses = (socket.inet_aton(self.source) + socket.inet_aton(self.backend[0])
                     + struct.pack("!HH", source_port, self.backend[1]))
        return SIGNATURE + bytes((0x21, 0x11 if transport == "tcp" else 0x12, 0, 12)) + addresses

    def tcp(self, client, client_peer):
        backend = None
        with self.lock:
            if self.cancel.is_set() or len(self.connections) >= FORWARDING_LIMIT * 2:
                return
            self.connections.add(client)
        try:
            client.settimeout(5)
            backend = socket.create_connection(self.backend, timeout=3)
            backend.settimeout(3)
            with self.lock:
                self.connections.add(backend)
            first = client.recv(16384)
            if not first:
                return
            header = self.header("tcp", client_peer[1])
            if self.mode == "valid" and self.tcp_version == 1:
                # Distinct writes intentionally exercise incremental header input.
                backend.sendall(header[:5])
                time.sleep(0.01)
                backend.sendall(header[5:] + first)
            else:
                # A single write verifies the parser retains following SSR bytes.
                backend.sendall(header + first)
            with self.lock:
                self.counts["tcp_headers"] += 1
            reading = {client: backend, backend: client}
            last = time.monotonic()
            while reading and not self.cancel.is_set() and time.monotonic() - last < 60:
                ready, _, _ = select.select(list(reading), [], [], 0.2)
                for stream in ready:
                    data = stream.recv(16384)
                    target = reading[stream]
                    if data:
                        target.sendall(data)
                        last = time.monotonic()
                    else:
                        del reading[stream]
                        try:
                            target.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
        except (OSError, ValueError):
            # Rejected headers and closing a node intentionally reset streams.
            pass
        finally:
            with self.lock:
                self.connections.discard(client)
                if backend is not None:
                    self.connections.discard(backend)
            if backend is not None:
                backend.close()

    def udp_loop(self):
        try:
            while not self.cancel.is_set():
                sockets = [self.udp, *self.upstreams.values()]
                ready, _, _ = select.select(sockets, [], [], 0.2)
                for stream in ready:
                    if stream is self.udp:
                        data, peer = self.udp.recvfrom(65535)
                        upstream = self.upstreams.get(peer)
                        if upstream is None:
                            if len(self.upstreams) >= FORWARDING_LIMIT:
                                self.fail("udp_capacity")
                                continue
                            upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                            upstream.connect(self.backend)
                            upstream.setblocking(False)
                            self.upstreams[peer] = upstream
                        upstream.send(self.header("udp", peer[1]) + data)
                        with self.lock:
                            self.counts["udp_headers"] += 1
                    else:
                        try:
                            data = stream.recv(65535)
                        except ConnectionRefusedError:
                            continue
                        peer = next(peer for peer, upstream in self.upstreams.items() if upstream is stream)
                        self.udp.sendto(data, peer)
        except (OSError, ValueError):
            self.fail("udp_relay")
        finally:
            for upstream in self.upstreams.values():
                upstream.close()

    def close(self):
        self.cancel.set()
        self.server.shutdown()
        with self.lock:
            connections = list(self.connections)
        for stream in connections:
            try:
                stream.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.server.server_close()
        self.tcp_thread.join(timeout=3)
        self.udp_thread.join(timeout=3)
        self.udp.close()
        require(not self.tcp_thread.is_alive() and not self.udp_thread.is_alive(), "forwarder_cleanup")


class Harness:
    def __init__(self, binary, client, output):
        self.binary, self.client_binary, self.output = binary, client, output
        self.fixtures, self.forwarders = [], []
        self.shared_runtime = None
        self.shared_identity = None
        self.phase = "setup"
        self.result = {"status": "running", "checks": [], "scope": "isolated_runtime_proxy_multi",
                       "mode": "standalone_program", "started": time.time()}
        self.save()

    def save(self):
        save_json(self.output / "result.json", self.result)

    def check(self, name, condition=True, **evidence):
        self.result["checks"].append({"name": name, "status": "passed" if condition else "failed",
                                      "evidence": evidence})
        self.save()
        require(condition, name)

    def fixture(self, node_id, bind, source, ports=None, proxy=True):
        folder = self.output / ("node-" + str(node_id))
        folder.mkdir(mode=0o700)
        module = load_fixture(node_id)
        fixture = module.Fixture(self.binary, self.client_binary, folder)
        fixture.expected_source = source
        fixture.proxy_node_id, fixture.proxy_bind, fixture.proxy_module = node_id, bind, module
        self.fixtures.append(fixture)
        fixture.setup()
        if self.shared_runtime is None:
            self.shared_runtime = fixture.runtime_dir
            self.shared_identity = fixture.runtime_identity
        else:
            # setup created this empty private directory for the new fixture.
            # Discard only that exact directory, then exercise the common
            # RUNTIME_DIR/NODE_ID isolation used by a real multi-node host.
            info = fixture.runtime_dir.lstat()
            require(stat.S_ISDIR(info.st_mode) and not fixture.runtime_dir.is_symlink()
                    and (info.st_dev, info.st_ino) == fixture.runtime_identity,
                    "new_runtime_directory_identity")
            fixture.runtime_dir.rmdir()
            fixture.runtime_dir = self.shared_runtime
            fixture.runtime_identity = self.shared_identity
            fixture.control = self.shared_runtime / str(node_id) / "control.sock"
        fixture.rows = fixture.rows[:2]
        if ports is not None:
            for row, port in zip(fixture.rows, ports):
                row["port"] = port
        fixture.update(users=fixture.rows)
        config = json.loads(fixture.config.read_bytes())
        config["BIND_IPV4"] = bind
        config["RUNTIME_DIR"] = str(self.shared_runtime)
        if proxy is not None:
            config["PROXY_PROTOCOL"] = proxy
        else:
            config.pop("PROXY_PROTOCOL", None)
        save_json(fixture.config, config)
        for reservation in fixture.reservations:
            for stream in reservation:
                stream.close()
        return fixture

    def start(self, fixture, ready=True):
        fixture.runtime = fixture.spawn("runtime", [str(self.binary), "run", "--config", str(fixture.config)],
                                        env=fixture.env)
        if ready:
            fixture.wait(lambda: fixture.ready(users=2, listeners=2), "proxy_runtime_ready")

    def route(self, fixture, row, version, mode="valid"):
        forwarder = Forwarder(fixture, (fixture.proxy_bind, row["port"]),
                              fixture.expected_source, version, mode)
        self.forwarders.append(forwarder)
        return forwarder

    def client(self, fixture, name, row, endpoint):
        original = fixture.profile

        def profile(logical, carrier=None):
            result = original(logical, carrier)
            result.update(server=endpoint[0], port=endpoint[1])
            return result
        fixture.profile = profile
        try:
            return fixture.start_client(name, row)
        finally:
            fixture.profile = original

    def alive(self, fixture, uid, after):
        return any(row["user_id"] == uid and row["source_matches"]
                   for event in fixture.event_list("proxy_alive", after) for row in event["rows"])

    def reject(self, fixture, row, mode, existing):
        self.phase = "reject_" + mode
        fixture.quiet()
        before = (fixture.target_total(), fixture.traffic_total("u"), fixture.traffic_total("d"))
        cursor = fixture.mark()
        forwarder = self.route(fixture, row, 1, mode)
        name = "reject-" + mode
        info = self.client(fixture, name, row, ("127.0.0.1", forwarder.port))
        tcp_rejected = udp_rejected = False
        try:
            fixture.tcp(name, b"must-not-reach-target", wait_for_target=False)
        except (fixture.proxy_module.Failure, OSError, EOFError):
            tcp_rejected = True
        try:
            fixture.udp(name, b"must-not-reach-target", timeout=0.8)
        except (fixture.proxy_module.Failure, OSError, EOFError):
            udp_rejected = True
        fixture.stop(info["process"], seconds=8)
        forwarder.close()
        self.forwarders.remove(forwarder)
        fixture.quiet()
        after = (fixture.target_total(), fixture.traffic_total("u"), fixture.traffic_total("d"))
        alive_rows = [row for event in fixture.event_list("proxy_alive", cursor) for row in event["rows"]]
        self.check(mode + "_header_rejected_without_target_billing_or_alive",
                   tcp_rejected and udp_rejected and before == after and not alive_rows
                   and forwarder.counts["tcp_headers"] > 0 and forwarder.counts["udp_headers"] > 0,
                   tcp_rejected=tcp_rejected, udp_rejected=udp_rejected,
                   target_and_counters_unchanged=before == after,
                   forwarding_attempts=dict(forwarder.counts))
        fixture.echo(existing, "healthy-after-" + mode)

    def execute(self):
        first = self.fixture(901, "127.0.0.2", "198.51.100.31")
        ports = [row["port"] for row in first.rows]
        second = self.fixture(902, "127.0.0.3", "198.51.100.32", ports)
        self.start(first)
        self.start(second)
        pids = first.runtime.pid, second.runtime.pid
        one = self.route(first, first.rows[0], 1)
        two = self.route(second, second.rows[1], 2)
        self.client(first, "v1", first.rows[0], ("127.0.0.1", one.port))
        self.client(second, "v2", second.rows[1], ("127.0.0.1", two.port))
        held = []
        self.phase = "proxy_echo_and_alive"
        for fixture, name, row in [(first, "v1", first.rows[0]), (second, "v2", second.rows[1])]:
            fixture.quiet()
            uid = row["id"]
            uploaded = fixture.traffic_total("u")[uid]
            received = fixture.target_total()[uid]
            cursor = fixture.mark()
            payload = ("tcp-" + name).encode() * 512
            held.append(fixture.tcp(name, payload, keep=True))
            fixture.wait(lambda: self.alive(fixture, uid, cursor), "tcp_claimed_source_reported")
            fixture.wait(lambda: fixture.traffic_total("u")[uid] >= uploaded + len(payload),
                         "tcp_upload_reported")
            fixture.quiet()
            upload_delta = fixture.traffic_total("u")[uid] - uploaded
            target_delta = fixture.target_total()[uid] - received
            self.check(name + "_tcp_echo_claimed_source_and_payload_only_upload",
                       upload_delta == target_delta == len(payload),
                       payload_bytes=len(payload), upload_delta=upload_delta, target_delta=target_delta)
            cursor = fixture.mark()
            fixture.udp(name, ("udp-" + name).encode() * 32)
            fixture.wait(lambda: self.alive(fixture, row["id"], cursor), "udp_claimed_source_reported")
            self.check(name + "_udp_v2_echo_return_path_and_claimed_source_reported")
        self.check("distinct_ids_same_ports_distinct_bind_ips_both_active",
                   first.runtime.poll() is None and second.runtime.poll() is None
                   and first.control != second.control
                   and first.runtime_dir == second.runtime_dir
                   and [r["port"] for r in first.rows] == [r["port"] for r in second.rows],
                   node_ids=[901, 902], same_listener_ports=True, shared_runtime_directory=True,
                   separate_control_endpoints=True)
        self.reject(first, first.rows[0], "missing", held[0])
        self.reject(first, first.rows[0], "malformed", held[0])

        self.phase = "listener_conflict"
        conflict = self.fixture(903, "127.0.0.2", "198.51.100.33", ports)
        self.start(conflict, ready=False)
        conflict.wait(lambda: b"reason=transport_io_AddrInUse" in conflict.logs(), "bind_conflict_observed")
        unhealthy = conflict.health()
        first.echo(held[0], "conflict-preserved-first")
        second.echo(held[1], "conflict-preserved-second")
        self.check("same_bind_ip_and_port_conflict_preserves_both_existing_instances",
                   unhealthy is not None and not unhealthy["ready"] and unhealthy["listeners"] == 0
                   and first.runtime.poll() is None and second.runtime.poll() is None
                   and pids == (first.runtime.pid, second.runtime.pid),
                   bind_conflict_observed=True, previous_processes_preserved=True)
        conflict.stop(conflict.runtime)

        self.phase = "stop_one_instance"
        first.stop(first.runtime)
        second.echo(held[1], "other-instance-stopped")
        second.tcp("v2", b"new-connection-after-other-stop")
        second.udp("v2", b"datagram-after-other-stop")
        self.check("stopping_one_preserves_other_pid_tcp_udp_and_health",
                   second.runtime.poll() is None and second.runtime.pid == pids[1]
                   and second.ready(users=2, listeners=2) is not None and not first.control.exists())

        self.phase = "explicit_off"
        direct = self.fixture(904, "127.0.0.4", "127.0.0.1", ports, proxy=False)
        self.start(direct)
        self.client(direct, "direct", direct.rows[0], (direct.proxy_bind, direct.rows[0]["port"]))
        cursor = direct.mark()
        direct.tcp("direct", b"explicit-off-direct-tcp")
        direct.udp("direct", b"explicit-off-direct-udp")
        direct.wait(lambda: self.alive(direct, direct.rows[0]["id"], cursor), "direct_socket_source_reported")
        self.check("false_proxy_setting_preserves_direct_tcp_udp_and_source",
                   json.loads(direct.config.read_bytes())["PROXY_PROTOCOL"] is False)

        self.phase = "accounting"
        for fixture in (second, direct):
            fixture.quiet()
        for fixture in (first, second, direct):
            self.check("node_" + str(fixture.proxy_node_id) + "_uploads_equal_target_successful_bytes",
                       fixture.traffic_total("u") == fixture.target_total(),
                       user_ids=list(fixture.proxy_module.USER_IDS),
                       uploads=fixture.traffic_total("u"), target_bytes=fixture.target_total())
        self.check("valid_forwarders_processed_both_transports",
                   all(f.counts["tcp_headers"] > 0 and f.counts["udp_headers"] > 0 for f in (one, two)),
                   tcp_versions=[1, 2], udp_version=2)

    def cleanup(self):
        errors = []
        for forwarder in reversed(self.forwarders):
            try:
                forwarder.close()
                if forwarder.errors:
                    errors.append("forwarder_runtime_error")
            except Exception:
                errors.append("forwarder_cleanup")
        for fixture in reversed(self.fixtures):
            try:
                # All exact processes must stop before the common parent is
                # removed; Fixture.cleanup still owns every other resource.
                if self.shared_runtime is not None and fixture.runtime_dir == self.shared_runtime:
                    fixture.runtime_dir = None
                if not fixture.cleanup():
                    errors.append("fixture_cleanup")
                logs = b"\n".join(path.read_bytes() for path in fixture.output.glob("*.log"))
                requests = fixture.event_list("request")
                wire = fixture.event_list("wire_request")
                fixture.check("logs_redact_url_token_and_proxy_credentials",
                              all(secret.encode() not in logs for secret in fixture.sensitive))
                fixture.check("exact_contract_and_brand_user_agent",
                              bool(requests) and all(e["contract"] and e["user_agent"] == fixture.proxy_module.USER_AGENT
                                                     for e in requests)
                              and not fixture.event_list("contract_error")
                              and not fixture.event_list("wire_contract_error"))
                fixture.check("real_node_info_path_observed",
                              any(e["path"] == "/mod_mu/nodes/" + str(fixture.proxy_node_id) + "/info"
                                  for e in wire))
                fixture.result["status"] = "passed" if self.result["status"] == "passed" else "failed"
                fixture.save()
            except Exception:
                errors.append("fixture_final_validation")
        if self.shared_runtime is not None and self.shared_runtime.exists():
            try:
                info = self.shared_runtime.lstat()
                require(stat.S_ISDIR(info.st_mode) and not self.shared_runtime.is_symlink()
                        and (info.st_dev, info.st_ino) == self.shared_identity,
                        "shared_runtime_directory_identity")
                require(all(process.poll() is not None for f in self.fixtures
                            for _, process in f.processes), "owned_process_still_running")
                shutil.rmtree(self.shared_runtime)
            except Exception:
                errors.append("shared_runtime_cleanup")
        self.result["cleanup_errors"] = errors
        self.result["instances"] = [{"node_id": f.proxy_node_id,
                                     "binary_sha256": f.result["binary_sha256"],
                                     "client_sha256": f.result["client_sha256"],
                                     "processes": f.result.get("processes", [])}
                                    for f in self.fixtures]
        return not errors


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Failure("arguments")


def main(harness_type=Harness, result_name="proxy_multi_acceptance"):
    os.umask(0o077)
    harness = None
    output = None
    created = False
    phase = "arguments"

    def terminate(signum, frame):
        raise InterruptedError("acceptance_terminated")

    signal.signal(signal.SIGTERM, terminate)
    try:
        parser = Parser(allow_abbrev=False, add_help=False)
        parser.add_argument("--binary", type=Path, required=True)
        parser.add_argument("--client", type=Path, required=True)
        parser.add_argument("--output", type=Path, required=True)
        args = parser.parse_args()
        phase = "paths"
        output = args.output.absolute()
        require(not output.exists() and not output.is_symlink(), "fresh_output_required")
        for parent in (output.parent, *output.parent.parents):
            info = parent.lstat()
            require(stat.S_ISDIR(info.st_mode) and not parent.is_symlink()
                    and info.st_uid in (0, os.geteuid())
                    and (not info.st_mode & 0o022 or info.st_mode & stat.S_ISVTX), "output_parent_permissions")
        binary, client = args.binary.resolve(strict=True), args.client.resolve(strict=True)
        require(binary.is_file() and client.is_file() and os.access(binary, os.X_OK)
                and os.access(client, os.X_OK), "executables_required")
        output.mkdir(mode=0o700)
        created = True
        harness = harness_type(binary, client, output)
        harness.execute()
        harness.result["status"] = "passed"
    except BaseException as error:
        if harness is not None:
            phase = harness.phase
            harness.result.update(status="failed", failed_stage=phase, failure_type=type(error).__name__)
            # Fixed local Failure values only; no arbitrary exception or stack text.
            known_failures = (Failure, *(f.proxy_module.Failure for f in harness.fixtures))
            if isinstance(error, known_failures):
                harness.result["failure_code"] = str(error)
        elif created:
            save_json(output / "result.json", {"status": "failed", "failed_stage": phase,
                                               "failure_type": type(error).__name__})
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        if harness is not None:
            try:
                cleaned = harness.cleanup()
            except Exception:
                cleaned = False
                harness.result["cleanup_errors"] = ["cleanup_exception"]
            if not cleaned:
                harness.result["status"] = "failed"
                harness.result.setdefault("failed_stage", "cleanup")
            harness.result["finished"] = time.time()
            harness.save()
    passed = harness is not None and harness.result["status"] == "passed"
    print(("PASSED " if passed else "FAILED ") + result_name)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
