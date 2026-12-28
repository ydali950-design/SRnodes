#!/usr/bin/env python3
"""Actual runtime checks with Mihomo TCP and a normal-auth Rust UDP fixture."""
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import threading
import time

from dns_check import (SafeParser, cleanup_fixture, dns_text, executable,
                       launch_runtime, prepare_output, query_question, rewrite_private)
from dns_compare import BacklogBlocker, SynCapture
from run import Failure, Fixture, json_bytes, private_write, recv_exact, require, socks_open, socks_reply


DNS_ADDRESS = "127.0.0.3"
LOOPBACK = {4: "127.0.0.1", 6: "::1"}
NO_ROUTE = "2001:db8::19"
SCOPE = "controlled_loopback_mihomo_tcp_rust_fixture_udp"
UDP_CLIENT_LINE_BYTES = 16384
UDP_CLIENT_PAYLOAD_BYTES = 4096
UDP_CLIENT_ERRORS = frozenset((
    "input_read_failed", "input_too_large", "invalid_input", "unsupported_protocol",
    "unsupported_method", "key_setup_failed", "invalid_payload", "invalid_target",
    "invalid_operation", "authentication_setup_failed", "encode_failed", "invalid_reply",
    "output_failed", "socket_setup_failed", "send_failed", "receive_failed", "configuration_missing"))


def digest(payload):
    return hashlib.sha256(payload).hexdigest()


def failure_code(error):
    code = str(error) if isinstance(error, Failure) else "fixture_operation_failed"
    return code if (len(code) <= 128 and code.isascii()
                    and all(char.isalnum() or char == "_" for char in code)) else "fixture_operation_failed"


class DualDnsServer:
    """Declared A/AAAA answers, NODATA, silence, or explicitly released replies."""
    def __init__(self, fixture):
        self.fixture, self.answers = fixture, {}
        self.lock = threading.RLock()
        self.cancel = threading.Event()
        self.errors, self.pending = [], []
        self.stream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.thread = None
        try:
            self.stream.bind((DNS_ADDRESS, 53))
            self.stream.settimeout(0.2)
            self.thread = threading.Thread(target=self.loop, daemon=True)
            self.thread.start()
        except BaseException:
            self.stream.close()
            raise

    def set(self, name, label, a=("127.0.0.1",), aaaa=("::1",), gate=False):
        # None means no reply; () is a successful empty answer. TTL is zero so
        # an observed lack of queries after mutation must come from association reuse.
        with self.lock:
            self.answers[name] = {"label": label, "a": a, "aaaa": aaaa, "gate": gate}

    def send(self, packet, peer, label, kind, delayed):
        require(self.stream.sendto(packet, peer) == len(packet), "dns_reply_short_write")
        self.fixture.record("dns_reply", test=label, qtype=kind, delayed=delayed)

    def release(self):
        with self.lock:
            pending, self.pending = self.pending, []
            for answer in self.answers.values():
                answer["gate"] = False
        for packet, peer, label, kind in pending:
            self.send(packet, peer, label, kind, True)
        return len(pending)

    def loop(self):
        while not self.cancel.is_set():
            try:
                data, peer = self.stream.recvfrom(4097)
            except socket.timeout:
                continue
            except OSError:
                if not self.cancel.is_set():
                    self.errors.append("dns_receive_failed")
                return
            try:
                ident, flags, name, kind, qclass, question = query_question(data)
                with self.lock:
                    answer = self.answers.get(name)
                    recognized = answer is not None and qclass == 1 and kind in (1, 28)
                    label = answer["label"] if answer else "unknown"
                    values = answer["a" if kind == 1 else "aaaa"] if recognized else ()
                    gated = bool(recognized and answer["gate"])
                    self.fixture.record("dns_query", resolver="dual", test=label, qtype=kind,
                                        recognized=recognized, response_sent=values is not None and not gated,
                                        answer_count=len(values) if values is not None else 0,
                                        gated=gated)
                    if values is None:
                        continue
                    family = socket.AF_INET if kind == 1 else socket.AF_INET6
                    encoded = [socket.inet_pton(family, value) for value in values]
                    body = b"".join(b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 0, len(value))
                                    + value for value in encoded)
                    packet = struct.pack("!6H", ident, 0x8400 | (flags & 0x0100)
                                         | (0 if recognized else 3), 1, len(encoded), 0, 0) + question + body
                    if gated:
                        require(len(self.pending) < 128, "dns_pending_limit")
                        self.pending.append((packet, peer, label, kind))
                    else:
                        self.send(packet, peer, label, kind, False)
            except Exception as error:
                self.errors.append(failure_code(error))

    def close(self):
        self.cancel.set()
        self.stream.close()
        if self.thread:
            self.thread.join(timeout=3)
            if self.thread.is_alive():
                self.errors.append("dns_thread_alive")
        return not self.errors


class DualTarget:
    """TCP/UDP listeners sharing one port; records only lengths, hashes and IDs."""
    def __init__(self, fixture, label, tcp_families=(4, 6), silent_udp=()):
        self.fixture, self.label = fixture, label
        self.cancel = threading.Event()
        self.lock = threading.RLock()
        self.sockets, self.threads, self.connections = [], [], set()
        self.errors, self.sources = [], {}
        self.silent_udp = set(silent_udp)
        self.port = 0
        try:
            pending = []
            for family in (4, 6):
                listener = self.socket(family, socket.SOCK_STREAM)
                listener.bind((LOOPBACK[family], self.port))
                self.port = listener.getsockname()[1]
                # Keep the disabled family's socket bound but not listening.
                # This reserves the exact port while still producing refusal.
                if family in tcp_families:
                    listener.listen(32)
                    pending.append((self.tcp_loop, listener, family))
                udp = self.socket(family, socket.SOCK_DGRAM)
                udp.bind((LOOPBACK[family], self.port))
                pending.append((self.udp_loop, udp, family))
            for target, stream, family in pending:
                self.start(target, stream, family)
        except BaseException:
            self.close()
            raise

    def socket(self, family, kind):
        stream = socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6, kind)
        self.sockets.append(stream)
        if family == 6:
            stream.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        stream.settimeout(0.2)
        return stream

    def start(self, target, *args):
        thread = threading.Thread(target=target, args=args, daemon=True)
        with self.lock:
            self.threads.append(thread)
        thread.start()

    def source(self, family, peer):
        with self.lock:
            key = (family, peer)
            if key not in self.sources:
                self.sources[key] = len(self.sources) + 1
            return self.sources[key]

    def received(self, transport, family, peer, data):
        self.fixture.target_received(1101, transport, len(data))
        self.fixture.record("sequential_target", target=self.label, transport=transport,
                            family=family, source_id=self.source(family, peer),
                            bytes=len(data), sha256=digest(data))

    def tcp_loop(self, listener, family):
        while not self.cancel.is_set():
            try:
                stream, peer = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                if not self.cancel.is_set():
                    self.errors.append("target_accept_failed")
                return
            if self.cancel.is_set():
                stream.close()
                return
            stream.settimeout(0.2)
            with self.lock:
                self.connections.add(stream)
            self.fixture.record("sequential_accept", target=self.label, family=family,
                                source_id=self.source(family, peer))
            self.start(self.tcp_connection, stream, peer, family)

    def tcp_connection(self, stream, peer, family):
        try:
            while not self.cancel.is_set():
                try:
                    data = stream.recv(32768)
                except socket.timeout:
                    continue
                if not data:
                    return
                self.received("tcp", family, peer, data)
                stream.sendall(data)
        except (ConnectionResetError, BrokenPipeError):
            pass
        except OSError:
            if not self.cancel.is_set():
                self.errors.append("target_tcp_failed")
        finally:
            stream.close()
            with self.lock:
                self.connections.discard(stream)

    def udp_loop(self, stream, family):
        while not self.cancel.is_set():
            try:
                data, peer = stream.recvfrom(65535)
                self.received("udp", family, peer, data)
                if family not in self.silent_udp:
                    require(stream.sendto(data, peer) == len(data), "target_udp_short_write")
            except socket.timeout:
                continue
            except OSError:
                if not self.cancel.is_set():
                    self.errors.append("target_udp_failed")
                return
            except Exception as error:
                self.errors.append(failure_code(error))
                return

    def close(self):
        self.cancel.set()
        with self.lock:
            streams = list(self.connections)
        for stream in self.sockets + streams:
            stream.close()
        # Join accept loops first, then take a second snapshot for a connection
        # thread whose creation overlapped the initial cancellation snapshot.
        for _ in range(2):
            with self.lock:
                threads = list(self.threads)
            for thread in threads:
                thread.join(timeout=3)
        if any(thread.is_alive() for thread in threads):
            self.errors.append("target_thread_alive")
        return not self.errors


class HeaderCapture:
    """Bounded Linux loopback header evidence; never retains packet payload."""
    def __init__(self, protocol, port, addresses):
        self.protocol, self.port = protocol, port
        self.addresses = {(4 if ":" not in address else 6,
                           socket.inet_pton(socket.AF_INET if ":" not in address else socket.AF_INET6,
                                            address)) for address in addresses}
        self.cancel = threading.Event()
        self.lock = threading.RLock()
        self.flows, self.observed, self.errors = {}, [], []
        self.kernel_drops = None
        self.stream = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0003))
        self.thread = None
        try:
            self.stream.bind(("lo", 0x0003))
            self.stream.settimeout(0.1)
            self.thread = threading.Thread(target=self.loop, daemon=True)
            self.thread.start()
        except BaseException:
            self.stream.close()
            raise

    def loop(self):
        packets = 0
        try:
            while True:
                try:
                    data, address = self.stream.recvfrom(160)
                except socket.timeout:
                    if self.cancel.is_set():
                        return
                    continue
                packets += 1
                require(packets <= 100000, "header_capture_packet_limit")
                if len(address) != 5 or address[0] != "lo" or address[3] != 0x0304 or not data:
                    continue
                family = data[0] >> 4
                if family == 4 and address[1] == 0x0800 and len(data) >= 20:
                    offset, protocol = (data[0] & 15) * 4, data[9]
                    source, destination = data[12:16], data[16:20]
                    if (family, destination) not in self.addresses or protocol != self.protocol:
                        continue
                    total, fragments = struct.unpack_from("!H2xH", data, 2)
                    require(20 <= offset <= 60 and fragments & 0x3fff == 0 and total >= offset + 8,
                            "header_capture_ipv4_invalid")
                elif family == 6 and address[1] == 0x86dd and len(data) >= 40:
                    offset, protocol = 40, data[6]
                    source, destination = data[8:24], data[24:40]
                    if (family, destination) not in self.addresses or protocol != self.protocol:
                        continue
                    total = 40 + struct.unpack_from("!H", data, 4)[0]
                    require(total >= 48, "header_capture_ipv6_invalid")
                else:
                    continue
                require(offset + 8 <= min(len(data), total), "header_capture_transport_boundary")
                source_port, destination_port = struct.unpack_from("!HH", data, offset)
                if destination_port != self.port:
                    continue
                if protocol == socket.IPPROTO_TCP:
                    require(offset + 20 <= min(len(data), total), "header_capture_tcp_boundary")
                    if data[offset + 13] & 0x12 != 0x02:
                        continue
                    identity = (family, source, source_port, struct.unpack_from("!I", data, offset + 4)[0])
                else:
                    identity = (family, source, source_port)
                with self.lock:
                    if identity not in self.flows:
                        require(len(self.flows) < 128, "header_capture_flow_limit")
                        self.flows[identity] = len(self.flows) + 1
                    self.observed.append({"at": time.monotonic(), "family": family,
                                          "flow_id": self.flows[identity]})
                    require(len(self.observed) <= 10000, "header_capture_observation_limit")
        except Exception as error:
            self.errors.append(failure_code(error))
        finally:
            try:
                _, self.kernel_drops = struct.unpack("=II", self.stream.getsockopt(0x0107, 6, 8))
                if self.kernel_drops:
                    self.errors.append("header_capture_kernel_drop")
            except Exception:
                self.errors.append("header_capture_statistics_failed")

    def snapshot(self):
        with self.lock:
            return list(self.observed)

    def close(self):
        self.cancel.set()
        if self.thread:
            self.thread.join(timeout=3)
            if self.thread.is_alive():
                self.stream.close()
                self.thread.join(timeout=1)
                self.errors.append("header_capture_thread_alive")
        self.stream.close()
        return not self.errors


def udp_client_response(line):
    """Validate the example's exact stdout schema without logging its contents."""
    require(isinstance(line, bytes) and 0 < len(line) <= UDP_CLIENT_LINE_BYTES
            and line.endswith(b"\n") and line.count(b"\n") == 1, "udp_client_response_line")

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "udp_client_response_duplicate_field")
            result[key] = value
        return result

    try:
        response = json.loads(line, object_pairs_hook=unique_object)
    except (ValueError, UnicodeError):
        raise Failure("udp_client_response_json") from None
    require(isinstance(response, dict) and isinstance(response.get("status"), str),
            "udp_client_response_schema")
    status = response["status"]
    if status in ("ready", "sent", "timeout"):
        require(set(response) == {"status"}, "udp_client_response_schema")
    elif status == "error":
        require(set(response) == {"status", "reason"} and isinstance(response["reason"], str)
                and response["reason"] in UDP_CLIENT_ERRORS, "udp_client_response_error_schema")
    elif status == "received":
        require(set(response) == {"status", "family", "port", "payload_hex"}
                and type(response["family"]) is int and response["family"] in (4, 6)
                and type(response["port"]) is int and 1 <= response["port"] <= 65535,
                "udp_client_response_address")
        encoded = response["payload_hex"]
        require(isinstance(encoded, str) and len(encoded) <= UDP_CLIENT_PAYLOAD_BYTES * 2
                and len(encoded) % 2 == 0 and re.fullmatch(r"[0-9a-f]*", encoded) is not None,
                "udp_client_response_payload")
    else:
        raise Failure("udp_client_response_status")
    return response


class DomainUdp:
    """One normal-auth Rust client process/socket; original domains stay intact."""
    def __init__(self, fixture, binary):
        self.fixture, self.process, self.closed = fixture, None, False
        self.buffer = bytearray()
        lives = fixture.result.setdefault("udp_client_lifecycle", [])
        self.lifecycle = {"association": len(lives) + 1, "ready": False, "closed": False,
                          "required_kill": False, "exit_code": None}
        lives.append(self.lifecycle)
        name = "udp-domain-client-" + str(self.lifecycle["association"])
        stderr = (fixture.output / (name + ".stderr.log")).open("xb")
        fixture.streams.append(stderr)
        try:
            self.process = subprocess.Popen([str(binary)], stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=stderr, close_fds=True, bufsize=0)
            fixture.processes.append((name, self.process))
            fixture.streams.extend((self.process.stdin, self.process.stdout))
            os.set_blocking(self.process.stdin.fileno(), False)
            os.set_blocking(self.process.stdout.fileno(), False)
            row = fixture.rows[0]
            require(row["is_multi_user"] == 0, "udp_client_requires_ordinary_user")
            reply = self.request({"server_port": row["port"], "method": row["method"],
                "password": row["passwd"], "protocol": row["protocol"], "user_id": row["id"]})
            require(reply == {"status": "ready"}, "udp_client_not_ready")
            self.lifecycle["ready"] = True
        except BaseException:
            try:
                self.close()
            except BaseException:
                pass
            raise

    def write(self, value, deadline):
        data = json_bytes(value) + b"\n"
        require(len(data) <= UDP_CLIENT_LINE_BYTES, "udp_client_request_size")
        offset = 0
        while offset < len(data):
            require(self.process.poll() is None, "udp_client_exited_before_request")
            remaining = deadline - time.monotonic()
            require(remaining > 0, "udp_client_write_timeout")
            _, writable, _ = select.select([], [self.process.stdin], [], remaining)
            require(bool(writable), "udp_client_write_timeout")
            try:
                count = os.write(self.process.stdin.fileno(), data[offset:])
            except BlockingIOError:
                continue
            except OSError:
                raise Failure("udp_client_write_failed") from None
            require(count > 0, "udp_client_write_failed")
            offset += count

    def request(self, value, seconds=4):
        require(not self.closed, "udp_client_already_closed")
        deadline = time.monotonic() + seconds
        self.write(value, deadline)
        while b"\n" not in self.buffer:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "udp_client_response_timeout")
            readable, _, _ = select.select([self.process.stdout], [], [], remaining)
            require(bool(readable), "udp_client_response_timeout")
            try:
                data = os.read(self.process.stdout.fileno(), UDP_CLIENT_LINE_BYTES + 1)
            except BlockingIOError:
                continue
            except OSError:
                raise Failure("udp_client_read_failed") from None
            require(bool(data), "udp_client_response_eof")
            self.buffer.extend(data)
            require(len(self.buffer) <= UDP_CLIENT_LINE_BYTES, "udp_client_response_size")
        line, rest = bytes(self.buffer).split(b"\n", 1)
        self.buffer.clear()
        require(not rest, "udp_client_unexpected_extra_output")
        reply = udp_client_response(line + b"\n")
        if reply["status"] == "error":
            self.lifecycle["reported_error"] = reply["reason"]
            raise Failure("udp_client_" + reply["reason"])
        return reply

    def send(self, domain, port, payload):
        require(len(payload) <= UDP_CLIENT_PAYLOAD_BYTES, "udp_client_payload_size")
        reply = self.request({"op": "send", "domain": domain, "port": port, "payload_hex": payload.hex()})
        require(reply == {"status": "sent"}, "udp_client_send_response")

    def next_packet(self, seconds):
        timeout_ms = round(seconds * 1000)
        require(1 <= timeout_ms <= 30000, "udp_client_receive_timeout_range")
        reply = self.request({"op": "receive", "timeout_ms": timeout_ms}, seconds=seconds + 2)
        require(reply["status"] in ("received", "timeout"), "udp_client_receive_response")
        return reply

    def receive(self, port, payload, timeout=8):
        reply = self.next_packet(timeout)
        require(reply["status"] == "received", "udp_client_target_response_timeout")
        require(reply["port"] == port and bytes.fromhex(reply["payload_hex"]) == payload,
                "udp_client_target_response_payload")
        return reply["family"]

    def silent(self, seconds=0.6):
        return self.next_packet(seconds)["status"] == "timeout"

    def close(self):
        if self.closed:
            return
        self.closed = True
        if self.process is None:
            return
        alive = self.process.poll() is None
        self.lifecycle["alive_before_close"] = alive
        try:
            if alive:
                try:
                    self.write({"op": "close"}, time.monotonic() + 4)
                finally:
                    self.process.stdin.close()
            self.process.wait(timeout=4)
            require(alive, "udp_client_exited_before_close")
            require(self.process.returncode == 0, "udp_client_exit_code")
            require(not self.buffer and not os.read(self.process.stdout.fileno(), UDP_CLIENT_LINE_BYTES + 1),
                    "udp_client_unexpected_close_output")
            self.lifecycle["closed"] = True
        finally:
            if self.process.poll() is None:
                self.lifecycle["required_kill"] = True
                self.process.kill()
                self.process.wait(timeout=5)
            self.lifecycle["exit_code"] = self.process.poll()
            self.process.stdin.close()
            self.process.stdout.close()


def product_send_evidence(text, port, first_length, second_length):
    """Only parse the exact strace 6.13 sendto forms observed in this fixture.

    The caller supplies the product's private trace, not a socket probe. Unknown
    target-related syntax or split syscall lines cannot establish this evidence.
    """
    prefix = r"\s*(\d+)\s+(\d+\.\d+) sendto\((\d+), \"\"\.\.\., (\d+), (?:0|MSG_NOSIGNAL), "
    v6 = re.compile(prefix + r'\{sa_family=AF_INET6, sin6_port=htons\(' + str(port)
                    + r'\), sin6_flowinfo=htonl\(0\), inet_pton\(AF_INET6, "'
                    + re.escape(NO_ROUTE) + r'", &sin6_addr\), sin6_scope_id=0\}, 28\)'
                    + r' = -1 ENETUNREACH \(Network is unreachable\)')
    v4 = re.compile(prefix + r'\{sa_family=AF_INET, sin_port=htons\(' + str(port)
                    + r'\), sin_addr=inet_addr\("127\.0\.0\.1"\)\}, 16\) = (\d+)')
    events, unknown = [], set()
    for line in text.splitlines():
        if "<unfinished ...>" in line or "resumed>" in line:
            unknown.add("split_syscall_trace_requires_verified_parser")
            continue
        six, four = v6.fullmatch(line), v4.fullmatch(line)
        if six:
            events.append({"family": 6, "length": int(six[4]), "result": "ENETUNREACH",
                           "at": float(six[2])})
        elif four:
            events.append({"family": 4, "length": int(four[4]), "result": int(four[5]),
                           "at": float(four[2])})
        elif NO_ROUTE in line or "htons(" + str(port) + ")" in line:
            unknown.add("unknown_product_target_syscall_format")
    expected = [(6, first_length, "ENETUNREACH"), (4, first_length, first_length),
                (4, second_length, second_length)]
    actual = [(event["family"], event["length"], event["result"]) for event in events]
    ordered = all(left["at"] <= right["at"] for left, right in zip(events, events[1:]))
    # Unknown lines may explain a missing event, never an observed replay,
    # wrong length/result, or reversed order. Check the known subsequence first.
    cursor = 0
    compatible = ordered
    for event in actual:
        while cursor < len(expected) and expected[cursor] != event:
            cursor += 1
        if cursor == len(expected):
            compatible = False
            break
        cursor += 1
    if not compatible:
        status, reason = "failed", "product_send_sequence_mismatch"
    elif unknown:
        status, reason = "not_covered", sorted(unknown)[0]
    elif actual == expected:
        status, reason = "passed", "exact_product_first_send_error_then_success"
    else:
        status, reason = "failed", "product_send_sequence_mismatch"
    return {"status": status, "reason": reason,
            "events": [{key: value for key, value in event.items() if key != "at"} for event in events],
            "chronological": ordered, "unknown_formats": sorted(unknown)}


def product_connect_evidence(text, port):
    """Match actual strace 6.13 nonblocking connect/close output, not SYN timing.

    The IPv4 attempt's descriptor must close successfully before the IPv6
    connect enters. Descriptors can be reused, so ignore closes before that
    exact IPv4 connect and allow unrelated API sockets in between.
    """
    prefix = r"\s*(\d+)\s+(\d+\.\d+) connect\((\d+), "
    suffix = r" = -1 EINPROGRESS \(Operation now in progress\)"
    v4 = re.compile(prefix + r'\{sa_family=AF_INET, sin_port=htons\(' + str(port)
                    + r'\), sin_addr=inet_addr\("127\.0\.0\.2"\)\}, 16\)' + suffix)
    v6 = re.compile(prefix + r'\{sa_family=AF_INET6, sin6_port=htons\(' + str(port)
                    + r'\), sin6_flowinfo=htonl\(0\), inet_pton\(AF_INET6, "::1", '
                    + r'&sin6_addr\), sin6_scope_id=0\}, 28\)' + suffix)
    closed = re.compile(r"\s*(\d+)\s+(\d+\.\d+) close\((\d+)\)\s+= 0")
    events, closes, close_gaps, unknown = [], [], [], set()
    for position, line in enumerate(text.splitlines()):
        if "<unfinished ...>" in line or "resumed>" in line:
            unknown.add("split_connect_trace_requires_verified_parser")
            if re.search(r"\bclose\b", line):
                descriptor = re.search(r"close\((\d+)\)", line)
                close_gaps.append({"position": position, "fd": int(descriptor[1]) if descriptor else None})
            continue
        four, six, close = v4.fullmatch(line), v6.fullmatch(line), closed.fullmatch(line)
        if four or six:
            match = four or six
            events.append({"family": 4 if four else 6, "fd": int(match[3]),
                           "at": float(match[2]), "position": position})
        elif close:
            closes.append({"fd": int(close[3]), "at": float(close[2]), "position": position})
        elif "htons(" + str(port) + ")" in line:
            unknown.add("unknown_product_connect_format")
        elif " close(" in line:
            unknown.add("unknown_product_close_format")
            descriptor = re.search(r"close\((\d+)\)", line)
            close_gaps.append({"position": position, "fd": int(descriptor[1]) if descriptor else None})
    families = [event["family"] for event in events]
    ordered = all(left["at"] <= right["at"] for left, right in zip(events, events[1:]))
    compatible = families in ([], [4], [6], [4, 6]) and ordered
    closed_before = False
    unexplained_missing_close = False
    if families == [4, 6] and ordered:
        first, second = events
        closed_before = any(close["fd"] == first["fd"]
                            and first["position"] < close["position"] < second["position"]
                            and first["at"] <= close["at"] <= second["at"] for close in closes)
        # An unknown connect or an unrelated split call cannot explain the
        # absent close. Only an unknown close of this descriptor in this exact
        # interval can leave its lifetime unproven instead of already wrong.
        possible_close_gap = any(first["position"] < gap["position"] < second["position"]
                                 and gap["fd"] in (None, first["fd"]) for gap in close_gaps)
        unexplained_missing_close = not closed_before and not possible_close_gap
    if not compatible or unexplained_missing_close:
        status, reason = "failed", "product_connect_sequence_mismatch"
    elif unknown:
        status, reason = "not_covered", sorted(unknown)[0]
    elif families == [4, 6] and closed_before:
        status, reason = "passed", "preferred_socket_closed_before_fallback_connect"
    else:
        status, reason = "failed", "product_connect_sequence_mismatch"
    return {"status": status, "reason": reason, "connect_families": families,
            "preferred_closed_before_fallback": closed_before, "chronological": ordered,
            "unknown_formats": sorted(unknown)}


class ProductTrace:
    """Attach only to this Fixture's child; retain raw output as private evidence."""
    def __init__(self, fixture, transport="udp"):
        require(transport in ("tcp", "udp"), "product_trace_transport")
        self.fixture, self.process = fixture, None
        self.closed = False
        self.transport = transport
        self.path = fixture.output / (transport + "-product.strace")
        tracer = shutil.which("strace")
        require(tracer is not None, "strace_required")
        # O_EXCL/NOFOLLOW reserves the file before strace opens it; output is a
        # new root-private directory and no payload strings are requested.
        private_write(self.path, b"")
        try:
            calls = "connect,close" if transport == "tcp" else "sendto,sendmsg"
            self.process = fixture.spawn(transport + "-product-trace", [tracer, "-f", "-ttt", "-s", "0",
                "--trace=" + calls, "--attach=" + str(fixture.runtime.pid),
                "--output=" + str(self.path)])
            fixture.wait(self.attached, "product_trace_attached_all_threads", seconds=8)
            fixture.check("product_" + transport + "_trace_attached_to_owned_runtime",
                          attached_threads=self.thread_count)
        except BaseException:
            self.close()
            raise

    def attached(self):
        require(self.process.poll() is None, "product_trace_exited_before_attach")
        tasks = list((Path("/proc") / str(self.fixture.runtime.pid) / "task").iterdir())
        ready = []
        for task in tasks:
            try:
                rows = dict(line.split(":", 1) for line in (task / "status").read_text().splitlines()
                            if ":" in line)
            except FileNotFoundError:
                return False
            ready.append(rows.get("TracerPid", "").strip() == str(self.process.pid))
        self.thread_count = len(ready)
        return bool(ready) and all(ready)

    def close(self):
        if self.closed:
            return
        self.closed = True
        if self.process is not None:
            alive_before_stop = self.process.poll() is None
            lifecycle = {"transport": self.transport, "alive_before_stop": alive_before_stop,
                         "required_kill": False}
            self.fixture.result.setdefault("product_trace_lifecycle", []).append(lifecycle)
            try:
                if alive_before_stop:
                    # Verified against the real runtime on strace 6.13: SIGINT
                    # detaches all threads, returns -SIGINT, and leaves it alive.
                    self.process.send_signal(signal.SIGINT)
                    try:
                        self.process.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        lifecycle["required_kill"] = True
                        self.process.kill()
                        self.process.wait(timeout=5)
                        raise Failure("product_trace_required_kill") from None
                else:
                    self.process.wait(timeout=1)
            finally:
                lifecycle["exit_code"] = self.process.poll()
            require(alive_before_stop, "product_trace_exited_before_evidence_finished")
            require(self.process.returncode == -signal.SIGINT, "product_trace_unexpected_exit_code")
            require(self.fixture.runtime.poll() is None, "runtime_exited_during_trace_detach")
            self.fixture.wait(self.detached, "product_trace_detached_all_threads", seconds=5)
            lifecycle["all_threads_detached"] = True

    def detached(self):
        tasks = list((Path("/proc") / str(self.fixture.runtime.pid) / "task").iterdir())
        for task in tasks:
            try:
                rows = dict(line.split(":", 1) for line in (task / "status").read_text().splitlines()
                            if ":" in line)
            except FileNotFoundError:
                return False
            if rows.get("TracerPid", "").strip() != "0":
                return False
        return bool(tasks)

    def read(self):
        self.close()
        require(self.path.stat().st_size <= 8 * 1024 * 1024, "product_trace_size_limit")
        return self.path.read_text(encoding="ascii")

    def evidence(self, port, first_length, second_length):
        require(self.transport == "udp", "product_trace_evidence_transport")
        return product_send_evidence(self.read(), port, first_length, second_length)

    def connect_evidence(self, port):
        require(self.transport == "tcp", "product_trace_evidence_transport")
        return product_connect_evidence(self.read(), port)


def tcp_echo(fixture, domain, target, payload, keep=False):
    host = domain.encode("ascii")
    stream, retained, stage = None, False, "connect"

    def enter(value):
        nonlocal stage
        stage = value
        fixture.record("sequential_tcp_stage", case=fixture.phase, stage=stage,
                       client_exit_code=fixture.client_info["sequential"]["process"].poll())

    try:
        enter("connect")
        stream = socket.create_connection(("127.0.0.1", fixture.client_info["sequential"]["port"]), timeout=12)
        started = time.monotonic()
        stream.settimeout(12)
        enter("negotiation_send")
        stream.sendall(b"\x05\x01\x00")
        enter("negotiation_receive")
        require(recv_exact(stream, 2) == b"\x05\x00", "socks_negotiation")
        enter("request_send")
        stream.sendall(b"\x05\x01\x00\x03" + bytes((len(host),)) + host + struct.pack("!H", target.port))
        enter("reply_receive")
        socks_reply(stream)
        enter("payload_send")
        stream.sendall(payload)
        enter("payload_receive")
        require(recv_exact(stream, len(payload)) == payload, "sequential_tcp_payload")
        if keep:
            fixture.streams.append(stream)
            retained = True
        return (time.monotonic() - started) * 1000, stream if keep else None
    except BaseException as error:
        evidence = {"case": fixture.phase, "stage": stage, "error_type": type(error).__name__,
                    "client_exit_code": fixture.client_info["sequential"]["process"].poll()}
        fixture.record("sequential_tcp_failure", **evidence)
        fixture.result.setdefault("tcp_failures", []).append(evidence)
        fixture.save()
        raise
    finally:
        if stream is not None and not retained:
            stream.close()


def target_events(fixture, target, transport, after=-1):
    return [event for event in fixture.event_list("sequential_target", after)
            if event["target"] == target.label and event["transport"] == transport]


def questions(fixture, label, after=-1):
    return [event for event in fixture.event_list("dns_query", after) if event["test"] == label]


def accounting(fixture, label):
    expected = fixture.target_total()
    fixture.wait(lambda: fixture.traffic_total() == expected, label + "_upload_report", seconds=12)
    fixture.check(label + "_successful_payload_bytes_exactly_once",
                  fixture.traffic_total() == expected, upload=fixture.traffic_total(), target_bytes=expected)


class Acceptance:
    def __init__(self, fixture, preference, dns, targets, captures, udp_client):
        self.f, self.preference, self.dns = fixture, preference, dns
        self.family = 4 if preference == "ipv4" else 6
        self.other = 10 - self.family
        self.targets, self.captures = targets, captures
        self.qtype = 1 if self.family == 4 else 28
        self.other_qtype = 28 if self.family == 4 else 1
        self.expected_upload = 0
        self.udp_client = udp_client

    def target(self, label, **kwargs):
        target = DualTarget(self.f, label, **kwargs)
        self.targets.append(target)
        return target

    def domain(self, label, **kwargs):
        name = label.replace("_", "-") + ".fixture.test"
        self.dns.set(name, label, **kwargs)
        return name

    def capture(self, protocol, port, addresses):
        capture = HeaderCapture(protocol, port, addresses)
        self.captures.append(capture)
        return capture

    def finish_capture(self, capture):
        valid = capture.close()
        self.captures.remove(capture)
        observations = capture.snapshot()
        self.f.result.setdefault("header_captures", []).append({"valid": valid,
            "kernel_drops": capture.kernel_drops, "errors": list(capture.errors),
            "families": sorted({event["family"] for event in observations}),
            "flows": len({event["flow_id"] for event in observations})})
        self.f.save()
        require(valid, "capture_evidence_invalid")
        return observations

    def prove_udp(self, target, label, domain, family, payload, association=None):
        owned = association is None
        association = association or DomainUdp(self.f, self.udp_client)
        marker = self.f.mark()
        try:
            association.send(domain, target.port, payload)
            response_family = association.receive(target.port, payload)
            events = target_events(self.f, target, "udp", marker)
            self.f.check(label, response_family == family and len(events) == 1
                         and events[0]["family"] == family and events[0]["sha256"] == digest(payload),
                         family=family, received_packets=len(events), payload_bytes=len(payload))
            self.expected_upload += len(payload)
            return events[0]
        finally:
            if owned:
                association.close()

    def preference_cases(self):
        for mode in ("both", "nodata", "silent"):
            label = "tcp_" + mode
            self.f.phase = label
            target = self.target(label)
            options = {}
            if mode != "both":
                options["a" if self.family == 4 else "aaaa"] = () if mode == "nodata" else None
            domain = self.domain(label, **options)
            marker = self.f.mark()
            elapsed, _ = tcp_echo(self.f, domain, target, label.encode())
            events = target_events(self.f, target, "tcp", marker)
            query = questions(self.f, label, marker)
            expected = self.family if mode == "both" else self.other
            self.f.check(label + "_ordered_actual_target",
                         bool(events) and all(event["family"] == expected for event in events)
                         and sum(event["bytes"] for event in events) == len(label.encode())
                         and bool(query) and query[0]["qtype"] == self.qtype
                         and (all(event["qtype"] == self.qtype for event in query) if mode == "both"
                              else any(event["qtype"] == self.other_qtype for event in query)),
                         family=expected, query_types=[event["qtype"] for event in query], echo_ms=elapsed)
            self.expected_upload += len(label.encode())
            if mode == "silent":
                self.f.check("silent_preferred_dns_fault_actually_hit",
                             any(event["qtype"] == self.qtype and not event["response_sent"] for event in query))
        for mode in ("both", "nodata"):
            label = "udp_" + mode
            target = self.target(label)
            options = {"a" if self.family == 4 else "aaaa": ()} if mode == "nodata" else {}
            domain = self.domain(label, **options)
            self.prove_udp(target, label + "_ordered_actual_target", domain,
                           self.family if mode == "both" else self.other, label.encode())
            query = questions(self.f, label)
            self.f.check(label + "_dns_preference_preserved", bool(query) and query[0]["qtype"] == self.qtype
                         and (all(event["qtype"] == self.qtype for event in query) if mode == "both"
                              else any(event["qtype"] == self.other_qtype for event in query)),
                         query_types=[event["qtype"] for event in query])

    def refused(self):
        self.f.phase = "tcp_refused_first_family"
        target = self.target("refused", tcp_families=(self.other,))
        domain = self.domain("refused")
        capture = self.capture(socket.IPPROTO_TCP, target.port, LOOPBACK.values())
        elapsed, _ = tcp_echo(self.f, domain, target, b"refusal-fallback-once")
        observations = self.finish_capture(capture)
        first = [event for event in observations if event["family"] == self.family]
        second = [event for event in observations if event["family"] == self.other]
        events = target_events(self.f, target, "tcp")
        self.f.check("tcp_refused_family_syn_precedes_fallback_success",
                     bool(first) and bool(second) and first[0]["at"] < second[0]["at"]
                     and bool(events) and all(event["family"] == self.other for event in events)
                     and sum(event["bytes"] for event in events) == len(b"refusal-fallback-once"),
                     preferred_syn_flows=len({event["flow_id"] for event in first}),
                     fallback_syn_flows=len({event["flow_id"] for event in second}), echo_ms=elapsed,
                     kernel_drops=capture.kernel_drops)
        self.expected_upload += len(b"refusal-fallback-once")

    def blackhole(self):
        if self.family != 4:
            return
        self.f.phase = "tcp_ipv4_blackhole"
        target = self.target("blackhole", tcp_families=(6,))
        domain = self.domain("blackhole", a=("127.0.0.2",))
        blocker = BacklogBlocker(target.port)
        capture, trace = None, None
        try:
            self.f.check("blackhole_fault_proven_before_product_request", probe_ms=blocker.probe_ms)
            trace = ProductTrace(self.f, "tcp")
            capture = SynCapture(target.port)
            elapsed, _ = tcp_echo(self.f, domain, target, b"blackhole-fallback-once")
            valid = capture.close()
            flows, drops = len(capture.seen), capture.kernel_drops
            capture = None
            require(valid, "blackhole_capture_invalid")
            events = target_events(self.f, target, "tcp")
            self.f.check("blackhole_actual_product_syn_and_ipv6_success",
                         flows == 1 and bool(events) and all(event["family"] == 6 for event in events)
                         and sum(event["bytes"] for event in events) == len(b"blackhole-fallback-once"),
                         blocked_syn_flows=flows, kernel_drops=drops, echo_ms=elapsed)
            self.expected_upload += len(b"blackhole-fallback-once")
            evidence = trace.connect_evidence(target.port)
            self.f.result["tcp_product_syscalls"] = evidence
            self.f.save()
            if evidence["status"] == "not_covered":
                self.f.result["not_covered"].append({"case": "tcp_blackhole_serial_socket_lifetime",
                    "reason": evidence["reason"], "required_followup": "verify_actual_product_trace_format"})
                self.f.save()
            else:
                self.f.check("tcp_blackhole_first_socket_closed_before_fallback_connect",
                             evidence["status"] == "passed", **evidence)
            blocker.prove_blocked(target.port)
            self.f.check("blackhole_fault_still_present_after_fallback", probe_ms=blocker.probe_ms)
        finally:
            try:
                if trace is not None:
                    trace.close()
            finally:
                try:
                    if capture is not None:
                        require(capture.close(), "blackhole_capture_cleanup")
                finally:
                    blocker.close()

    def association(self):
        self.f.phase = "udp_association_identity"
        target = self.target("association")
        same = self.domain("same_target")
        other = self.domain("different_original_name")
        capture = self.capture(socket.IPPROTO_UDP, self.f.rows[0]["port"], ("127.0.0.1",))
        association = DomainUdp(self.f, self.udp_client)
        try:
            first = self.prove_udp(target, "udp_first_target_selected", same, self.family, b"first", association)
            marker = self.f.mark()
            self.dns.set(same, "same_target", a=() if self.family == 4 else ("127.0.0.1",),
                         aaaa=() if self.family == 6 else ("::1",))
            second = self.prove_udp(target, "udp_changed_dns_keeps_selected_target", same, self.family,
                                    b"same-domain-new-answer", association)
            self.f.check("udp_same_original_target_keeps_socket_without_dns_query",
                         first["source_id"] == second["source_id"]
                         and bool(questions(self.f, "same_target"))
                         and not questions(self.f, "same_target", marker))
            third = self.prove_udp(target, "udp_other_original_target_delivered", other, self.family,
                                   b"other-domain-same-address", association)
            self.f.check("udp_different_original_names_have_distinct_target_sockets",
                         first["source_id"] != third["source_id"]
                         and bool(questions(self.f, "different_original_name", marker)))
            observations = self.finish_capture(capture)
            self.f.check("udp_target_identity_checked_with_one_authenticated_transport",
                         len({event["flow_id"] for event in observations}) == 1,
                         transport_flows=len({event["flow_id"] for event in observations}),
                         kernel_drops=capture.kernel_drops)
        finally:
            association.close()

    def no_reply(self):
        self.f.phase = "udp_success_without_reply"
        target = self.target("no_reply", silent_udp=(self.family,))
        domain = self.domain("no_reply")
        association = DomainUdp(self.f, self.udp_client)
        try:
            for payload in (b"accepted-no-reply-first", b"accepted-no-reply-second"):
                association.send(domain, target.port, payload)
                self.f.wait(lambda: any(event["sha256"] == digest(payload)
                                        for event in target_events(self.f, target, "udp")), "silent_target_received")
                require(association.silent(), "silent_target_unexpected_response")
                self.expected_upload += len(payload)
            events = target_events(self.f, target, "udp")
            query = questions(self.f, "no_reply")
            self.f.check("udp_success_without_reply_never_changes_target_or_socket",
                         len(events) == 2 and all(event["family"] == self.family for event in events)
                         and len({event["source_id"] for event in events}) == 1
                         and bool(query) and all(event["qtype"] == self.qtype for event in query), received_packets=len(events))
        finally:
            association.close()

    def empty(self):
        self.f.phase = "udp_empty_first_payload"
        target = self.target("empty")
        domain = self.domain("empty")
        association = DomainUdp(self.f, self.udp_client)
        try:
            first = self.prove_udp(target, "udp_zero_byte_payload_reaches_target_and_returns",
                                   domain, self.family, b"", association)
            require(first["bytes"] == 0, "empty_udp_target_evidence")
            marker = self.f.mark()
            self.dns.set(domain, "empty", a=() if self.family == 4 else ("127.0.0.1",),
                         aaaa=() if self.family == 6 else ("::1",))
            second = self.prove_udp(target, "udp_after_empty_success_stays_selected", domain, self.family,
                                    b"after-empty-success", association)
            self.f.check("udp_zero_byte_success_locks_target_and_socket",
                         first["source_id"] == second["source_id"]
                         and bool(questions(self.f, "empty")) and not questions(self.f, "empty", marker),
                         zero_length_datagrams=1)
        finally:
            association.close()

    def no_route(self):
        if self.family != 6:
            return
        self.f.phase = "udp_ipv6_unroutable_first_address"
        target = self.target("no_route")
        domain = self.domain("no_route", aaaa=(NO_ROUTE,))
        association = DomainUdp(self.f, self.udp_client)
        trace = None
        try:
            trace = ProductTrace(self.f)
            first = self.prove_udp(target, "udp_unroutable_preference_reaches_ipv4_once", domain, 4,
                                   b"unroutable-first-write", association)
            marker = self.f.mark()
            second = self.prove_udp(target, "udp_after_fallback_keeps_ipv4", domain, 4,
                                    b"after-fallback", association)
            query = questions(self.f, "no_route")
            self.f.check("udp_no_route_dns_order_and_selected_socket_preserved",
                         bool(query) and query[0]["qtype"] == 28
                         and any(event["qtype"] == 1 for event in query)
                         and not questions(self.f, "no_route", marker)
                         and first["source_id"] == second["source_id"],
                         query_types=[event["qtype"] for event in query])
            evidence = trace.evidence(target.port, len(b"unroutable-first-write"), len(b"after-fallback"))
            self.f.result["udp_product_syscalls"] = evidence
            self.f.save()
            if evidence["status"] == "not_covered":
                self.f.result["not_covered"].append({"case": "udp_product_enetunreach_evidence",
                    "reason": evidence["reason"], "required_followup": "verify_actual_product_trace_format"})
                self.f.save()
            else:
                self.f.check("udp_actual_product_enetunreach_precedes_single_ipv4_write",
                             evidence["status"] == "passed", **evidence)
        finally:
            if trace is not None:
                trace.close()
            association.close()

    def cancel_late_dns(self):
        self.f.phase = "cancel_before_late_dns"
        accounting(self.f, "before_cancel")
        self.f.quiet()
        before = (self.f.target_total(), self.f.traffic_total(), self.f.traffic_total("d"))
        target = self.target("cancelled")
        domain = self.domain("cancelled", gate=True)
        association = DomainUdp(self.f, self.udp_client)
        marker = self.f.mark()
        try:
            association.send(domain, target.port, b"cancelled-before-dns-completes")
            hits = self.f.wait(lambda: questions(self.f, "cancelled", marker), "cancel_dns_fault_hit")
            require(all(event["gated"] and not event["response_sent"] for event in hits), "cancel_dns_gate_evidence")
            revision = self.f.health()["config_revision"]
            generation = self.f.update(users=[])
            self.f.wait(lambda: self.f.seen(generation) and self.f.ready(users=0, listeners=0, after_revision=revision),
                        "cancel_account_retirement_applied")
            retired = self.f.mark()
            released = self.dns.release()
            require(released > 0, "cancel_late_dns_reply_not_sent")
            require(association.silent(seconds=1.0), "cancel_late_udp_reply_received")
            self.f.quiet()
            after = (self.f.target_total(), self.f.traffic_total(), self.f.traffic_total("d"))
            replies = [event for event in self.f.event_list("dns_reply", retired)
                       if event["test"] == "cancelled" and event["delayed"]]
            self.f.check("cancelled_account_late_dns_never_sends_or_bills_payload",
                         bool(replies) and before == after and not target_events(self.f, target, "udp", marker),
                         gated_questions=len(hits), delayed_replies=len(replies), counters_unchanged=before == after)
        finally:
            association.close()
        self.f.restore()

    def execute(self):
        self.preference_cases()
        self.refused()
        self.blackhole()
        accounting(self.f, "tcp_and_family_order")
        self.association()
        self.no_reply()
        self.empty()
        self.no_route()
        accounting(self.f, "udp_associations")
        self.cancel_late_dns()
        self.f.check("runtime_healthy_after_all_faults", bool(self.f.ready()))
        accounting(self.f, "final")
        self.f.check("final_upload_matches_explicit_successful_test_payloads",
                     self.f.target_total() == {1101: self.expected_upload, 1102: 0}
                     and self.f.traffic_total() == {1101: self.expected_upload, 1102: 0},
                     expected_payload_bytes=self.expected_upload, reported=self.f.traffic_total())


def run_round(binary, client, output, preference, udp_client):
    output.mkdir(mode=0o700)
    fixture = Fixture(binary, client, output)
    fixture.result.update(preference=preference, not_covered=[], scope=SCOPE,
                          udp_client_sha256=hashlib.sha256(udp_client.read_bytes()).hexdigest(),
                          clients={"tcp": "mihomo", "udp": "rust_authenticated_fixture"})
    servers, targets, captures = [], [], []
    cleanup_errors = []
    try:
        fixture.setup()
        config = json.loads(fixture.config.read_bytes())
        config.update(OUTBOUND_PREFERENCE=preference, DNS1=DNS_ADDRESS, DNS2=DNS_ADDRESS)
        rewrite_private(fixture.config, json_bytes(config))
        private_write(fixture.config.with_name("DNS.toml"), dns_text(DNS_ADDRESS))
        servers.append(DualDnsServer(fixture))
        for reservation in fixture.reservations:
            for stream in reservation:
                stream.close()
        launch_runtime(fixture, "runtime")
        fixture.start_client("sequential", fixture.rows[0], require_running=True)
        fixture.check("outbound_preference_configuration_exact",
                      json.loads(fixture.config.read_bytes())["OUTBOUND_PREFERENCE"] == preference,
                      preference=preference)
        Acceptance(fixture, preference, servers[0], targets, captures, udp_client).execute()
        fixture.result["status"] = "passed"
    except BaseException as error:
        fixture.result.update(status="failed", failed_stage=fixture.phase,
                              failure_type=type(error).__name__, failure_code=failure_code(error))
    finally:
        old_term = signal.signal(signal.SIGTERM, signal.SIG_IGN)
        old_int = signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            owned_processes = []
            if fixture.runtime is not None:
                owned_processes.append(("runtime", fixture.runtime))
            owned_processes.extend(("mihomo", info["process"]) for info in fixture.client_info.values())
            lifecycle = [{"role": role, "alive_before_cleanup": process.poll() is None}
                         for role, process in owned_processes]
            for evidence in lifecycle:
                if not evidence["alive_before_cleanup"]:
                    cleanup_errors.append(evidence["role"] + "_exited_before_cleanup")
            for capture in captures:
                try:
                    if not capture.close():
                        cleanup_errors.append("capture_cleanup_failed")
                except Exception:
                    cleanup_errors.append("capture_cleanup_exception")
            try:
                cleanup_fixture(fixture, servers)
            except Exception:
                cleanup_errors.append("fixture_cleanup_exception")
            for evidence, (_, process) in zip(lifecycle, owned_processes):
                evidence["exit_code"] = process.poll()
                if evidence["exit_code"] != 0:
                    cleanup_errors.append(evidence["role"] + "_unexpected_exit_code")
            fixture.result["owned_process_lifecycle"] = lifecycle
            udp_lifecycle = fixture.result.get("udp_client_lifecycle", [])
            if fixture.result["status"] == "passed" and not udp_lifecycle:
                cleanup_errors.append("udp_client_lifecycle_missing")
            for evidence in udp_lifecycle:
                if (not evidence["ready"] or not evidence["closed"]
                        or not evidence.get("alive_before_close") or evidence["required_kill"]
                        or evidence["exit_code"] != 0):
                    cleanup_errors.append("udp_client_lifecycle_failed")
            for target in targets:
                try:
                    if not target.close():
                        cleanup_errors.extend(target.errors)
                except Exception:
                    cleanup_errors.append("target_cleanup_exception")
            try:
                logs = b"\n".join(path.read_bytes() for path in output.glob("runtime*.stderr.log"))
                fixture.check("runtime_logs_redact_ipv6_and_target_addresses",
                              all(value.encode() not in logs for value in ("::1", NO_ROUTE)))
            except Exception:
                cleanup_errors.append("additional_redaction_failed")
            fixture.result["sequential_cleanup_errors"] = cleanup_errors
            if cleanup_errors:
                fixture.result.update(status="failed", cleanup_completed=False)
            elif fixture.result["status"] == "passed" and fixture.result["not_covered"]:
                fixture.result["status"] = "passed_with_limitations"
            fixture.save()
        finally:
            signal.signal(signal.SIGTERM, old_term)
            signal.signal(signal.SIGINT, old_int)
    return fixture.result


def main():
    os.umask(0o077)
    output, rounds = None, []
    failed = False

    def terminate(signum, frame):
        raise InterruptedError("sequential_acceptance_termination")

    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    try:
        parser = SafeParser(allow_abbrev=False, add_help=False)
        for name in ("binary", "client", "output"):
            parser.add_argument("--" + name, type=Path, required=True)
        parser.add_argument("--udp-client", dest="udp_client", type=Path, required=True)
        args = parser.parse_args()
        binary, client = executable(args.binary), executable(args.client)
        udp_client = executable(args.udp_client)
        output = prepare_output(args.output)
        for preference in ("ipv4", "ipv6"):
            result = run_round(binary, client, output / preference, preference, udp_client)
            rounds.append(result)
            if result["status"] == "failed":
                failed = True
                break
    except BaseException:
        failed = True
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        incomplete = any(result.get("not_covered") for result in rounds)
        failed = failed or len(rounds) != 2 or any(not result.get("cleanup_completed") for result in rounds)
        status = "failed" if failed else "passed_with_limitations" if incomplete else "passed"
        if output is not None:
            try:
                private_write(output / "sequential.json", json.dumps({"status": status, "rounds": rounds,
                    "scope": SCOPE,
                    "clients": {"tcp": "mihomo", "udp": "rust_authenticated_fixture"},
                    "limitations": ["not_public_network_validation", "not_a_performance_benchmark",
                                    "mihomo_domain_udp_not_supported_by_tested_client_path",
                                    "product_errno_requires_product_trace_not_an_independent_probe"]}, indent=2))
            except Exception:
                failed, status = True, "failed"
    print(status.upper() + " sequential_fallback_acceptance")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
