#!/usr/bin/env python3
"""Passive, loopback-only record-boundary evidence for immediate bulk TCP.

No packet injection, TLS authentication, decryption, pcap file or payload output.
Linux constants: x/sys/unix zerrors_linux.go and ztypes_linux.go, packet(7).
IP/TCP layouts: RFC 791 section 3.1 and RFC 9293 sections 3.1 / 3.4.
Record grammar: rust-ssr-obfs/src/lib.rs::record_length, not a new decoder.
"""
import math
import hashlib
import os
from pathlib import Path
import re
import signal
import socket
import stat
import struct
import sys
import threading
import time

from run import Failure, Fixture, SafeParser, json_bytes, private_write, require


ETH_P_ALL = 0x0003
ETH_P_IP = 0x0800
ARPHRD_LOOPBACK = 0x0304
SOL_PACKET = 0x0107
PACKET_STATISTICS = 6
SO_RCVBUFFORCE = 0x21  # Linux amd64 x/sys/unix/zerrors_linux_amd64.go.
SOCKET_BUFFER_BYTES = 32 * 1024 * 1024
MAX_CAPTURE_BYTES = 64 * 1024 * 1024
MAX_OBSERVED_BYTES = 256 * 1024 * 1024
MAX_PACKETS = 250_000
MAX_FLOW_BYTES = 2 * 1024 * 1024
MAX_FLOWS = 128
SEQ_MASK = (1 << 32) - 1
PROFILES = ("chacha", "aes256", "host", "protocol")
MAX_ATTEMPTS = 100
MAX_ATTEMPT_INTERVAL_SECONDS = 5.0
MAX_RUNTIME_LOG_BYTES = 8 * 1024 * 1024

# Exact Display strings read from the runtime error enums, not prefix matching.
# Unknown/new values remain redacted and unclassified. IO names are the exact
# std::io::ErrorKind Debug variants read from the Rust standard-library source.
TRANSPORT_REASONS = frozenset(b"""
transport_cancelled transport_timed_out transport_identity_invalid
transport_policy_denied transport_audit_denied transport_limit_exceeded
transport_header_invalid transport_state_invalid transport_empty_input
runtime_operation_cancelled runtime_operation_timeout runtime_dns_initialization_failed
runtime_dns_target_invalid runtime_dns_lookup_failed runtime_audit_expression_unsupported
runtime_audit_compile_failed runtime_audit_execution_failed runtime_resource_limit_exceeded
runtime_rate_invalid runtime_proxy_header_invalid runtime_proxy_header_too_large
runtime_proxy_header_unsupported runtime_proxy_header_io_failed
runtime_session_configuration_invalid runtime_session_listener_changed
runtime_session_identity_unmapped runtime_session_identity_changed
runtime_session_generation_mismatch runtime_session_limit_exceeded
runtime_session_not_authenticated runtime_session_input_finished
runtime_session_closed runtime_session_input_truncated
""".split()) | frozenset(b"runtime_session_obfs:" + reason for reason in b"""
obfs_method_unsupported obfs_key_invalid obfs_options_invalid obfs_input_too_large
obfs_record_invalid obfs_hello_invalid obfs_authentication_failed obfs_timestamp_rejected
obfs_replay_rejected obfs_replay_cache_full obfs_random_unavailable
obfs_shared_state_unavailable obfs_handshake_not_ready obfs_input_truncated
obfs_receive_closed obfs_session_closed
""".split()) | frozenset(b"runtime_session_cipher:" + reason for reason in b"""
ssr_cipher_method_unsupported ssr_cipher_key_length_invalid ssr_cipher_iv_length_invalid
ssr_cipher_password_too_large ssr_cipher_input_too_large ssr_cipher_datagram_truncated
ssr_cipher_random_failed ssr_cipher_block_invalid ssr_cipher_stream_exhausted
""".split()) | frozenset(b"runtime_session_auth:" + reason for reason in b"""
ssr_auth_config_invalid ssr_auth_iv_length_invalid ssr_auth_input_too_large
ssr_auth_frame_invalid ssr_auth_verification_failed ssr_auth_timestamp_invalid
ssr_auth_connection_rejected ssr_auth_client_capacity ssr_auth_principal_capacity
ssr_auth_generation_mismatch ssr_auth_state_unavailable ssr_auth_not_authenticated
ssr_auth_session_closed ssr_auth_random_failed
""".split()) | frozenset(b"transport_io_" + kind for kind in b"""
NotFound PermissionDenied ConnectionRefused ConnectionReset HostUnreachable
NetworkUnreachable ConnectionAborted NotConnected AddrInUse AddrNotAvailable
NetworkDown BrokenPipe AlreadyExists WouldBlock NotADirectory IsADirectory
DirectoryNotEmpty ReadOnlyFilesystem FilesystemLoop StaleNetworkFileHandle
InvalidInput InvalidData TimedOut WriteZero StorageFull NotSeekable QuotaExceeded
FileTooLarge ResourceBusy ExecutableFileBusy Deadlock CrossesDevices TooManyLinks
InvalidFilename ArgumentListTooLong Interrupted Unsupported UnexpectedEof
OutOfMemory InProgress Other Uncategorized
""".split())
DAEMON_REASONS = TRANSPORT_REASONS | frozenset(b"""
daemon_listener_task_failed daemon_health_task_failed daemon_startup_timed_out
daemon_shutdown_timed_out daemon_generation_exhausted daemon_status_unavailable
runtime_account_publication_failed runtime_account_registry_closed
runtime_report_state_unavailable runtime_report_identity_invalid
api_client_initialization_failed api_request_cancelled api_request_timeout
api_connection_failed api_transport_failed api_response_too_large api_response_invalid
api_response_rejected api_request_invalid node_configuration_shape_invalid
node_configuration_field_missing node_configuration_value_invalid
node_configuration_limit_exceeded node_configuration_duplicate_identity
node_configuration_policy_invalid node_configuration_template_invalid
node_configuration_cipher_unsupported node_configuration_protocol_unsupported
node_configuration_obfs_unsupported node_configuration_relay_unsupported
node_configuration_ss_listener_unsupported node_configuration_parameter_unsupported
runtime_host_unsupported runtime_config_io_failed runtime_config_too_large
runtime_config_json_invalid runtime_config_limits_invalid runtime_host_path_invalid
runtime_host_file_invalid runtime_host_permissions_invalid runtime_health_already_running
runtime_health_path_conflict runtime_health_io_failed runtime_health_timeout
runtime_health_response_invalid runtime_health_state_unavailable
""".split())
CONNECTION_ERROR_LINE = re.compile(
    rb"event=connection_failures stage=(tcp_accept|tcp_capacity|tcp_session) "
    rb"count=([1-9][0-9]{0,19}) reason=([^\r\n ]+)\n")
# Exact ConnectionStage::code values; never infer stages from arbitrary text.
CONNECTION_SUMMARY_STAGES = frozenset(b"""
tcp_accept tcp_capacity tcp_session tcp_setup proxy_header handshake audit
target_dns target_connect tcp_relay tcp_idle udp_relay udp_idle diagnostics
""".split())
CONNECTION_CANCELLED_REASONS = frozenset((b"transport_cancelled", b"runtime_operation_cancelled"))
CONNECTION_SUMMARY_LINE = re.compile(
    rb"event=connection_summary stage=([^\r\n ]+) outcome=(failure|closed|cancelled) "
    rb"count=([1-9][0-9]{0,19}) timed_count=(0|[1-9][0-9]{0,19}) "
    rb"elapsed_ms_total=(0|[1-9][0-9]{0,38}) elapsed_ms_max=(0|[1-9][0-9]{0,19}) "
    rb"reason=([^\r\n ]+)\n")
DAEMON_ERROR_LINE = re.compile(
    rb"event=runtime_error stage=(configuration_preserved|account_restriction_rejected|node_status) "
    rb"reason=([^\r\n ]+)\n")


def attempt_interval(value):
    """Bound the additional idle time; never include argument text in errors."""
    try:
        seconds = float(value) if len(value) <= 32 else math.nan
    except ValueError:
        raise ValueError("attempt_interval_invalid") from None
    if not math.isfinite(seconds) or not 0 <= seconds <= MAX_ATTEMPT_INTERVAL_SECONDS:
        raise ValueError("attempt_interval_invalid")
    return seconds


def attempt_count(value):
    if re.fullmatch(r"[1-9][0-9]{0,2}", value) is None or int(value) > MAX_ATTEMPTS:
        raise ValueError("attempt_count_invalid")
    return int(value)


def diagnostic_parser():
    parser = SafeParser(allow_abbrev=False, add_help=False)
    for flag in ("--binary", "--client", "--output"):
        parser.add_argument(flag, required=True, type=Path)
    parser.add_argument("--attempt-interval-seconds", type=attempt_interval, default=0.0)
    parser.add_argument("--profile", choices=("aes256",))
    parser.add_argument("--attempts", type=attempt_count, default=40)
    parser.add_argument("--receiver", type=Path)
    parser.add_argument("--reference-root", type=Path)
    return parser


def sample_schedule(profile, count):
    require(profile in (None, "aes256") and type(count) is int and 1 <= count <= MAX_ATTEMPTS,
            "sample_selection_invalid")
    profiles = PROFILES if profile is None else (profile,)
    return tuple(profiles[number % len(profiles)] for number in range(count))


def capture_budget_exceeded(evidence):
    return bool({"capture_limit_exceeded", "receive_limit_exceeded", "flow_count_limit"}
                .intersection(evidence.get("errors", []))) or any(
        "flow_byte_limit" in flow["capture_errors"] for flow in evidence["flows"])


def classify_connection_summary(line):
    """Validate one daemon aggregate; it cannot identify a single connection."""
    unknown = {"classification": "unrecognized_summary", "event": "connection_summary",
               "attribution": "aggregate_unattributed"}
    match = CONNECTION_SUMMARY_LINE.fullmatch(line) if len(line) <= 4096 else None
    if not match or match[1] not in CONNECTION_SUMMARY_STAGES:
        return unknown
    stage, outcome, reason = match[1], match[2], match[7]
    count, timed, total, maximum = (int(match[index]) for index in range(3, 7))
    if (not count <= (1 << 64) - 1 or not timed <= count
            or not total <= (1 << 128) - 1 or not maximum <= (1 << 64) - 1):
        return unknown
    if (timed == 0 and (total != 0 or maximum != 0)) or not maximum <= total <= timed * maximum:
        return unknown
    overflow = reason == b"connection_diagnostics_overflow"
    if stage == b"diagnostics" or overflow:
        if not (stage == b"diagnostics" and overflow and outcome == b"failure" and timed == 0):
            return unknown
    else:
        if reason not in TRANSPORT_REASONS:
            return unknown
        expected_outcome = (b"closed" if reason == b"transport_empty_input" else
                            b"cancelled" if reason in CONNECTION_CANCELLED_REASONS else b"failure")
        if outcome != expected_outcome:
            return unknown
    return {"classification": "fixed_connection_summary", "event": "connection_summary",
            "stage": stage.decode("ascii"), "outcome": outcome.decode("ascii"),
            "reason": reason.decode("ascii"), "count": count, "timed_count": timed,
            "elapsed_ms_total": total, "elapsed_ms_max": maximum,
            "count_scope": "unclassified_overflow" if overflow else "per_stage_outcome_reason",
            "attribution": "aggregate_unattributed"}


def classify_runtime_line(line):
    """Return only reviewed fixed codes; never serialize unknown log content."""
    if not line.endswith(b"\n"):
        return {"classification": "incomplete_line"}
    if line.startswith(b"event=connection_summary"):
        return classify_connection_summary(line)
    if line.startswith((b"event=connection_failures", b"event=runtime_error")):
        if len(line) <= 4096:
            match = CONNECTION_ERROR_LINE.fullmatch(line)
            if match and match[3] in TRANSPORT_REASONS and int(match[2]) <= (1 << 64) - 1:
                return {"classification": "fixed_error", "event": "connection_failures",
                        "stage": match[1].decode("ascii"), "reason": match[3].decode("ascii"),
                        "reported_failure_count": int(match[2])}
            match = DAEMON_ERROR_LINE.fullmatch(line)
            if match and match[2] in DAEMON_REASONS:
                return {"classification": "fixed_error", "event": "runtime_error",
                        "stage": match[1].decode("ascii"), "reason": match[2].decode("ascii")}
        return {"classification": "unrecognized_error"}
    return None


def annotate_runtime_errors(logs, attempts):
    """Byte-window observation is not proof of a log line's connection owner."""
    for attempt in attempts:
        attempt.update(runtime_errors=[], runtime_fixed_reasons=[],
                       runtime_error_observation="none_observed")
    result = {"status": "complete", "bytes": len(logs), "unattributed": [],
              "other_complete_lines": 0, "attribution": "byte_window_only",
              "connection_error_rate_limit_seconds": 1,
              "reported_count_scope": "accumulated_failures_not_per_reason",
              "reported_count_scope_applies_to": "connection_failures",
              "connection_summary_interval_seconds": 5,
              "connection_summary_attribution": "aggregate_unattributed",
              "absent_error_does_not_prove_success": True}
    if len(logs) > MAX_RUNTIME_LOG_BYTES:
        result["status"] = "runtime_log_limit_exceeded"
        return result
    previous_end = 0
    for attempt in attempts:
        window = attempt["runtime_log_window"]
        if not previous_end <= window["start"] <= window["end"] <= len(logs):
            result["status"] = "runtime_log_windows_invalid"
            return result
        previous_end = window["end"]
    offset = 0
    lines = logs.split(b"\n")
    for index, body in enumerate(lines):
        line = body + b"\n" if index < len(lines) - 1 else body
        if not line:
            continue
        end = offset + len(line)
        event = classify_runtime_line(line)
        if event is None:
            result["other_complete_lines"] += 1
        else:
            event.update(byte_start=offset, byte_end=end)
            owner = next((attempt for attempt in attempts
                          if event["classification"] != "incomplete_line"
                          and event.get("event") != "connection_summary"
                          and attempt["runtime_log_window"]["start"] <= offset
                          and end <= attempt["runtime_log_window"]["end"]), None)
            if owner is not None:
                owner["runtime_errors"].append(event)
            else:
                event["after_attempt"] = next((attempt["attempt"] for attempt in reversed(attempts)
                                               if attempt["runtime_log_window"]["end"] <= offset), None)
                event["before_attempt"] = next((attempt["attempt"] for attempt in attempts
                                                if end <= attempt["runtime_log_window"]["start"]), None)
                result["unattributed"].append(event)
        offset = end
    for attempt in attempts:
        attempt["runtime_fixed_reasons"] = sorted({event["reason"] for event in attempt["runtime_errors"]
                                                   if event["classification"] == "fixed_error"})
        if attempt["runtime_errors"]:
            attempt["runtime_error_observation"] = (
                "fixed_errors_observed" if all(event["classification"] == "fixed_error"
                                               for event in attempt["runtime_errors"])
                else "includes_unclassified_errors")
    return result


def record_boundaries(data, complete):
    """Inspect only contiguous bytes from TCP stream offset zero.

    Unknown header values and record bodies never enter the returned object.
    Valid framing does not establish successful authentication or decryption.
    """
    offset, phase, records = 0, "Hello", []
    while offset < len(data):
        if len(data) - offset < 5:
            return records, {"offset": offset, "phase": phase,
                             "classification": "truncated_record_header"}
        kind, major, minor, size = struct.unpack_from("!BBBH", data, offset)
        expected_type, expected_minor = {
            "Hello": (22, 1), "ChangeCipherSpec": (20, 3),
            "Finished": (22, 3), "Application": (23, 3),
        }[phase]
        classification = None
        if kind != expected_type:
            classification = "unexpected_record_type"
        elif (major, minor) != (3, expected_minor):
            classification = "unexpected_record_version"
        elif ((phase == "Hello" and size < 4)
              or (phase == "ChangeCipherSpec" and size != 1)
              or (phase == "Finished" and not 10 <= size <= 255)):
            classification = "invalid_record_length"
        elif offset + 5 + size > len(data):
            classification = "truncated_record_body"
        if classification:
            return records, {"offset": offset, "phase": phase,
                             "classification": classification}
        records.append({"offset": offset, "phase": phase,
                        "type": {20: "change_cipher_spec", 22: "handshake", 23: "application"}[kind],
                        "version": "3." + str(expected_minor), "length": size})
        offset += 5 + size
        phase = {"Hello": "ChangeCipherSpec", "ChangeCipherSpec": "Finished",
                 "Finished": "Application", "Application": "Application"}[phase]
    if complete and phase != "Application":
        return records, {"offset": offset, "phase": phase,
                         "classification": "incomplete_handshake"}
    return records, None


class Flow:
    def __init__(self, number, key, syn):
        self.number, self.key, self.syn = number, key, syn
        self.base = (syn + 1) & SEQ_MASK
        self.segments = []
        self.end_offsets = set()
        self.client_fin_offsets = set()
        self.server_fin_observed = False
        self.server_rst_observed = False
        self.server_ack_offsets = set()
        self.syn_copies = 0
        self.errors = set()

    def offset(self, sequence):
        return (sequence - self.base) & SEQ_MASK

    def add(self, sequence, flags, payload):
        offset = self.offset((sequence + bool(flags & 2)) & SEQ_MASK)
        if offset + len(payload) > MAX_FLOW_BYTES:
            self.errors.add("flow_byte_limit")
            return
        if payload:
            self.segments.append((offset, payload))
        if flags & (1 | 4):
            self.end_offsets.add(offset + len(payload))
        if flags & 1:
            self.client_fin_offsets.add(offset + len(payload))

    def server_end(self, flags, acknowledgment):
        # Only terminal flags and client-relative ACK metadata are retained.
        self.server_fin_observed |= bool(flags & 1)
        self.server_rst_observed |= bool(flags & 4)
        if flags & 16:
            self.server_ack_offsets.add(self.offset(acknowledgment))

    def summary(self, retained=None):
        # Sort and merge arbitrary TCP fragmentation and retransmissions. Compare
        # every overlapping byte, including duplicates delivered twice on lo.
        pieces, duplicate_bytes, conflict = [], 0, None
        for start, payload in sorted(self.segments, key=lambda item: item[0]):
            if not pieces or start > pieces[-1][0] + len(pieces[-1][1]):
                pieces.append((start, bytearray(payload)))
                continue
            base, data = pieces[-1]
            relative = start - base
            overlap = min(len(payload), len(data) - relative)
            duplicate_bytes += overlap
            if data[relative:relative + overlap] != payload[:overlap]:
                first = next(index for index in range(overlap)
                             if data[relative + index] != payload[index])
                conflict = start + first if conflict is None else min(conflict, start + first)
            data.extend(payload[overlap:])
        gaps, end = [], 0
        for start, data in pieces:
            if start > end:
                gaps.append({"offset": end, "length": start - end})
            end = start + len(data)
        if len(self.end_offsets) > 1:
            self.errors.add("conflicting_client_end_offsets")
        if self.end_offsets:
            terminal = max(self.end_offsets)
            if terminal < end:
                self.errors.add("data_after_client_end")
        else:
            terminal = 0
        # A FIN only closes the server's sending direction. A server RST ends
        # the connection without requiring the client to send another FIN/RST.
        complete = bool(self.end_offsets) or self.server_rst_observed
        if not complete:
            self.errors.add("client_end_not_observed")
        for acknowledged in self.server_ack_offsets:
            # ACK consumes the client's FIN sequence number, but that is not a
            # missing data byte. Only subtract a FIN actually seen in this flow.
            if acknowledged - 1 in self.client_fin_offsets:
                acknowledged -= 1
            terminal = max(terminal, acknowledged)
        if terminal > end:
            gaps.append({"offset": end, "length": terminal - end})
        if conflict is not None:
            self.errors.add("overlapping_bytes_conflict")
        if gaps:
            self.errors.add("tcp_sequence_gap")
        prefix = pieces[0][1] if pieces and pieces[0][0] == 0 else b""
        records, framing_error = record_boundaries(prefix, complete)
        first_error = framing_error
        if conflict is not None:
            first_error = {"offset": conflict, "classification": "overlapping_bytes_conflict"}
        elif gaps and (first_error is None
                       or first_error["classification"] in ("truncated_record_header", "truncated_record_body")
                       or gaps[0]["offset"] <= first_error["offset"]):
            first_error = {"offset": gaps[0]["offset"], "classification": "tcp_sequence_gap"}
        if first_error is None and self.errors:
            first_error = {"offset": None, "classification": sorted(self.errors)[0]}
        if self.errors:
            status = "capture_invalid"
        elif framing_error:
            status = "record_boundary_error"
        else:
            status = "record_boundaries_valid"
        result = {"flow": self.number, "status": status, "records": records,
                  "first_error": first_error, "sequence_gaps": gaps,
                  "capture_errors": sorted(self.errors), "syn_observed": True,
                  "client_end_observed": bool(self.end_offsets),
                  "server_fin_observed": self.server_fin_observed,
                  "server_rst_observed": self.server_rst_observed,
                  "connection_end_observed": complete,
                  "contiguous_bytes": len(prefix), "duplicate_bytes": duplicate_bytes,
                  "duplicate_syn_packets": max(0, self.syn_copies - 1)}
        if retained is not None and not self.errors and prefix:
            retained[self.number] = bytearray(prefix)
        self.segments.clear()
        return result


class Capture:
    def __init__(self, ports):
        self.ports = frozenset(ports)
        self.lock = threading.Lock()
        self.stop_requested = threading.Event()
        self.checkpoints = []
        self.flows = []
        self.by_key = {}
        self.by_tuple = {}
        self.errors = set()
        self.received_bytes = self.received_packets = self.selected_packets = 0
        self.selected_bytes = 0
        self.server_terminal_packets = 0
        self.receive_buffer = {"requested_bytes": SOCKET_BUFFER_BYTES,
                               "expected_actual_bytes": SOCKET_BUFFER_BYTES * 2,
                               "initial_actual_bytes": None, "actual_bytes": None,
                               "forced": False}
        self.kernel_packets = self.kernel_drops = None
        self.socket = None
        self.thread = None

    def start(self):
        # SOCK_DGRAM supplies the IP packet without a guessed Ethernet/lo header.
        try:
            self.socket = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_ALL))
            self.configure_buffer()
            self.socket.bind(("lo", ETH_P_ALL))
            self.socket.settimeout(0.1)
            self.thread = threading.Thread(target=self.loop, daemon=True)
            self.thread.start()
        except Exception:
            self.errors.add("capture_start_failed")
            if self.socket is not None:
                self.socket.close()
            raise Failure("capture_start_failed") from None

    def configure_buffer(self):
        try:
            self.receive_buffer["initial_actual_bytes"] = self.socket.getsockopt(
                socket.SOL_SOCKET, socket.SO_RCVBUF)
            self.receive_buffer["actual_bytes"] = self.receive_buffer["initial_actual_bytes"]
            self.socket.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, SOCKET_BUFFER_BYTES)
            self.receive_buffer["forced"] = True
            self.receive_buffer["actual_bytes"] = self.socket.getsockopt(
                socket.SOL_SOCKET, socket.SO_RCVBUF)
        except OSError:
            self.errors.add("capture_buffer_force_unavailable")
            raise Failure("capture_buffer_force_unavailable") from None
        # Linux returns twice the requested size for bookkeeping overhead.
        if self.receive_buffer["actual_bytes"] < SOCKET_BUFFER_BYTES * 2:
            self.errors.add("capture_receive_buffer_insufficient")
            raise Failure("capture_receive_buffer_insufficient")

    def loop(self):
        try:
            while True:
                try:
                    data, _, flags, address = self.socket.recvmsg(262144)
                except socket.timeout:
                    with self.lock:
                        pending, self.checkpoints = self.checkpoints, []
                    for event in pending:
                        event.set()
                    if self.stop_requested.is_set():
                        return
                    continue
                self.received_packets += 1
                self.received_bytes += len(data)
                if self.received_bytes > MAX_OBSERVED_BYTES or self.received_packets > MAX_PACKETS:
                    self.errors.add("receive_limit_exceeded")
                    return
                if flags & socket.MSG_TRUNC:
                    self.errors.add("capture_packet_truncated")
                    return
                self.packet(data, address)
                if "capture_limit_exceeded" in self.errors:
                    return
        except Exception:
            self.errors.add("capture_receive_failed")
        finally:
            try:
                self.kernel_packets, self.kernel_drops = struct.unpack(
                    "=II", self.socket.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
                if self.kernel_drops:
                    self.errors.add("kernel_packet_drop")
            except Exception:
                self.errors.add("capture_statistics_unavailable")
            with self.lock:
                for event in self.checkpoints:
                    event.set()
                self.checkpoints.clear()

    def packet(self, data, address):
        if (len(address) != 5 or address[0] != "lo" or address[1] != ETH_P_IP
                or address[3] != ARPHRD_LOOPBACK):
            return
        if len(data) < 20 or data[0] >> 4 != 4:
            self.errors.add("ipv4_header_invalid")
            return
        if data[9] != socket.IPPROTO_TCP or data[12:20] != b"\x7f\x00\x00\x01" * 2:
            return
        ihl = (data[0] & 15) * 4
        total, fragments = struct.unpack_from("!H2xH", data, 2)
        if fragments & 0x3fff:
            self.errors.add("ipv4_fragment_not_supported")
            return
        if not 20 <= ihl <= total <= len(data) or total < ihl + 20:
            self.errors.add("ipv4_length_invalid")
            return
        source, destination, sequence, acknowledgment = struct.unpack_from("!HHII", data, ihl)
        if destination not in self.ports and source not in self.ports:
            return
        tcp_length, flags = (data[ihl + 12] >> 4) * 4, data[ihl + 13]
        if not 20 <= tcp_length <= total - ihl:
            self.errors.add("tcp_header_length_invalid")
            return
        if destination not in self.ports:
            if not flags & (1 | 4):
                return
            reverse = (data[16:20], destination, data[12:16], source)
            with self.lock:
                matches = self.by_tuple.get(reverse, [])
                if flags & 16:
                    matches = [flow for flow in matches
                               if flow.offset(acknowledgment) <= MAX_FLOW_BYTES + 1]
                if len(matches) != 1:
                    self.errors.add("server_end_without_unique_flow")
                    return
                matches[0].server_end(flags, acknowledgment)
                self.server_terminal_packets += 1
            return  # Do not slice, retain or inspect any server payload.
        self.selected_packets += 1
        self.selected_bytes += total
        if self.selected_bytes > MAX_CAPTURE_BYTES:
            self.errors.add("capture_limit_exceeded")
            return
        payload = data[ihl + tcp_length:total]
        key = (data[12:16], source, data[16:20], destination)
        with self.lock:
            if flags & 2 and not flags & 16:
                identity = (key, sequence)
                flow = self.by_key.get(identity)
                if flow is None:
                    if len(self.flows) >= MAX_FLOWS:
                        self.errors.add("flow_count_limit")
                        return
                    flow = Flow(len(self.flows), key, sequence)
                    self.flows.append(flow)
                    self.by_key[identity] = flow
                    self.by_tuple.setdefault(key, []).append(flow)
                flow.syn_copies += 1
            else:
                matches = [flow for flow in self.by_tuple.get(key, [])
                           if flow.offset(sequence) <= MAX_FLOW_BYTES]
                if len(matches) != 1:
                    self.errors.add("missing_or_ambiguous_syn")
                    return
                flow = matches[0]
            flow.add(sequence, flags, payload)

    def checkpoint(self):
        # Only called outside socks_open/sendall: drain already queued frames
        # before assigning the next attempt. It never gates an in-flight send.
        require(self.thread is not None and self.thread.is_alive(), "capture_not_running")
        event = threading.Event()
        with self.lock:
            self.checkpoints.append(event)
        require(event.wait(3), "capture_checkpoint_timeout")
        require(not self.errors, "capture_invalid")
        with self.lock:
            return len(self.flows)

    def attempt_flows(self, cursor, port):
        with self.lock:
            return [flow.number for flow in self.flows[cursor:] if flow.key[3] == port]

    def stop(self):
        self.stop_requested.set()
        if self.thread is not None and self.thread.ident is not None:
            self.thread.join(timeout=3)
            if self.thread.is_alive():
                self.errors.add("capture_drain_timeout")
                self.socket.close()
                self.thread.join(timeout=1)
        if self.socket is not None:
            self.socket.close()

    def summary(self, retained=None):
        require(self.thread is None or not self.thread.is_alive(), "capture_thread_alive")
        flows = [flow.summary(retained) for flow in self.flows]
        for flow in flows:
            flow["evidence_valid"] = not self.errors and flow["status"] != "capture_invalid"
        return {"status": "invalid" if self.errors else "complete",
                "errors": sorted(self.errors), "received_bytes": self.received_bytes,
                "received_packets": self.received_packets, "selected_packets": self.selected_packets,
                "selected_bytes": self.selected_bytes, "byte_limit": MAX_CAPTURE_BYTES,
                "server_terminal_packets": self.server_terminal_packets,
                "receive_buffer": self.receive_buffer,
                "observed_byte_limit": MAX_OBSERVED_BYTES, "packet_limit": MAX_PACKETS,
                "kernel_packets": self.kernel_packets, "kernel_drops": self.kernel_drops,
                "flows": flows}


def exercise(f, capture, attempt_interval_seconds=0.0, profile=None, attempts=40):
    schedule = sample_schedule(profile, attempts)
    for reservation in f.reservations:
        for stream in reservation:
            stream.close()
    f.runtime = f.spawn("runtime", [str(f.binary), "run", "--config", str(f.config)], env=f.env)
    f.wait(lambda: f.ready(), "runtime_ready", seconds=18)
    for logical, carrier in ((f.rows[0], f.rows[2]), (f.rows[1], f.rows[3])):
        f.sensitive.append(f.profile(logical, carrier)["obfs-param"])
    f.start_client("chacha", f.rows[0])
    f.start_client("aes256", f.rows[1])
    f.start_client("host", f.rows[0], f.rows[2])
    f.start_client("protocol", f.rows[1], f.rows[3])
    ports = dict(zip(PROFILES, (row["port"] for row in f.rows)))
    f.result["attempts"] = []
    f.result["attempt_interval_seconds"] = attempt_interval_seconds
    f.result["attempt_interval_definition"] = "previous_tcp_return_to_next_tcp_call"
    runtime_log = f.output / "runtime.stderr.log"
    previous_finished = None
    f.phase = "immediate_bulk"
    for number, name in enumerate(schedule):
        wait_started = time.monotonic()
        if previous_finished is not None:
            remaining = attempt_interval_seconds - (wait_started - previous_finished)
            if remaining > 0:
                time.sleep(remaining)
        waited = time.monotonic() - wait_started
        payload = (name.encode() + b"-fixture-payload-") * 8192
        cursor = capture.checkpoint()
        target_cursor = f.mark()
        outcome = "echo_equal"
        log_start = runtime_log.stat().st_size
        unix_seconds = int(time.time())
        started = time.monotonic()
        try:
            f.tcp(name, payload, wait_for_target=False)
        except socket.timeout:
            outcome = "socket_timeout"
        except EOFError:
            outcome = "eof"
        except OSError:
            outcome = "socket_error"
        except Failure:
            outcome = "fixture_rejected"
        finished = time.monotonic()
        elapsed = finished - started
        capture.checkpoint()
        log_end = runtime_log.stat().st_size
        flows = capture.attempt_flows(cursor, ports[name])
        target_bytes = sum(event["bytes"] for event in f.event_list("target_received", target_cursor)
                           if event["transport"] == "tcp"
                           and event["user_id"] == f.client_info[name]["uid"])
        attempt = {"attempt": number + 1, "profile": name, "outcome": outcome,
                   "unix_seconds": unix_seconds,
                   "payload_bytes": len(payload), "target_received_bytes": target_bytes,
                   "elapsed_seconds": elapsed, "flows": flows,
                   "interval_wait_seconds": waited,
                   "interval_after_previous_attempt_seconds": (
                       None if previous_finished is None else started - previous_finished),
                   "runtime_log_window": {"start": log_start, "end": log_end},
                   "capture_attribution": "unique" if len(flows) == 1 else "invalid"}
        previous_finished = finished
        f.result["attempts"].append(attempt)
        f.save()


def main():
    os.umask(0o077)
    f = capture = None
    output = None
    created = False
    phase = "arguments"
    completed = False
    comparison_enabled = False
    retained = {}

    def terminate(signum, frame):
        raise InterruptedError("fixture_termination")
    signal.signal(signal.SIGTERM, terminate)
    try:
        args = diagnostic_parser().parse_args()
        require((args.receiver is None) == (args.reference_root is None), "comparison_arguments")
        comparison_enabled = args.receiver is not None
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
        created = True
        phase = "binary_paths"
        binary, client = args.binary.resolve(strict=True), args.client.resolve(strict=True)
        require(binary.is_file() and client.is_file() and os.access(binary, os.X_OK)
                and os.access(client, os.X_OK), "executables_required")
        f = Fixture(binary, client, output)
        f.result["scope"] = "isolated_loopback_passive_record_boundaries"
        f.result["attempt_interval_seconds"] = args.attempt_interval_seconds
        f.result["requested_attempts"] = args.attempts
        f.result["requested_profiles"] = list(PROFILES) if args.profile is None else [args.profile]
        f.setup()  # isolation() is its first action, before any child or listener.
        if comparison_enabled:
            import resource
            from reference_receive import verify_sources
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            args.receiver = args.receiver.resolve(strict=True)
            args.reference_root = args.reference_root.resolve(strict=True)
            require(args.receiver.is_file() and os.access(args.receiver, os.X_OK), "receiver_executable")
            verify_sources(args.reference_root)
            f.result["receiver_sha256"] = hashlib.sha256(args.receiver.read_bytes()).hexdigest()
            f.result["reference_sources_verified"] = 8
        capture = Capture(row["port"] for row in f.rows)
        f.phase = "passive_capture_start"
        capture.start()
        exercise(f, capture, args.attempt_interval_seconds, args.profile, args.attempts)
        completed = True
    except BaseException as error:
        phase = f.phase if f is not None else phase
        if f is not None:
            f.result.update(status="failed", failed_stage=phase, failure_type=type(error).__name__)
        elif created:
            private_write(output / "result.json", json_bytes({"status": "failed",
                          "failed_stage": phase, "failure_type": type(error).__name__}))
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        if f is not None:
            try:
                cleaned = f.cleanup()
            except Exception:
                cleaned = False
            if capture is not None:
                try:
                    capture.stop()
                    f.result["capture"] = capture.summary(retained if comparison_enabled else None)
                except Exception:
                    f.result["capture"] = {"status": "invalid", "errors": ["capture_summary_failed"],
                                           "flows": []}
            attempts = f.result.get("attempts", [])
            try:
                f.result["runtime_log_observation"] = annotate_runtime_errors(f.logs(), attempts)
            except Exception:
                f.result["runtime_log_observation"] = {"status": "runtime_log_unavailable"}
            runtime_logs_complete = f.result["runtime_log_observation"]["status"] == "complete"
            evidence = f.result.get("capture", {"status": "invalid", "flows": []})
            mapped = [flow for attempt in attempts for flow in attempt["flows"]]
            attribution = (all(attempt["capture_attribution"] == "unique" for attempt in attempts)
                           and sorted(mapped) == list(range(len(evidence["flows"]))))
            valid = (evidence["status"] == "complete" and attribution
                     and all(flow["status"] != "capture_invalid" for flow in evidence["flows"]))
            comparison_complete = True
            offline_rejections = False
            if comparison_enabled:
                comparison_failure_codes = set()
                try:
                    from receive_compare import FAILURE_CODES, compare_attempts
                    comparison_failure_codes = FAILURE_CODES
                    if not valid:
                        f.result["receive_comparison"] = {"status": "not_run_capture_invalid"}
                    else:
                        require(completed and cleaned, "comparison_capture_invalid")
                        f.result["receive_comparison"] = compare_attempts(
                            f, evidence, retained, args.receiver, args.reference_root,
                            {reason.decode("ascii") for reason in TRANSPORT_REASONS})
                        comparison_complete = f.result["receive_comparison"]["status"] == "complete"
                        offline_rejections = f.result["receive_comparison"]["rejected_runs"] > 0
                except Exception as error:
                    comparison_complete = False
                    reason = error.args[0] if isinstance(error, Failure) and error.args else None
                    f.result["receive_comparison"] = {
                        "status": "failed", "reason": reason if isinstance(reason, str)
                        and reason in comparison_failure_codes else "comparison_failed"}
                finally:
                    for wire in retained.values():
                        wire[:] = bytes(len(wire))
                        wire.clear()
                    retained.clear()
            logs = b"\n".join(path.read_bytes() for path in f.output.glob("*.log"))
            redacted = all(value.encode() not in logs for value in f.sensitive)
            budget_exceeded = capture_budget_exceeded(evidence)
            if ((not completed and not budget_exceeded) or not cleaned or not redacted
                    or not runtime_logs_complete or not comparison_complete):
                f.result["status"] = "failed"
                f.result.setdefault("failed_stage", "cleanup_or_redaction" if runtime_logs_complete
                                    else "runtime_log_observation")
                if not comparison_complete:
                    f.result["failed_stage"] = "receive_comparison"
            elif not valid:
                f.result["status"] = "invalid_evidence"
            elif (any(attempt["outcome"] != "echo_equal" for attempt in attempts)
                  or any(flow["status"] != "record_boundaries_valid" for flow in evidence["flows"])
                  or offline_rejections):
                f.result["status"] = "observed_failure"
            else:
                f.result["status"] = "passed"
            f.result.update(completed_attempts=len(attempts),
                            capture_budget_exceeded=budget_exceeded,
                            online_tcp_summary={"echo_equal": sum(attempt["outcome"] == "echo_equal" for attempt in attempts),
                                                "failed": sum(attempt["outcome"] != "echo_equal" for attempt in attempts)},
                            capture_attribution_valid=attribution, logs_redacted=redacted,
                            finished=time.time(), causation="not_established")
            f.save()
    status = f.result["status"] if f is not None else "failed"
    print({"passed": "PASSED", "observed_failure": "OBSERVED_FAILURE",
           "invalid_evidence": "INVALID"}.get(status, "FAILED") + " immediate_bulk_diagnostic")
    return 0 if status == "passed" else 2 if status == "invalid_evidence" else 1


if __name__ == "__main__":
    sys.exit(main())
