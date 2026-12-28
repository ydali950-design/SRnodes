#!/usr/bin/env python3
"""Private loopback acceptance for actual runtime diagnostic control and counts."""
import json
import os
from pathlib import Path
import re
import signal
import stat
import time

from dns_check import executable, prepare_output
from run import (Failure, Fixture, SafeParser, USER_AGENT, private_write,
                 recv_exact, require)


SCOPE = "isolated_loopback_actual_runtime_mihomo_diagnostics"
LOG_LIMIT = 16 * 1024 * 1024
LINE_LIMIT = 4096
ROW_LIMIT = 16384
WINDOW_SECONDS = 600
CONTROL_FIELDS = (
    "event action generation reason window_seconds admitted admission_omitted "
    "output_truncated_sessions output_bytes_before".split())
SESSION_FIELDS = (
    "event generation session phase reason client_read_bytes target_write_bytes "
    "target_read_bytes client_write_bytes upload_queue_peak_bytes download_queue_peak_bytes "
    "upload_gate_ms download_gate_ms upload_rate_pending_ms download_rate_pending_ms "
    "target_write_pending_ms client_write_pending_ms client_eof target_eof elapsed_ms".split())
UDP_FIELDS = (
    "event scope window_start_ns window_end_ns stage outcome reason events packets bytes "
    "bytes_kind saturated".split())
CONTROL_REASONS = {
    "started": {"none"}, "unchanged": {"none"}, "stopped": {"signal", "shutdown"},
    "expired": {"timeout"}, "limit": {"session_limit", "retained_limit", "output_limit"},
    "disabled": {"signal_registration"},
}
SESSION_REASONS = frozenset((
    "none completed cancelled timeout io network codec identity policy audit limit header "
    "state empty dropped window_stopped window_expired output_limit").split())
UDP_STAGE_UNITS = dict.fromkeys((
    "authenticated native_ingress native_audit session_queue target_queue target_admission "
    "target_select target_send target_receive target_source response_queue native_encode "
    "carrier_encode").split(), "payload")
UDP_STAGE_UNITS.update(dict.fromkeys((
    "session_admission target_attempt target_lookup target_bind target_readiness "
    "target_write_result target_account association_end session_end native_peer_end").split(), "none"))
UDP_STAGE_UNITS.update(native_receive="listener_datagram", native_proxy="listener_datagram",
                       native_decode="encoded_datagram", native_send="encoded_datagram",
                       carrier_write="encoded_stream", diagnostics="mixed")
UDP_REASONS = frozenset((
    "none queue_full queue_closed capacity cancelled idle source_mismatch proxy_invalid decode "
    "header policy audit identity state timeout dns_initialization dns_invalid dns_failed network "
    "encode frame_too_large overflow").split())
# Exact std::io::ErrorKind names already verified in diagnose.py; no raw errors are copied.
IO_KINDS = frozenset((
    "NotFound PermissionDenied ConnectionRefused ConnectionReset HostUnreachable "
    "NetworkUnreachable ConnectionAborted NotConnected AddrInUse AddrNotAvailable NetworkDown "
    "BrokenPipe AlreadyExists WouldBlock NotADirectory IsADirectory DirectoryNotEmpty "
    "ReadOnlyFilesystem FilesystemLoop StaleNetworkFileHandle InvalidInput InvalidData TimedOut "
    "WriteZero StorageFull NotSeekable QuotaExceeded FileTooLarge ResourceBusy ExecutableFileBusy "
    "Deadlock CrossesDevices TooManyLinks InvalidFilename ArgumentListTooLong Interrupted "
    "Unsupported UnexpectedEof OutOfMemory InProgress Other Uncategorized").split())
UDP_REASONS |= frozenset("io_" + value for value in IO_KINDS)
UDP_OUTCOMES = frozenset("observed accepted dropped cancelled error closed".split())
BYTE_FIELDS = ("client_read_bytes", "target_write_bytes", "target_read_bytes", "client_write_bytes")


def unsigned(value, bits=64):
    require(re.fullmatch(r"0|[1-9][0-9]{0,38}", value) is not None, "diagnostic_integer")
    result = int(value)
    require(result < 1 << bits, "diagnostic_integer_range")
    return result


def parse_line(line):
    """Only exact diagnostic events are retained; unknown content is never echoed."""
    events = (b"event=tcp_diagnostic", b"event=tcp_session", b"event=udp_summary")
    if not any(line.startswith(event) for event in events):
        return None
    require(len(line) <= LINE_LIMIT, "diagnostic_line_limit")
    try:
        pairs = [part.split("=", 1) for part in line.decode("ascii").split(" ")]
    except UnicodeError:
        raise Failure("diagnostic_line_ascii") from None
    require(all(len(pair) == 2 for pair in pairs), "diagnostic_field_shape")
    keys = [pair[0] for pair in pairs]
    fields = dict(pairs)
    event = fields.get("event")
    require(event in ("tcp_diagnostic", "tcp_session", "udp_summary"), "diagnostic_event")
    expected = {"tcp_diagnostic": CONTROL_FIELDS, "tcp_session": SESSION_FIELDS,
                "udp_summary": UDP_FIELDS}[event]
    require(keys == expected, "diagnostic_exact_schema")
    if event == "tcp_diagnostic":
        require(fields["action"] in CONTROL_REASONS
                and fields["reason"] in CONTROL_REASONS[fields["action"]], "diagnostic_control_reason")
        for key in ("generation", "window_seconds", "admitted", "admission_omitted",
                    "output_truncated_sessions", "output_bytes_before"):
            fields[key] = unsigned(fields[key])
        require(fields["window_seconds"] == WINDOW_SECONDS
                and fields["admitted"] <= 4096 and fields["output_bytes_before"] <= LOG_LIMIT,
                "diagnostic_control_limits")
        require(fields["generation"] > 0 or fields["action"] == "disabled", "diagnostic_generation")
        if fields["action"] == "disabled":
            require(all(fields[key] == 0 for key in ("generation", "admitted", "admission_omitted",
                        "output_truncated_sessions", "output_bytes_before")), "diagnostic_disabled_exact")
    elif event == "tcp_session":
        require(fields["phase"] in ("progress", "end") and fields["reason"] in SESSION_REASONS,
                "diagnostic_session_reason")
        require((fields["phase"] == "progress") == (fields["reason"] == "none"),
                "diagnostic_session_phase")
        for key in SESSION_FIELDS:
            if key not in ("event", "phase", "reason"):
                fields[key] = unsigned(fields[key])
        require(fields["generation"] > 0 and 1 <= fields["session"] <= 4096
                and fields["client_eof"] in (0, 1) and fields["target_eof"] in (0, 1)
                and fields["elapsed_ms"] <= WINDOW_SECONDS * 1000, "diagnostic_session_limits")
    else:
        require(fields["scope"] == "node" and fields["stage"] in UDP_STAGE_UNITS
                and fields["bytes_kind"] == UDP_STAGE_UNITS[fields["stage"]]
                and fields["outcome"] in UDP_OUTCOMES and fields["reason"] in UDP_REASONS
                and fields["saturated"] == "false", "diagnostic_udp_categories")
        for key in ("window_start_ns", "window_end_ns", "packets", "bytes"):
            fields[key] = unsigned(fields[key], 128)
        fields["events"] = unsigned(fields["events"])
        require(fields["events"] > 0 and fields["window_end_ns"] >= fields["window_start_ns"],
                "diagnostic_udp_window")
        if fields["bytes_kind"] == "none":
            require(fields["packets"] == 0 and fields["bytes"] == 0, "diagnostic_udp_no_units")
    return fields


class Evidence:
    def __init__(self, fixture):
        self.fixture = fixture
        self.path = fixture.output / "runtime.stderr.log"
        info = self.path.lstat()
        require(stat.S_ISREG(info.st_mode), "runtime_log_regular")
        self.identity = (info.st_dev, info.st_ino)
        self.offset, self.pending, self.rows = 0, b"", []
        self.window_bytes = {}

    def poll(self, final=False):
        info = self.path.lstat()
        require((info.st_dev, info.st_ino) == self.identity
                and self.offset <= info.st_size <= LOG_LIMIT, "runtime_log_identity_or_limit")
        with self.path.open("rb") as stream:
            stream.seek(self.offset)
            part = stream.read(LOG_LIMIT - self.offset + 1)
        self.offset += len(part)
        require(self.offset <= LOG_LIMIT, "runtime_log_limit")
        lines = (self.pending + part).split(b"\n")
        self.pending = lines.pop()
        require(len(self.pending) <= LINE_LIMIT, "runtime_partial_line_limit")
        for line in lines:
            require(len(line) <= LINE_LIMIT, "runtime_line_limit")
            parsed = parse_line(line)
            if parsed is not None:
                require(len(self.rows) < ROW_LIMIT, "diagnostic_row_limit")
                if parsed["event"] in ("tcp_diagnostic", "tcp_session") and parsed["generation"] > 0:
                    generation = parsed["generation"]
                    previous = self.window_bytes.get(generation, 0)
                    if parsed["event"] == "tcp_diagnostic":
                        require(parsed["output_bytes_before"] == previous, "diagnostic_exact_output_bytes_before")
                    self.window_bytes[generation] = previous + len(line) + 1
                    require(self.window_bytes[generation] <= LOG_LIMIT, "diagnostic_window_output_budget")
                self.rows.append(parsed)
        if final:
            require(not self.pending, "runtime_log_incomplete_line")
        return self.rows

    def controls(self, action=None, generation=None):
        return [row for row in self.poll() if row["event"] == "tcp_diagnostic"
                and (action is None or row["action"] == action)
                and (generation is None or row["generation"] == generation)]

    def sessions(self, generation=None):
        return [row for row in self.poll() if row["event"] == "tcp_session"
                and (generation is None or row["generation"] == generation)]

    def wait(self, predicate, label, seconds=8):
        return self.fixture.wait(lambda: predicate(self.poll()), label, seconds=seconds)

    def quiet(self, seconds=2.2):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self.poll()
            require(self.fixture.runtime.poll() is None, "runtime_exited_during_observation")
            time.sleep(min(0.05, max(0, deadline - time.monotonic())))


class Acceptance:
    def __init__(self, fixture, evidence):
        self.f, self.e = fixture, evidence
        self.streams = []
        self.totals = {}
        self.udp_payload = b"diagnostic-single-udp-echo"
        self.f.sensitive.append(self.udp_payload.decode("ascii"))

    def payload(self, text):
        if text not in self.f.sensitive:
            self.f.sensitive.append(text)
        return text.encode("ascii")

    def signal(self, number):
        process = self.f.runtime
        require(process is not None and process.poll() is None, "signal_owned_runtime_alive")
        require(not self.e.controls("disabled"), "diagnostic_signal_registration_disabled")
        status = Path("/proc", str(process.pid), "status").read_text().splitlines()
        caught = [line.split(":", 1)[1].strip() for line in status if line.startswith("SigCgt:")]
        require(len(caught) == 1 and re.fullmatch(r"[0-9a-fA-F]+", caught[0]) is not None,
                "signal_registration_status")
        mask = (1 << (signal.SIGUSR1 - 1)) | (1 << (signal.SIGUSR2 - 1))
        require(int(caught[0], 16) & mask == mask and bool(self.f.ready()),
                "signal_handlers_registered_before_ready")
        before = time.monotonic()
        process.send_signal(number)
        return before

    def start(self):
        previous = len(self.e.controls("started"))
        before = self.signal(signal.SIGUSR1)
        self.e.wait(lambda _: len(self.e.controls("started")) == previous + 1, "diagnostic_started")
        row = self.e.controls("started")[-1]
        require(row["admitted"] == 0 and row["admission_omitted"] == 0
                and row["output_truncated_sessions"] == 0, "diagnostic_start_empty")
        return row["generation"], before, time.monotonic()

    def stop(self, generation):
        self.signal(signal.SIGUSR2)
        self.e.wait(lambda _: self.e.controls("stopped", generation), "diagnostic_stopped")
        row = self.e.controls("stopped", generation)[-1]
        require(row["reason"] == "signal" and row["admitted"] == 1
                and row["admission_omitted"] == row["output_truncated_sessions"] == 0,
                "diagnostic_stop_reason_and_admission")
        return row

    def open(self, label):
        payload = self.payload("diagnostic-open-" + label)
        stream = self.f.tcp("diagnostics", payload, keep=True)
        self.streams.append(stream)
        self.totals[stream] = len(payload)
        self.echo(stream, label)
        return stream

    def echo(self, stream, label):
        payload = self.payload("diagnostic-live-" + label)
        stream.settimeout(5)
        stream.sendall(payload)
        require(recv_exact(stream, len(payload)) == payload, "diagnostic_persistent_echo")
        self.totals[stream] += len(payload)

    def session_progress(self, generation):
        def complete(_):
            rows = self.e.sessions(generation)
            return next((row for row in reversed(rows)
                         if all(row[key] > 0 for key in BYTE_FIELDS)), None)
        row = self.e.wait(complete, "diagnostic_bidirectional_session")
        require({item["session"] for item in self.e.sessions(generation)} == {row["session"]},
                "diagnostic_exactly_one_session")
        return row

    def terminal(self, generation, expected_reason, stream):
        rows = [row for row in self.e.sessions(generation) if row["phase"] == "end"]
        require(len(rows) == 1 and rows[0]["reason"] == expected_reason, "diagnostic_window_terminal")
        row = rows[0]
        require(all(row[key] > 0 for key in BYTE_FIELDS), "diagnostic_terminal_bidirectional")
        require(row["target_write_bytes"] == self.totals[stream]
                and row["target_read_bytes"] == self.totals[stream], "diagnostic_target_exact_bytes")
        return row

    def udp_check(self):
        self.f.phase = "udp_diagnostic_echo"
        self.f.udp("diagnostics", self.udp_payload)
        self.e.wait(lambda _: self.udp_totals("target_send", "accepted") == (1, len(self.udp_payload))
                    and self.udp_totals("target_receive", "observed") == (1, len(self.udp_payload))
                    and self.udp_totals("native_send", "accepted")[0] == 1,
                    "udp_diagnostic_flush", seconds=12)

    def udp_totals(self, stage, outcome):
        rows = [row for row in self.e.poll() if row["event"] == "udp_summary"
                and row["stage"] == stage and row["outcome"] == outcome and row["reason"] == "none"]
        return sum(row["packets"] for row in rows), sum(row["bytes"] for row in rows)

    def verify_udp_final(self):
        expected = len(self.udp_payload)
        counts = {stage: self.udp_totals(stage, outcome) for stage, outcome in (
            ("native_receive", "observed"), ("authenticated", "accepted"),
            ("target_send", "accepted"), ("target_receive", "observed"), ("native_send", "accepted"))}
        self.f.check("single_udp_echo_exact_stage_packet_and_payload_counts",
                     all(counts[stage] == (1, expected) for stage in
                         ("authenticated", "target_send", "target_receive"))
                     and counts["native_receive"][0] == counts["native_send"][0] == 1
                     and counts["native_receive"][1] > expected and counts["native_send"][1] > expected,
                     stage_counts=counts, payload_bytes=expected)
        target_events = self.f.event_list("target_received")
        self.f.check("single_udp_echo_observed_at_actual_target",
                     sum(event["bytes"] for event in target_events if event["transport"] == "udp") == expected)
        self.f.check("successful_udp_echo_not_also_counted_as_discarded",
                     all(row["packets"] == 0 for row in self.e.poll()
                         if row["event"] == "udp_summary" and row["outcome"] in ("dropped", "cancelled")))

    def execute(self, check_expiry):
        self.f.phase = "diagnostic_default_off"
        baseline = self.open("before-window")
        self.e.quiet()
        self.f.check("tcp_diagnostics_default_off", not self.e.controls() and not self.e.sessions())

        self.f.phase = "diagnostic_control_window_one"
        first, _, _ = self.start()
        self.echo(baseline, "old-after-start")
        self.e.quiet()
        self.f.check("preexisting_tcp_not_retroactively_admitted", not self.e.sessions(first))
        old = self.open("first-window")
        self.session_progress(first)
        self.signal(signal.SIGUSR1)
        self.e.wait(lambda _: self.e.controls("unchanged", first), "diagnostic_unchanged")
        self.echo(old, "first-after-repeat")
        self.echo(baseline, "baseline-after-repeat")
        self.stop(first)
        ended = self.terminal(first, "window_stopped", old)
        self.f.check("signals_preserve_existing_tcp_and_same_id_bidirectional_progress",
                     len(self.e.controls("started")) == 1,
                     generation=first, session=ended["session"], target_bytes=self.totals[old])
        self.echo(old, "first-after-stop")
        self.echo(baseline, "baseline-after-stop")
        first_rows = list(self.e.sessions(first))

        self.f.phase = "diagnostic_generation_isolation"
        second, _, _ = self.start()
        require(second == first + 1, "diagnostic_next_generation")
        self.echo(old, "old-during-next-window")
        self.echo(baseline, "baseline-during-next-window")
        self.e.quiet()
        self.f.check("old_handles_do_not_create_rows_in_new_generation", not self.e.sessions(second))
        current = self.open("second-window")
        self.session_progress(second)
        old.close()
        self.echo(current, "new-after-old-close")
        self.e.quiet()
        self.stop(second)
        ended = self.terminal(second, "window_stopped", current)
        self.f.check("old_generation_close_does_not_change_new_window_counts",
                     self.e.sessions(first) == first_rows,
                     generation=second, session=ended["session"], target_bytes=self.totals[current])
        self.echo(current, "second-after-stop")
        self.echo(baseline, "baseline-after-second-stop")
        self.udp_check()
        if check_expiry:
            baseline.close()
            current.close()
            self.expiry()
        else:
            self.f.result["expiry"] = {"status": "not_covered", "reason": "check_expiry_not_requested"}

    def expiry(self):
        self.f.phase = "diagnostic_full_600_second_expiry"
        generation, sent_at, acknowledged_at = self.start()
        stream = self.open("expiry-window")
        self.session_progress(generation)
        repeated_at, next_echo = None, time.monotonic() + 10
        while not self.e.controls("expired", generation):
            now = time.monotonic()
            require(now <= acknowledged_at + WINDOW_SECONDS + 15, "diagnostic_expiry_deadline")
            require(not self.e.controls("stopped", generation) and not self.e.controls("limit", generation),
                    "diagnostic_expiry_not_manual_or_limit")
            if repeated_at is None and now >= acknowledged_at + 300:
                repeated_at = self.signal(signal.SIGUSR1)
                self.e.wait(lambda _: self.e.controls("unchanged", generation), "expiry_unchanged")
            # Avoid an echo crossing the actual expiry boundary: such bytes
            # still relay, but intentionally do not belong to this window.
            if now >= next_echo and now < sent_at + WINDOW_SECONDS - 10:
                self.echo(stream, "expiry-keepalive")
                next_echo = time.monotonic() + 10
            self.e.quiet(0.25)
        observed_at = time.monotonic()
        require(repeated_at is not None and 295 <= repeated_at - acknowledged_at <= 315,
                "diagnostic_expiry_repeat_near_300_seconds")
        require(observed_at - sent_at >= WINDOW_SECONDS
                and observed_at - acknowledged_at <= WINDOW_SECONDS + 15,
                "diagnostic_expiry_from_initial_start")
        ended = self.terminal(generation, "window_expired", stream)
        self.echo(stream, "after-expiry")
        before = list(self.e.sessions(generation))
        self.e.quiet()
        self.f.check("full_600_second_expiry_not_extended_by_repeated_start",
                     self.e.sessions(generation) == before,
                     generation=generation, session=ended["session"],
                     initial_start_to_expiry_seconds=round(observed_at - sent_at, 3),
                     repeat_after_ack_seconds=round(repeated_at - acknowledged_at, 3),
                     echo_after_expiry=True)
        self.f.result["expiry"] = {"status": "passed", "window_seconds": WINDOW_SECONDS,
                                   "repeated_start_did_not_extend": True}


def failure_code(error):
    value = str(error) if isinstance(error, Failure) else "fixture_operation_failed"
    return value if re.fullmatch(r"[A-Za-z0-9_]{1,128}", value) else "fixture_operation_failed"


def final_checks(fixture, evidence, acceptance, succeeded):
    evidence.poll(final=True)
    rows = evidence.rows
    require(not any(row["event"] == "tcp_diagnostic" and row["action"] in ("disabled", "limit")
                    for row in rows), "diagnostic_unexpected_disable_or_limit")
    if succeeded:
        acceptance.verify_udp_final()
    session_states = {}
    for row in rows:
        if row["event"] != "tcp_session":
            continue
        key = row["generation"], row["session"]
        previous = session_states.get(key)
        if previous is not None:
            require(previous["phase"] != "end", "diagnostic_rows_after_terminal")
            require(all(row[field] >= previous[field] for field in SESSION_FIELDS
                        if field not in ("event", "phase", "reason")), "diagnostic_counters_monotonic")
        session_states[key] = row
    fixture.check("fixed_control_session_udp_schema_and_monotonic_counters", bool(rows),
                  diagnostic_rows=len(rows), tcp_sessions=len(session_states))
    if succeeded:
        fixture.check("all_sampled_session_records_ended_once",
                      bool(session_states) and all(row["phase"] == "end" for row in session_states.values()))
    total = 0
    for path in fixture.output.rglob("*.log"):
        length = path.stat().st_size
        total += length
        require(length <= LOG_LIMIT and total <= 4 * LOG_LIMIT, "fixture_log_total_limit")
        data = path.read_bytes()
        require(all(secret.encode() not in data for secret in fixture.sensitive), "fixture_log_secret_leak")
    fixture.check("diagnostic_and_process_logs_redact_fixture_secrets")
    requests = fixture.event_list("request")
    fixture.check("api_contract_and_brand_unchanged", bool(requests)
                  and all(event["contract"] and event["user_agent"] == USER_AGENT for event in requests)
                  and not fixture.event_list("contract_error"))
    private_write(fixture.output / "diagnostic-evidence.json", json.dumps({"scope": SCOPE, "rows": rows}, indent=2))


def main():
    os.umask(0o077)
    fixture = evidence = acceptance = output = None
    succeeded = False

    def terminate(signum, frame):
        raise InterruptedError("diagnostic_fixture_termination")

    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    try:
        parser = SafeParser(allow_abbrev=False, add_help=False)
        for name in ("binary", "client", "output"):
            parser.add_argument("--" + name, type=Path, required=True)
        parser.add_argument("--check-expiry", action="store_true")
        args = parser.parse_args()
        binary, client = executable(args.binary), executable(args.client)
        output = prepare_output(args.output)
        fixture = Fixture(binary, client, output)
        fixture.result.update(scope=SCOPE, expiry_requested=args.check_expiry,
                              expiry={"status": "not_covered", "reason": "not_reached"},
                              limitations=["controlled_loopback_not_production_validation",
                                           "not_a_throughput_benchmark", "resource_limits_not_stress_tested",
                                           "udp_stages_not_additive_loss_rate",
                                           "udp_late_reserved_permit_not_fully_observed"])
        fixture.setup()
        for reservation in fixture.reservations:
            for stream in reservation:
                stream.close()
        fixture.runtime = fixture.spawn("runtime", [str(binary), "run", "--config", str(fixture.config)],
                                        env=fixture.env)
        fixture.wait(lambda: fixture.ready(), "diagnostic_runtime_ready", seconds=18)
        fixture.start_client("diagnostics", fixture.rows[1], require_running=True)
        evidence = Evidence(fixture)
        acceptance = Acceptance(fixture, evidence)
        acceptance.execute(args.check_expiry)
        succeeded = True
        fixture.result["status"] = "passed"
    except BaseException as error:
        if fixture is not None:
            fixture.result.update(status="failed", failed_stage=fixture.phase, failure_code=failure_code(error))
        elif output is not None:
            try:
                private_write(output / "failure.json", json.dumps({"status": "failed", "failure_code": failure_code(error)}))
            except OSError:
                pass
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        if fixture is not None:
            lifecycle = [{"role": "runtime" if name == "runtime" else "mihomo",
                          "alive_before_cleanup": process.poll() is None}
                         for name, process in fixture.processes]
            errors = []
            try:
                if not fixture.cleanup():
                    errors.append("fixture_cleanup_failed")
            except BaseException:
                errors.append("fixture_cleanup_exception")
            for row, (_, process) in zip(lifecycle, fixture.processes):
                row["exit_code"] = process.poll()
                if not row["alive_before_cleanup"] or row["exit_code"] != 0:
                    errors.append("owned_process_lifecycle_failed")
            if evidence is not None:
                try:
                    final_checks(fixture, evidence, acceptance, succeeded)
                except BaseException as error:
                    errors.append(failure_code(error))
            elif succeeded:
                errors.append("diagnostic_evidence_missing")
            fixture.result.update(owned_process_lifecycle=lifecycle, diagnostic_cleanup_errors=errors,
                                  cleanup_completed=not errors, finished=time.time())
            if errors:
                fixture.result["status"] = "failed"
            try:
                fixture.save()
            except OSError:
                fixture.result["status"] = "failed"
    passed = fixture is not None and fixture.result["status"] == "passed"
    print(("PASSED" if passed else "FAILED") + " diagnostics_acceptance")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
