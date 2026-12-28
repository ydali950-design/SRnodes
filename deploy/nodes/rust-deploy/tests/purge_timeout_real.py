#!/usr/bin/env python3
"""Exercise a real GNU timeout during full uninstall in an isolated rootfs.

The CLI accepts the same paths as purge_real.py. Only --mode program is covered;
no production node, external API, system executable or existing test is changed.
"""
import json
import os
import shlex
import signal
import sys
import time

sys.dont_write_bytecode = True
import purge_real as full


require = full.require


class TimeoutHarness(full.Harness):
    def __init__(self, args, deploy, proxy, module, isolation):
        self.timeout_probe = None
        super().__init__(args, deploy, proxy, module, isolation)
        self.result.update(scope="isolated_real_full_uninstall_natural_timeout", not_covered=[
            "docker_natural_timeout", "other_backend_timeout_locations", "production_network",
            "power_loss_or_sigkill", "daemon_or_host_reboot", "hostile_root_changes"])
        self.save()

    def timeout_case(self):
        self.phase = "real_gnu_timeout_term_then_kill"
        version, _ = self.command("gnu_timeout_version", ["timeout", "--version"])
        require(version.stdout.startswith(b"timeout (GNU coreutils) "), "gnu_timeout_required")
        helper = self.output / "ignore-timeout-term.py"
        probe = self.output / "natural-timeout-processes.json"
        self.timeout_probe = probe
        signals = self.output / "natural-timeout-signals.jsonl"
        timeout_exit = self.output / "natural-timeout-exit.txt"
        self.deploy.private_write(helper, '''import json, os, signal, sys, time
from pathlib import Path
probe, received = Path(sys.argv[1]), Path(sys.argv[2])
top = int(sys.argv[3])
started = time.monotonic_ns()
rows = []
pid = os.getpid()
while True:
    fields = (Path('/proc') / str(pid) / 'stat').read_text().split(') ', 1)[1].split()
    rows.append({'pid': pid, 'starttime': fields[19]})
    if pid == top:
        break
    pid = int(fields[1])
    if pid <= 1 or len(rows) > 16:
        sys.exit(42)
def keep_running(signum, frame):
    with received.open('a') as stream:
        stream.write(json.dumps({'pid': os.getpid(), 'signal': signum,
                                 'monotonic_ns': time.monotonic_ns()}) + '\\n')
        stream.flush()
        os.fsync(stream.fileno())
signal.signal(signal.SIGTERM, keep_running)
temporary = probe.with_suffix('.new')
with temporary.open('x') as stream:
    json.dump({'started_monotonic_ns': started, 'processes': rows}, stream)
temporary.rename(probe)
while True:
    time.sleep(0.1)
''')
        expected = ["--foreground", "--kill-after=2s", "10s", "systemctl", "disable",
                    self.nodes[901]["unit"]]
        conditions = ["$# == " + str(len(expected))]
        conditions += ["${" + str(index) + "} == " + shlex.quote(value)
                       for index, value in enumerate(expected, 1)]
        key = "BASH_FUNC_timeout%%"
        require(key not in self.env, "timeout_override_already_present")
        self.env[key] = (
            "() { if [[ " + " && ".join(conditions) + " ]]; then local result; "
            "if command timeout --foreground --kill-after=2s 10s python3 "
            + shlex.quote(str(helper)) + " " + shlex.quote(str(probe)) + " "
            + shlex.quote(str(signals)) + ' "$SR_PURGE_TEST_ROOT"; then result=0; '
            'else result=$?; fi; (set -o noclobber; printf "%s\\n" "$result" > '
            + shlex.quote(str(timeout_exit)) + ') || return 43; return "$result"; '
            'fi; command timeout "$@"; }')
        files = [path for node in self.nodes.values() for path in
                 (node["config"], node["config"].parent / "managed", node["config"].parent / "DNS.toml")]
        before_files = {path: (self.deploy.identity(path), self.deploy.digest(path)) for path in files}
        second_before = self.snapshot(self.nodes[902])
        self.purge_started = True
        try:
            response, elapsed = self.command("full_uninstall_real_timeout", [
                "/bin/bash", "-c", 'export SR_PURGE_TEST_ROOT=$$; exec /bin/bash "$@"',
                "purge-timeout-test", self.args.manager, "完整卸载", "确认"],
                expected=1, seconds=45, log=True)
        finally:
            self.env.pop(key)
        require(self.deploy.present(probe) and self.deploy.present(signals)
                and self.deploy.present(timeout_exit), "real_timeout_evidence_missing")
        for path in (probe, signals, timeout_exit):
            self.deploy.safe_path(path)
        details = json.loads(probe.read_bytes())
        received = [json.loads(line) for line in signals.read_text().splitlines()]
        records = details["processes"]
        require(type(records) is list and len(records) >= 3, "real_timeout_process_chain_missing")
        observed = [full.process_evidence(record) for record in records]
        seconds_since_probe = (time.monotonic_ns() - details["started_monotonic_ns"]) / 1_000_000_000
        actual_exit = timeout_exit.read_text().strip()
        self.result["natural_timeout_evidence"] = {
            "sr_exit_code": response.returncode, "gnu_timeout_exit_code": actual_exit,
            "command_seconds": round(elapsed, 6), "probe_to_sr_exit_seconds": round(seconds_since_probe, 6),
            "received_signals": received, "processes_after_sr_exit": observed,
            "gnu_timeout_version": version.stdout.splitlines()[0].decode("ascii")}
        self.save()
        require(actual_exit == "137", "gnu_timeout_did_not_report_sigkill")
        require(received and all(item["signal"] == signal.SIGTERM and item["pid"] == records[0]["pid"]
                                 for item in received), "timed_command_did_not_receive_term")
        require(10 <= seconds_since_probe < 18, "real_timeout_outside_expected_bound")
        require(all(item["stopped"] for item in observed), "real_timeout_left_process_alive")
        self.check("real_timeout_sent_term_then_kill_and_reaped_process_chain", actual_timeout_exit=137,
                   term_observed=True, seconds_after_probe=round(seconds_since_probe, 6),
                   process_count=len(records))
        state = self.unit_state(self.nodes[901])
        require(state["MainPID"] == "0" and state["ActiveState"] in ("inactive", "failed"),
                "preceding_service_stop_not_observed")
        require(all(self.deploy.present(path)
                    and (self.deploy.identity(path), self.deploy.digest(path)) == saved
                    for path, saved in before_files.items()), "timeout_deleted_configuration")
        require(self.snapshot(self.nodes[902]) == second_before, "timeout_changed_second_node")
        self.health(self.nodes[902])
        require(self.deploy.present(full.COMMAND)
                and (self.deploy.identity(full.COMMAND), self.deploy.digest(full.COMMAND)) == self.manager_command,
                "timeout_removed_recovery_entry")
        require({path.name for path in full.REGISTRY.iterdir()} == {"register.lock", "managed", "purge"},
                "timeout_control_records_not_cleaned")
        self.deploy.safe_path(full.REGISTRY / "purge", directory=True)
        self.check("timeout_preserves_sr_configuration_second_node_and_recovery_record",
                   stopped_node=901, running_node_unchanged=902, command_control_records_removed=True)

    def execute(self):
        require(self.args.mode == "program", "natural_timeout_test_supports_program_only")
        self.baseline()
        self.setup()
        for node in self.nodes.values():
            self.phase = "install_" + str(node["id"])
            self.install(node)
            self.health(node)
            self.snapshot(node)
        self.register()
        paths = [full.REGISTRY / "register.lock", self.deploy.CONFIG_ROOT / "deploy.lock"]
        paths += [self.deploy.RUNTIME_ROOT / str(node_id) / "control.lock" for node_id in self.nodes]
        self.lock_identities = {path: self.deploy.identity(path) for path in paths}
        self.deleted_container_ids = set()
        self.timeout_case()
        self.phase = "retry_after_real_command_timeout"
        self.purge("retry_after_real_command_timeout", "确认")
        self.verify_removed()
        self.check("same_complete_uninstall_cli_recovers_after_natural_timeout")

    def cleanup(self):
        errors = []
        if self.timeout_probe is not None and self.deploy.present(self.timeout_probe):
            try:
                self.deploy.safe_path(self.timeout_probe)
                records = json.loads(self.timeout_probe.read_bytes())["processes"]
                observed = [full.process_evidence(record) for record in records]
                self.result["timeout_processes_before_test_cleanup"] = observed
                self.save()
                # A broken product timeout must not leave the test's stubborn
                # helper behind. Signal only recorded, matching start identities.
                for record in records:
                    if not full.process_stopped(record):
                        os.kill(record["pid"], signal.SIGTERM)
                deadline = time.monotonic() + 1.5
                while any(not full.process_stopped(record) for record in records) and time.monotonic() < deadline:
                    time.sleep(0.05)
                for record in records:
                    if not full.process_stopped(record):
                        os.kill(record["pid"], signal.SIGKILL)
                deadline = time.monotonic() + 2
                while any(not full.process_stopped(record) for record in records) and time.monotonic() < deadline:
                    time.sleep(0.05)
                require(all(full.process_stopped(record) for record in records), "timeout_helper_cleanup_failed")
            except BaseException:
                errors.append("recorded_timeout_process_cleanup")
        cleaned = super().cleanup()
        self.result["cleanup_errors"] += errors
        self.result["cleanup_completed"] = cleaned and not errors
        return self.result["cleanup_completed"]


def main():
    # Reuse the established argument, isolation, result and cleanup contract.
    # This override is confined to this standalone test process.
    original = full.Harness
    full.Harness = TimeoutHarness
    try:
        return full.main()
    finally:
        full.Harness = original


if __name__ == "__main__":
    sys.exit(main())
