#!/usr/bin/env python3
"""Full uninstall acceptance with real isolated systemd/Docker installations.

Uses only synthetic loopback API credentials. Run program and Docker separately
in fresh remote rootfs/PID/network namespaces, never against installed nodes.
"""
import fcntl
import json
import os
from pathlib import Path
import pty
import select
import shlex
import signal
import stat
import subprocess
import sys
import termios
import time

sys.dont_write_bytecode = True
import manager_real as retained


multi = retained.multi
require = multi.require
COMMAND = Path("/usr/local/bin/SR")
REGISTRY = Path("/usr/local/lib/srnodes-manager")


def process_stopped(record):
    try:
        fields = (Path("/proc") / str(record["pid"]) / "stat").read_text().split(") ", 1)[1].split()
        return fields[19] != record["starttime"] or fields[0] == "Z"
    except FileNotFoundError:
        return True


def process_evidence(record):
    value = {"pid": record["pid"], "expected_starttime": record["starttime"],
             "starttime": None, "state": None, "ppid": None, "pgrp": None,
             "session": None, "present": False, "stopped": True}
    try:
        fields = (Path("/proc") / str(record["pid"]) / "stat").read_text().split(") ", 1)[1].split()
    except FileNotFoundError:
        return value
    value.update(starttime=fields[19], state=fields[0], ppid=int(fields[1]),
                 pgrp=int(fields[2]), session=int(fields[3]), present=True,
                 stopped=fields[19] != record["starttime"] or fields[0] == "Z")
    return value


class Harness(retained.Harness):
    def __init__(self, args, deploy, proxy, module, isolation):
        self.manager_registry = None
        self.manager_command = None
        self.sentinel = None
        self.purge_started = False
        self.purge_reconciled = False
        self.purge_completed = False
        super().__init__(args, deploy, proxy, module, isolation)
        self.result.update(scope="isolated_real_full_uninstall", not_covered=[
            "production_network", "mixed_program_and_docker_in_one_invocation",
            "power_loss_or_sigkill", "daemon_or_host_reboot", "hostile_root_changes",
            "custom_runtime_directory", "all_possible_filesystem_failures"])
        self.save()

    def baseline(self):
        require(not self.deploy.present(COMMAND) and not self.deploy.present(REGISTRY),
                "manager_baseline_present")
        super().baseline()

    def register(self):
        self.manager("--register")
        self.deploy.safe_path(REGISTRY, directory=True)
        self.deploy.safe_path(COMMAND)
        self.manager_registry = self.deploy.identity(REGISTRY)
        self.manager_command = (self.deploy.identity(COMMAND), self.deploy.digest(COMMAND))
        require(self.manager_command[1] == self.manager_source[1]
                and (REGISTRY / "managed").read_text().splitlines()
                == ["srnodes-manager-v1", self.manager_source[1]], "registered_manager_identity")

    def purge(self, name, *arguments, expected=0):
        return self.command(name, ["/bin/bash", self.args.manager, "完整卸载", *arguments],
                            expected=expected, seconds=240, log=True)[0]

    def menu(self, confirm):
        """Drive the installed, unmodified SR with a real terminal."""
        transcript = bytearray()
        pid, fd = pty.fork()
        if pid == 0:
            os.execve("/bin/bash", ["/bin/bash", str(COMMAND)], self.env)
        before_terminal = termios.tcgetattr(fd)
        reaped = False
        started = time.monotonic()
        try:
            steps = [("请输入选项：", b"12\n"), ("[Y/n]（回车执行）：", confirm)]
            if confirm == b"n\n":
                steps.append(("请输入选项：", b"0\n"))
            consumed = 0
            for marker, answer in steps:
                deadline = time.monotonic() + 20
                encoded = marker.encode()
                while True:
                    pending = transcript[consumed:]
                    index = pending.find(encoded)
                    if index >= 0 and b"> " in pending[index + len(encoded):]:
                        consumed = len(transcript)
                        os.write(fd, answer)
                        break
                    require(time.monotonic() < deadline, "real_menu_prompt_timeout")
                    if select.select([fd], [], [], 0.2)[0]:
                        chunk = os.read(fd, 65536)
                        require(bool(chunk), "real_menu_closed_before_confirmation")
                        transcript.extend(chunk)
            deadline = time.monotonic() + 240
            while True:
                child, status = os.waitpid(pid, os.WNOHANG)
                if child:
                    reaped = True
                    require(os.waitstatus_to_exitcode(status) == 0, "real_menu_exit_status")
                    require(termios.tcgetattr(fd) == before_terminal, "real_menu_terminal_not_restored")
                    return
                require(time.monotonic() < deadline, "real_menu_completion_timeout")
                if select.select([fd], [], [], 0.2)[0]:
                    try:
                        chunk = os.read(fd, 65536)
                    except OSError:
                        chunk = b""
                    transcript.extend(chunk)
        finally:
            if not reaped:
                os.killpg(pid, signal.SIGTERM)
                deadline = time.monotonic() + 75
                while time.monotonic() < deadline:
                    if os.waitpid(pid, os.WNOHANG)[0]:
                        reaped = True
                        break
                    time.sleep(0.1)
                if not reaped:
                    os.killpg(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
            os.close(fd)
            name = "menu-cancel.log" if confirm == b"n\n" else "menu-purge.log"
            self.deploy.private_write(self.output / name, self.redact(bytes(transcript)))
            self.result.setdefault("real_terminal_sessions", []).append({
                "operation": name, "seconds": round(time.monotonic() - started, 3),
                "completed": reaped})
            self.save()

    def unchanged(self, before, name):
        self.check(name, before == {node_id: self.snapshot(node) for node_id, node in self.nodes.items()}
                   and self.deploy.present(COMMAND)
                   and (self.deploy.identity(COMMAND), self.deploy.digest(COMMAND)) == self.manager_command)

    def rejection_cases(self):
        self.phase = "confirmation_and_lock_rejections"
        before = {node_id: self.snapshot(node) for node_id, node in self.nodes.items()}
        for index, arguments in enumerate(((), ("yes",), ("确认", "extra"))):
            self.purge("reject_purge_arguments_" + str(index), *arguments, expected=1)
            self.unchanged(before, "purge_arguments_" + str(index) + "_no_changes")
        self.menu(b"n\n")
        self.unchanged(before, "real_menu_no_preserves_running_nodes_and_sr")
        for name, path in (("registration", REGISTRY / "register.lock"),
                           ("deployment", self.deploy.CONFIG_ROOT / "deploy.lock")):
            self.deploy.safe_path(path)
            with path.open("rb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                response = self.purge("reject_held_" + name + "_lock", "确认", expected=1)
                self.check("held_" + name + "_lock_rejected", response.returncode != 0)
            self.unchanged(before, "held_" + name + "_lock_no_changes")
        self.phase = "unknown_file_rejection"
        path = self.nodes[902]["config"].parent / "unowned-test-file"
        self.deploy.private_write(path, b"synthetic unrelated data\n")
        saved = (self.deploy.identity(path), self.deploy.digest(path))
        try:
            self.purge("reject_unknown_config_file", "确认", expected=1)
            self.check("unknown_file_never_deleted", self.deploy.present(path)
                       and (self.deploy.identity(path), self.deploy.digest(path)) == saved)
            self.unchanged(before, "unknown_file_preflight_preserves_all_nodes")
        finally:
            require(self.deploy.present(path)
                    and (self.deploy.identity(path), self.deploy.digest(path)) == saved,
                    "unknown_test_file_identity_changed")
            path.unlink()
        self.phase = "same_device_bind_mount_rejections"
        targets = [("configuration_directory", self.nodes[902]["config"].parent),
                   ("configuration_file", self.nodes[902]["config"])]
        if self.args.mode == "program":
            targets.append(("program_release", self.nodes[902]["current"].resolve(strict=True)))
        for name, target in targets:
            original = self.deploy.identity(target)
            self.command("create_bind_mount_" + name, ["mount", "--bind", target, target])
            try:
                require(self.deploy.identity(target) == original, "bind_mount_changed_device_or_inode")
                self.purge("reject_bind_mount_" + name, "确认", expected=1)
                self.unchanged(before, "same_device_" + name + "_mount_prevents_all_deletion")
            finally:
                try:
                    self.command("remove_bind_mount_" + name, ["umount", target])
                except BaseException:
                    # Do not let normal recursive fixture cleanup cross a mount
                    # that this test could not remove.
                    self.purge_started = True
                    self.purge_reconciled = False
                    raise

    def create_unrelated_container(self):
        if self.args.mode != "docker":
            return
        image = self.container_state(self.nodes[902])["image"]
        response = self.dc("create_unrelated_container", "create", "--name", "purge-unrelated-" + self.nonce,
                           "--network", "none", "--restart", "no", "--label",
                           "io.jznode.deploy-test=" + self.nonce, image, "--version")
        container = response.stdout.decode().strip()
        require(self.deploy.HEX64.fullmatch(container), "unrelated_container_id")
        item = self.inspect(container)
        require(item["id"] == container and item["test"] == self.nonce and item["image"] == image
                and item["state"] == "created", "unrelated_container_identity")
        self.sentinel = item
        # Owned by this harness separately; do not let the inherited node tracker
        # adopt it as a managed installation or remove it during normal cleanup.
        self.baseline_containers.add(container)

    def stop_keepalive(self):
        self.keepalive_stop.set()
        if self.keepalive_thread:
            self.keepalive_thread.join(timeout=5)
            require(not self.keepalive_thread.is_alive(), "keepalive_thread_still_running")
        require(self.keepalive_error is None, "keepalive_failed_before_full_uninstall")

    def parent_term(self):
        self.phase = "parent_only_term_at_first_mutation"
        before = {node_id: self.snapshot(node) for node_id, node in self.nodes.items()}
        helper = self.output / "blocked-uninstall.py"
        marker = self.output / "blocked-uninstall.json"
        self.deploy.private_write(helper, '''import json, os, signal, sys, time
from pathlib import Path
target = Path(sys.argv[1])
top = int(sys.argv[2])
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
def terminate(signum, frame):
    sys.exit(143)
signal.signal(signal.SIGTERM, terminate)
with target.open('x') as stream:
    json.dump(rows, stream)
while True:
    time.sleep(1)
''')
        if self.args.mode == "program":
            expected = ["--foreground", "--kill-after=2s", "60s", "systemctl", "stop", self.nodes[901]["unit"]]
        else:
            expected = ["--foreground", "--kill-after=2s", "10s", "docker", "--host", "unix:///var/run/docker.sock",
                        "update", "--restart=no", self.nodes[901]["container"]]
        conditions = ["$# == " + str(len(expected))]
        conditions += ["${" + str(index) + "} == " + shlex.quote(value)
                       for index, value in enumerate(expected, 1)]
        key = "BASH_FUNC_timeout%%"
        require(key not in self.env, "timeout_override_already_present")
        environment = dict(self.env)
        environment[key] = ("() { if [[ " + " && ".join(conditions) + " ]]; then python3 "
                            + shlex.quote(str(helper)) + " " + shlex.quote(str(marker))
                            + " \"$SR_PURGE_TEST_ROOT\"; return \"$?\"; fi; command timeout \"$@\"; }")
        process = subprocess.Popen(["/bin/bash", "-c",
                                    'export SR_PURGE_TEST_ROOT=$$; exec /bin/bash "$@"',
                                    "purge-test", str(self.args.manager), "完整卸载", "确认"],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env=environment, start_new_session=True)
        self.purge_started = True
        stdout, stderr = b"", b""
        records = []
        try:
            deadline = time.monotonic() + 30
            while not self.deploy.present(marker) and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            require(self.deploy.present(marker), "parent_term_did_not_reach_first_mutation")
            # The helper publishes only after installing its termination handler.
            deadline = time.monotonic() + 2
            while True:
                try:
                    records = json.loads(marker.read_bytes())
                    break
                except json.JSONDecodeError:
                    require(time.monotonic() < deadline, "parent_term_probe_not_complete")
                    time.sleep(0.01)
            require(type(records) is list and len(records) >= 2 and records[-1]["pid"] == process.pid,
                    "parent_term_probe_ancestry")
            cancelled_at = time.monotonic()
            process.send_signal(signal.SIGTERM)
            stdout, stderr = process.communicate(timeout=15)
            observed = [process_evidence(record) for record in records]
            self.result["parent_term_process_evidence"] = {
                "parent_pid": process.pid, "parent_exit_code": process.returncode,
                "seconds_after_signal": round(time.monotonic() - cancelled_at, 6),
                "immediately_after_parent_exit": observed}
            self.save()
            require(process.returncode == 143, "parent_term_exit_not_143")
            require(time.monotonic() - cancelled_at < 8, "parent_term_waited_for_blocked_command")
            require(all(item["stopped"] for item in observed), "parent_term_left_uninstall_child_alive")
            self.unchanged(before, "parent_only_term_preserves_nodes_before_first_mutation")
            self.check("parent_only_term_reaches_and_reaps_all_recorded_processes", parent_only_signal=True,
                       actual_blocking_step_observed=True, recorded_processes=len(records), exit_code=143)
        finally:
            evidence = self.result.setdefault("parent_term_process_evidence", {
                "parent_pid": process.pid, "parent_exit_code": process.poll()})
            evidence["before_test_cleanup"] = [process_evidence(record) for record in records]
            self.save()
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    stdout, stderr = process.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    stdout, stderr = process.communicate(timeout=10)
            # Only recorded children whose start identity still matches can be
            # cleaned after a failed cancellation assertion.
            for record in records:
                if not process_stopped(record):
                    os.kill(record["pid"], signal.SIGTERM)
            deadline = time.monotonic() + 3
            while any(not process_stopped(record) for record in records) and time.monotonic() < deadline:
                time.sleep(0.05)
            for record in records:
                if not process_stopped(record):
                    os.kill(record["pid"], signal.SIGKILL)
            self.deploy.private_write(self.output / "parent-term.stdout.log", self.redact(stdout))
            self.deploy.private_write(self.output / "parent-term.stderr.log", self.redact(stderr))

    def partial_failure(self):
        self.phase = "partial_uninstall_failure"
        key = "BASH_FUNC_timeout%%"
        require(key not in self.env, "timeout_override_already_present")
        marker = self.output / "injected-delete-failure"
        require(not self.deploy.present(marker), "fault_marker_exists")
        if self.args.mode == "program":
            expected = ["--foreground", "--kill-after=2s", "10s", "systemctl", "disable", self.nodes[901]["unit"]]
        else:
            expected = ["--foreground", "--kill-after=2s", "15s", "docker", "--host", "unix:///var/run/docker.sock",
                        "container", "rm", self.nodes[901]["container"]]
        conditions = ["$# == " + str(len(expected))]
        conditions += ["${" + str(index) + "} == " + shlex.quote(value)
                       for index, value in enumerate(expected, 1)]
        self.env[key] = ("() { if [[ " + " && ".join(conditions) + " ]]; then "
                         "(set -o noclobber; printf 'injected\\n' > " + shlex.quote(str(marker))
                         + ") || return 43; return 42; fi; command timeout \"$@\"; }")
        self.purge_started = True
        try:
            self.purge("full_uninstall_injected_failure", "确认", expected=1)
        finally:
            self.env.pop(key)
        require(self.deploy.present(marker) and marker.read_bytes() == b"injected\n",
                "failure_injection_not_reached")
        self.check("actual_delete_phase_failure_keeps_recovery_entry",
                   self.deploy.present(COMMAND) and self.deploy.present(REGISTRY / "purge")
                   and (self.deploy.identity(COMMAND), self.deploy.digest(COMMAND)) == self.manager_command,
                   injection_reached=True)
        if self.args.mode == "program":
            state, _ = self.command("stopped_program_after_failed_uninstall", ["systemctl", "show",
                                    "--property=MainPID", "--value", self.nodes[901]["unit"]])
            require(state.stdout.strip() == b"0", "partial_failure_did_not_stop_program")
        else:
            item = self.inspect(self.nodes[901]["container"])
            require(item["state"] in ("created", "exited") and item["restart"] == "no",
                    "partial_failure_did_not_stop_container")

    def held_runtime_lock(self):
        if self.args.mode != "program":
            return
        self.phase = "runtime_lock_contention_on_retry"
        path = self.deploy.RUNTIME_ROOT / "901/control.lock"
        self.deploy.safe_path(path)
        before = {node_id: self.configuration(node) for node_id, node in self.nodes.items()}
        with path.open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.purge("retry_rejects_held_runtime_lock", "确认", expected=1)
            self.check("runtime_lock_contention_preserves_files_and_recovery_entry",
                       before == {node_id: self.configuration(node) for node_id, node in self.nodes.items()}
                       and self.deploy.present(COMMAND) and self.deploy.present(REGISTRY / "purge"))

    def empty_uninstall(self):
        self.phase = "full_uninstall_without_nodes"
        self.register()
        self.purge_reconciled = False
        self.purge("full_uninstall_without_nodes", "确认")
        require(not self.deploy.present(COMMAND) and not self.deploy.present(REGISTRY / "managed")
                and not self.deploy.present(REGISTRY / "purge")
                and not self.deploy.present(REGISTRY / "purge-complete"), "empty_uninstall_not_complete")
        for path, saved in self.lock_identities.items():
            require(self.deploy.present(path) and self.deploy.identity(path) == saved,
                    "empty_uninstall_changed_lock")
        self.check("zero_nodes_removes_reinstalled_manager_and_keeps_lock_identities")
        self.purge_reconciled = True

    def verify_removed(self):
        self.phase = "verify_full_uninstall_postconditions"
        for node_id, node in self.nodes.items():
            require(not self.deploy.present(node["config"].parent), "node_configuration_remains")
            require(not self.deploy.present(self.deploy.PROGRAM_ROOT / "nodes" / str(node_id)),
                    "node_program_files_remain")
            require(not self.deploy.present(node["unit_path"]), "node_unit_file_remains")
            if self.args.mode == "program":
                response, _ = self.command("removed_unit_" + str(node_id), ["systemctl", "show",
                                           "--property=MainPID", "--property=LoadState", node["unit"]])
                values = dict(line.split("=", 1) for line in response.stdout.decode().splitlines() if "=" in line)
                require(values.get("MainPID") == "0" and values.get("LoadState") == "not-found",
                        "removed_unit_still_loaded_or_running")
                runtime = self.deploy.RUNTIME_ROOT / str(node_id)
                self.deploy.safe_path(runtime, directory=True)
                require({path.name for path in runtime.iterdir()} == {"control.lock"},
                        "runtime_private_files_remain")
            self.check("node_" + str(node_id) + "_program_config_and_service_removed")
        if self.docker:
            rows = self.deploy.Harness.container_list(self)
            require(not self.deleted_container_ids.intersection(rows), "current_or_backup_container_remains")
            require(set(rows) == self.baseline_containers, "unrelated_container_set_changed")
            if self.sentinel:
                require(self.inspect(self.sentinel["id"]) == self.sentinel, "unrelated_container_changed")
                image = self.dc("shared_image_preserved", "image", "inspect", "--format", "{{.Id}}",
                                self.sentinel["image"])
                require(image.stdout.decode().strip() == self.sentinel["image"], "shared_image_deleted")
            self.check("current_and_retained_containers_removed_unrelated_container_and_shared_image_preserved")
        for path, saved in self.lock_identities.items():
            self.deploy.safe_path(path)
            require(self.deploy.identity(path) == saved, "lock_file_deleted_or_replaced")
        self.check("deployment_registration_and_runtime_locks_keep_same_inodes")
        require(not self.deploy.present(COMMAND) and not self.deploy.present(REGISTRY / "managed")
                and not self.deploy.present(REGISTRY / "purge")
                and not self.deploy.present(REGISTRY / "purge-complete"), "manager_or_recovery_record_remains")
        require({path.name for path in REGISTRY.iterdir()} == {"register.lock"},
                "manager_control_records_remain")
        self.check("sr_entry_and_registration_removed_only_after_all_nodes")
        # These removals were explicitly checked above. Keep common fixture
        # cleanup strict instead of teaching it to ignore missing resources.
        self.units.clear()
        self.owned_containers.clear()
        self.retired_containers.clear()
        for node in self.nodes.values():
            node.pop("container", None)
        for path in tuple(self.created_roots):
            if not self.deploy.present(path):
                require(path == self.deploy.PROGRAM_ROOT, "unexpected_shared_root_removed")
                del self.created_roots[path]
        self.purge_reconciled = True
        self.purge_completed = True

    def execute(self):
        self.baseline()
        self.setup()
        for node in self.nodes.values():
            self.phase = "install_" + str(node["id"])
            self.install(node)
            self.health(node)
            self.snapshot(node)
        self.exercise()
        self.register()
        self.first_config = self.configuration(self.nodes[901])
        self.second_before = self.snapshot(self.nodes[902])
        self.start_keepalive()
        self.rejection_cases()
        self.phase = "retained_uninstall_then_restore"
        self.uninstall_first()
        self.create_unrelated_container()
        self.stop_keepalive()
        paths = [REGISTRY / "register.lock", self.deploy.CONFIG_ROOT / "deploy.lock"]
        if self.args.mode == "program":
            paths += [self.deploy.RUNTIME_ROOT / str(node_id) / "control.lock" for node_id in self.nodes]
        self.lock_identities = {path: self.deploy.identity(path) for path in paths}
        self.deleted_container_ids = set(self.owned_containers) | set(self.retired_containers)
        self.parent_term()
        self.partial_failure()
        self.held_runtime_lock()
        self.phase = "retry_via_menu_12_default_confirmation"
        self.menu(b"\n")
        self.verify_removed()
        self.empty_uninstall()

    def cleanup(self):
        errors = []
        self.keepalive_stop.set()
        if self.keepalive_thread:
            self.keepalive_thread.join(timeout=5)
        if self.sentinel:
            try:
                require(self.inspect(self.sentinel["id"]) == self.sentinel, "unrelated_cleanup_identity_changed")
                self.dc("cleanup_exact_unrelated_test_container", "rm", self.sentinel["id"])
                self.baseline_containers.remove(self.sentinel["id"])
                self.sentinel = None
            except BaseException:
                errors.append("unrelated_container_cleanup")
        if self.purge_started and not self.purge_reconciled:
            # A failed product assertion must never turn into broad cleanup of
            # partially missing or replaced resources. The outer runner owns
            # disposal of the entire isolated rootfs after evidence collection.
            if self.forwarding:
                try:
                    self.forwarding.cleanup()
                    self.forwarding.save()
                except BaseException:
                    errors.append("forwarding_fixture_cleanup")
            errors.append("partial_purge_state_preserved_for_inspection")
            self.result.update(cleanup_completed=False, cleanup_errors=errors)
            return False
        cleaned = super().cleanup()
        if self.manager_registry is not None:
            try:
                self.deploy.safe_path(REGISTRY, directory=True)
                require(self.deploy.identity(REGISTRY) == self.manager_registry,
                        "manager_registry_cleanup_identity")
                if self.deploy.present(COMMAND):
                    require((self.deploy.identity(COMMAND), self.deploy.digest(COMMAND)) == self.manager_command,
                            "manager_command_cleanup_identity")
                    self.manager("卸载管理命令", "确认")
                require({path.name for path in REGISTRY.iterdir()} == {"register.lock"},
                        "manager_registry_unexpected_remaining_files")
                (REGISTRY / "register.lock").unlink()
                REGISTRY.rmdir()
            except BaseException:
                errors.append("manager_registry_cleanup")
        self.result["cleanup_errors"] += errors
        self.result["cleanup_completed"] = cleaned and not errors
        return self.result["cleanup_completed"]


def main():
    os.umask(0o077)
    harness = None
    phase = "arguments"

    def terminate(signum, frame):
        raise InterruptedError("termination")

    signal.signal(signal.SIGTERM, terminate)
    try:
        parser = multi.Parser(allow_abbrev=False, add_help=False)
        parser.add_argument("--mode", choices=("program", "docker"), required=True)
        for name in ("bundle", "client", "manager", "fixture", "output"):
            parser.add_argument("--" + name, type=Path, required=True)
        args = parser.parse_args()
        require(sys.platform == "linux" and os.geteuid() == 0 and os.uname().machine == "x86_64",
                "isolated_linux_amd64_root_required")
        script = Path(__file__).absolute()
        deploy = multi.load_module(script.with_name("run.py"), "srnodes_purge_install_fixture")
        proxy_path = script.parents[2] / "rust-runtime-acceptance/proxy_multi.py"
        require(args.fixture == proxy_path.with_name("run.py"), "exact_runtime_fixture_required")
        for path in (script, script.with_name("manager_real.py"), script.with_name("multi_instance.py"),
                     script.with_name("run.py"), proxy_path, args.fixture, args.client, args.manager):
            deploy.safe_path(path)
        deploy.safe_path(args.bundle, directory=True)
        for name in deploy.BUNDLE_FILES:
            deploy.safe_path(args.bundle / name)
        proxy = multi.load_module(proxy_path, "srnodes_purge_proxy_fixture")
        module = proxy.load_fixture(901)
        phase = "isolation"
        probe = deploy.IsolationProbe()
        module.Fixture.isolation(probe)
        require(args.output.is_absolute() and ".." not in args.output.parts
                and not deploy.present(args.output) and args.output.name not in ("", ".", "..")
                and not any(value in str(args.output) for value in "\n\r\t"), "new_private_output_required")
        deploy.safe_path(args.output.parent, directory=True)
        args.output.mkdir(mode=0o700)
        harness = Harness(args, deploy, proxy, module, probe.evidence)
        harness.execute()
        harness.result["status"] = "passed"
    except BaseException as error:
        if harness:
            harness.result.update(status="failed", failed_stage=harness.phase,
                                  failure_type=type(error).__name__)
            known = [multi.Failure, harness.deploy.Failure, harness.proxy.Failure]
            if harness.forwarding:
                known += [fixture.proxy_module.Failure for fixture in harness.forwarding.fixtures]
            if isinstance(error, tuple(known)):
                harness.result["failure_code"] = harness.redact(str(error).encode()).decode()[:160]
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        if harness:
            try:
                cleaned = harness.cleanup()
            except BaseException:
                cleaned = False
                harness.result.update(cleanup_completed=False, cleanup_errors=["cleanup_exception"])
            if not cleaned:
                harness.result["status"] = "failed"
                harness.result.setdefault("failed_stage", "cleanup")
            harness.result["finished"] = time.time()
            harness.save()
    passed = harness is not None and harness.result["status"] == "passed"
    print("PASSED full_uninstall" if passed else "FAILED "
          + (harness.result.get("failed_stage", phase) if harness else phase))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
