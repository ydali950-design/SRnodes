#!/usr/bin/env python3
"""Exercise the Chinese manager against two real, isolated Linux installations.

Restoration uses the local verified install.sh with --node-id; the interactive
download/update path and registration are covered separately by manager.py.
"""
import os
from pathlib import Path
import re
import signal
import stat
import sys
import threading
import time

sys.dont_write_bytecode = True
import multi_instance as multi


require = multi.require


class Harness(multi.Harness):
    def __init__(self, args, deploy, proxy, module, isolation):
        self.retired_containers = {}
        self.retired_cleanup_failed = False
        self.retired_units = []
        self.keepalive_stop = threading.Event()
        self.keepalive_lock = threading.Lock()
        self.keepalive_thread = None
        self.keepalive_error = None
        self.keepalive_count = 0
        self.manager_source = (deploy.identity(args.manager), deploy.digest(args.manager))
        super().__init__(args, deploy, proxy, module, isolation)
        self.result.update(scope="isolated_real_chinese_manager", manager_sha256=self.manager_source[1])
        self.result["not_covered"] += ["interactive_menu_or_manager_registration",
                                       "online_update_download", "uninstall_failure_injection"]
        self.save()

    def manager(self, action, *arguments):
        self.deploy.safe_path(self.args.manager)
        require((self.deploy.identity(self.args.manager), self.deploy.digest(self.args.manager))
                == self.manager_source, "manager_source_changed")
        result, _ = self.command("manager_" + action,
                                 ["/bin/bash", self.args.manager, action, *arguments],
                                 seconds=150, log=True)
        return result

    def configuration(self, node):
        value = {}
        for name, path in (("config", node["config"]), ("managed", node["config"].parent / "managed")):
            self.deploy.safe_path(path)
            require(stat.S_IMODE(path.stat().st_mode) == 0o600, "configuration_permissions")
            value[name] = (self.deploy.identity(path), self.deploy.digest(path))
        return value

    def preserve_second(self, stage):
        second = self.nodes[902]
        with self.keepalive_lock:
            require(self.keepalive_error is None, "second_node_keepalive_failed")
            second["fixture"].echo(second["held"], stage)
        second["fixture"].tcp("tcp", ("new-tcp-" + stage).encode())
        second["fixture"].udp("udp", ("new-udp-" + stage).encode())
        self.health(second)
        self.check(stage + "_preserves_902",
                   self.second_before == self.snapshot(second),
                   original_tcp_connection=True, new_tcp=True, new_udp=True,
                   configuration_and_instance_unchanged=True)

    def start_keepalive(self):
        # The fixture's forwarder intentionally expires idle streams after 60s.
        # Keep the original 902 stream active during bounded service operations.
        second = self.nodes[902]

        def worker():
            while not self.keepalive_stop.wait(5):
                try:
                    with self.keepalive_lock:
                        second["fixture"].echo(second["held"], "manager-operation-keepalive")
                        self.keepalive_count += 1
                except BaseException as error:
                    self.keepalive_error = type(error).__name__
                    return

        self.keepalive_thread = threading.Thread(target=worker, daemon=True)
        self.keepalive_thread.start()

    def first_healthy(self, stage):
        first = self.nodes[901]
        self.health(first)
        first["fixture"].tcp("tcp", ("first-tcp-" + stage).encode())
        first["fixture"].udp("udp", ("first-udp-" + stage).encode())
        self.check(stage + "_901_healthy", self.first_config == self.configuration(first),
                   new_tcp=True, new_udp=True, configuration_unchanged=True)

    def raw_logs(self, node, container=None):
        if self.args.mode == "program":
            args = ["journalctl", "--unit", node["unit"], "--no-pager", "--output", "cat"]
        else:
            args = [*self.docker, "logs", container or node["container"]]
        result, _ = self.command("retained_logs_" + str(node["id"]), args, seconds=15, log=True)
        return result.stdout, result.stderr

    def backup_file(self, path):
        self.deploy.safe_path(path)
        require(stat.S_IMODE(path.stat().st_mode) == 0o600, "backup_file_permissions")
        return path.read_text().splitlines()

    def validate_retired(self, container, record):
        path = record["manifest"]
        self.deploy.safe_path(path)
        require((self.deploy.identity(path), self.deploy.digest(path)) == record["manifest_identity"],
                "retired_container_manifest_changed")
        item = self.inspect(container)
        before = record["before"]
        require(all(item[key] == before[key] for key in
                    ("id", "site", "node", "runtime", "install", "image", "test"))
                and item["name"] == "/" + record["name"]
                and item["state"] in ("exited", "created") and item["restart"] == "no",
                "retired_container_identity_or_state_changed")
        return item

    def container_list(self):
        # A retired container remains owned by this test, never by the baseline.
        # Hide only this separately validated identity from the original harness,
        # which intentionally supports one canonical container per node.
        rows = super().container_list()
        for container, record in self.retired_containers.items():
            require(rows.get(container) == record["name"], "retired_container_missing_or_renamed")
            self.validate_retired(container, record)
            del rows[container]
        return rows

    def remember_owned(self):
        require(not self.retired_cleanup_failed, "retired_container_cleanup_failed")
        return super().remember_owned()

    def uninstall_first(self):
        first = self.nodes[901]
        parent = first["config"].parent
        backups = parent / "backups"
        if self.deploy.present(backups):
            self.deploy.safe_path(backups, directory=True)
            before_backups = set(backups.iterdir())
        else:
            before_backups = set()
        old_logs = self.raw_logs(first)
        require(b"event=api_complete " in b"".join(old_logs), "running_node_log_evidence_missing")
        old = self.unit_state(first) if self.args.mode == "program" else self.container_state(first)
        if self.args.mode == "program":
            old_unit = self.units[901]
            old_target = os.readlink(first["current"])
            enabled, _ = self.command("uninstall_original_enabled",
                                      ["systemctl", "is-enabled", "--quiet", first["unit"]],
                                      expected=None)
            require(enabled.returncode in (0, 1), "unit_enabled_state")
            old_enabled = "1" if enabled.returncode == 0 else "0"
        else:
            old_enabled = "0"
        self.manager("卸载节点", "901", "确认")
        self.deploy.safe_path(backups, directory=True)
        require(stat.S_IMODE(backups.stat().st_mode) == 0o700, "backup_directory_permissions")
        created = set(backups.iterdir()) - before_backups
        require(len(created) == 1, "exactly_one_uninstall_backup")
        backup = created.pop()
        self.deploy.safe_path(backup, directory=True)
        require(stat.S_IMODE(backup.stat().st_mode) == 0o700, "backup_permissions")
        require(self.backup_file(backup / "state") ==
                ["srnodes-uninstall-v1", "901", self.args.mode, "1", old_enabled],
                "uninstall_state_record")
        require(self.backup_file(parent / "uninstalled") ==
                ["srnodes-uninstalled-v1", "901", self.args.mode, self.first_config["config"][1]],
                "uninstall_marker")
        require(self.first_config == self.configuration(first), "uninstall_changed_configuration")
        if self.args.mode == "program":
            require(not self.deploy.present(first["unit_path"])
                    and not self.deploy.present(first["current"]), "uninstall_program_still_registered")
            self.backup_file(backup / "unit")
            require(self.deploy.digest(backup / "unit") == old_unit[1]
                    and self.backup_file(backup / "current-target") == [old_target],
                    "uninstall_program_backup")
            state, _ = self.command("uninstalled_unit_state",
                                    ["systemctl", "show", "--property=MainPID", "--property=ActiveState",
                                     "--no-pager", first["unit"]])
            properties = dict(line.split("=", 1) for line in state.stdout.decode().splitlines() if "=" in line)
            require(properties.get("MainPID") == "0" and properties.get("ActiveState") in
                    ("inactive", "failed"), "uninstalled_unit_still_running")
            self.retired_units.append({"node_id": 901, "identity": old_unit,
                                       "backup": str(backup), "original_pid": old["MainPID"]})
            del self.units[901]
            new_logs = self.raw_logs(first)
        else:
            lines = self.backup_file(backup / "container")
            backup_name = first["name"] + "-backup-" + backup.name
            require(lines == [old["id"], first["name"], backup_name, "unless-stopped"],
                    "uninstall_container_record")
            manifest = backup / "container"
            record = {"before": old, "name": backup_name, "manifest": manifest,
                      "manifest_identity": (self.deploy.identity(manifest), self.deploy.digest(manifest))}
            self.validate_retired(old["id"], record)
            self.retired_containers[old["id"]] = record
            del self.owned_containers[old["id"]]
            del first["container"]
            self.remember_owned()
            new_logs = self.raw_logs(first, old["id"])
        self.check("uninstall_901_preserves_configuration_and_historical_logs",
                   all(previous in current for previous, current in zip(old_logs, new_logs)),
                   original_log_bytes=len(old_logs[0]) + len(old_logs[1]),
                   private_backup_verified=True, original_backend_retired=True)
        self.result["retired_units"] = self.retired_units
        self.result["retired_container_ids"] = list(self.retired_containers)
        response = self.manager("状态", "901")
        require("已卸载，配置已保留".encode() in response.stdout, "uninstalled_status_chinese")
        self.preserve_second("uninstall_901")
        self.phase = "restore_901_from_retained_configuration"
        self.install(first, by_id=True)
        self.first_healthy("restore_901")
        if self.args.mode == "docker":
            require(first["container"] != old["id"], "restore_requires_new_container")
            self.validate_retired(old["id"], self.retired_containers[old["id"]])
            self.check("restore_901_keeps_original_backup_container", backup_stopped=True,
                       backup_restart_disabled=True, new_container_healthy=True)
        self.preserve_second("restore_901")

    def execute(self):
        self.baseline()
        self.setup()
        for node in self.nodes.values():
            self.phase = "install_" + str(node["id"])
            self.install(node)
            self.health(node)
            self.snapshot(node)
        self.exercise()
        first = self.nodes[901]
        self.first_config = self.configuration(first)
        self.second_before = self.snapshot(self.nodes[902])
        self.start_keepalive()
        self.phase = "manager_list_and_status"
        listing = self.manager("列表")
        mode_name = "独立程序" if self.args.mode == "program" else "Docker 容器"
        require(all(("节点 " + str(node_id) + "  " + mode_name).encode() in listing.stdout
                    for node_id in (901, 902)), "both_nodes_listed_in_chinese")
        status = self.manager("状态", "901")
        require("运行中，健康检查通过".encode() in status.stdout, "running_status_chinese")
        details = self.manager("详情", "901")
        version, _ = self.command("manager_expected_runtime_version",
                                  [str(self.args.bundle / "jz-node"), "--version"], seconds=5)
        match = re.fullmatch(rb"JZ-Speed-Cloud-Node/([0-9]+\.[0-9]+\.[0-9]+)\n", version.stdout)
        require(match is not None, "runtime_version_protocol")
        self.check("details_matches_real_runtime_and_configuration",
                   "运行中 | 自启动：是".encode() in details.stdout
                   and "当前已安装程序版本：".encode() + match[1] in details.stdout
                   and ("配置位置：" + str(first["config"])).encode() in details.stdout
                   and b"\x1b[" not in details.stdout)
        self.preserve_second("list_and_status")
        self.phase = "manager_stop_901"
        self.manager("停止", "901")
        if self.args.mode == "program":
            stopped = self.unit_state(first)
            require(stopped["MainPID"] == "0" and stopped["ActiveState"] in ("inactive", "failed"),
                    "manager_stop_program")
        else:
            require(self.container_state(first)["state"] in ("exited", "created"), "manager_stop_container")
            details = self.manager("详情", "901")
            self.check("stopped_docker_details_do_not_restart_container",
                       "未运行，暂不可读取".encode() in details.stdout
                       and self.container_state(first)["state"] in ("exited", "created"))
        self.check("stop_901_configuration_preserved", self.first_config == self.configuration(first))
        self.preserve_second("stop_901")
        self.phase = "manager_start_901"
        self.manager("启动", "901")
        self.first_healthy("start_901")
        self.preserve_second("start_901")
        self.phase = "manager_restart_901"
        before = self.snapshot(first)
        self.manager("重启", "901")
        self.first_healthy("restart_901")
        after = self.snapshot(first)
        changed = before["instance"] != after["instance"] if self.args.mode == "program" else (
            before["instance"] == after["instance"] and before["started"] != after["started"])
        self.check("restart_901_backend_restarted", changed)
        self.preserve_second("restart_901")
        self.phase = "manager_logs_901"
        logs = self.manager("日志", "901")
        require("节点 901 最近100行程序日志".encode() in logs.stdout, "logs_chinese_heading")
        self.preserve_second("logs_901")
        self.phase = "manager_uninstall_901"
        self.uninstall_first()

    def cleanup(self):
        retired_errors = []
        self.keepalive_stop.set()
        if self.keepalive_thread:
            self.keepalive_thread.join(timeout=5)
            if self.keepalive_thread.is_alive():
                retired_errors.append("second_node_keepalive_thread_alive")
        if self.keepalive_error is not None:
            retired_errors.append("second_node_keepalive_failed")
        self.result["original_902_connection_keepalive_count"] = self.keepalive_count
        for container, record in tuple(self.retired_containers.items()):
            try:
                self.validate_retired(container, record)
                self.dc("remove_owned_retired_container", "rm", container)
                require(container not in super().container_list(), "retired_container_removal_failed")
                del self.retired_containers[container]
            except BaseException:
                retired_errors.append("retired_container_identity_or_removal")
        # The base cleanup still stops independently verified current nodes, but
        # its ownership error prevents removal of services/shared roots if a
        # retained backup could not be safely accounted for and removed.
        self.retired_cleanup_failed = any(error in ("second_node_keepalive_thread_alive",
                                                   "retired_container_identity_or_removal")
                                          for error in retired_errors)
        cleaned = super().cleanup()
        try:
            self.deploy.safe_path(self.args.manager)
            require((self.deploy.identity(self.args.manager), self.deploy.digest(self.args.manager))
                    == self.manager_source, "manager_source_changed")
        except BaseException:
            retired_errors.append("manager_source_validation")
        self.result["cleanup_errors"] += retired_errors
        self.result["remaining_retired_container_ids"] = list(self.retired_containers)
        self.result["cleanup_completed"] = cleaned and not retired_errors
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
        for name in ("bundle", "client", "manager", "output"):
            parser.add_argument("--" + name, type=Path, required=True)
        args = parser.parse_args()
        require(sys.platform == "linux" and os.geteuid() == 0 and os.uname().machine == "x86_64",
                "isolated_linux_amd64_root_required")
        script = Path(__file__).absolute()
        deploy = multi.load_module(script.with_name("run.py"), "srnodes_manager_install_fixture")
        proxy_path = script.parents[2] / "rust-runtime-acceptance/proxy_multi.py"
        for path in (script, script.with_name("multi_instance.py"), script.with_name("run.py"),
                     proxy_path, proxy_path.with_name("run.py"), args.client, args.manager):
            deploy.safe_path(path)
        deploy.safe_path(args.bundle, directory=True)
        for name in deploy.BUNDLE_FILES:
            deploy.safe_path(args.bundle / name)
        proxy = multi.load_module(proxy_path, "srnodes_manager_proxy_fixture")
        module = proxy.load_fixture(901)
        phase = "isolation"
        probe = deploy.IsolationProbe()
        module.Fixture.isolation(probe)
        phase = "output_directory"
        require(args.output.is_absolute() and ".." not in args.output.parts
                and not deploy.present(args.output) and args.output.name not in ("", ".", "..")
                and not any(c in str(args.output) for c in "\n\r\t"), "output_must_be_new_private_path")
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
    print("PASSED manager_real" if passed else "FAILED " +
          (harness.result.get("failed_stage", phase) if harness else phase))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
