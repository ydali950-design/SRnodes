#!/usr/bin/env python3
"""Real update-only acceptance; run only in a fresh isolated Linux rootfs."""
import os
from pathlib import Path
import signal
import subprocess
import time

import run as deploy


class UpdateExistingHarness(deploy.Harness):
    def update(self, name, bundle=None, expected=0, digest=None, extra=()):
        result, elapsed = self.install(name, by_id=True, bundle=bundle, expected=expected,
                                       extra_options=("--update-existing",
                                                      digest or deploy.digest(deploy.MANAGED), *extra))
        deploy.require(result.returncode == expected, name + "_exact_status")
        return result, elapsed

    def control(self, running, enabled=True, policy="unless-stopped"):
        if self.args.mode == "program":
            self.command("set_enabled", ["systemctl", "enable" if enabled else "disable", deploy.UNIT])
            self.command("set_running", ["systemctl", "start" if running else "stop", deploy.UNIT], seconds=65)
        else:
            item = self.inspect(deploy.CONTAINER_NAME)
            self.dc("set_policy", "update", "--restart=" + policy, item["id"])
            self.dc("set_running", *( ["start", item["id"]] if running else
                                     ["stop", "--time", "45", item["id"]] ), seconds=65)
        if running:
            self.health()

    def state(self):
        if self.args.mode == "program":
            values = {}
            for key in ("ActiveState", "MainPID", "ExecMainStatus"):
                response, _ = self.command("read_" + key, ["systemctl", "show", "--property=" + key,
                                                           "--value", deploy.UNIT])
                values[key] = response.stdout.strip().decode()
            response, _ = self.command("read_enabled", ["systemctl", "is-enabled", "--quiet", deploy.UNIT],
                                       expected=None)
            deploy.require(response.returncode in (0, 1), "enabled_read_status")
            return {"running": values["ActiveState"] == "active", "enabled": response.returncode == 0,
                    "instance": values["MainPID"], "current": os.readlink(deploy.CURRENT),
                    "current_inode": deploy.identity(deploy.CURRENT), "exit": values["ExecMainStatus"],
                    "state": values["ActiveState"]}
        item = self.inspect(deploy.CONTAINER_NAME)
        response = self.dc("read_policy", "container", "inspect", "--format",
                           '{{.HostConfig.RestartPolicy.Name}}|{{.HostConfig.RestartPolicy.MaximumRetryCount}}',
                           item["id"])
        return {"running": item["state"] == "running", "instance": item["id"], "current": item["image"],
                "state": item["state"], "policy": response.stdout.strip().decode(), "started": item["started"]}

    def files(self):
        return tuple((deploy.identity(path), deploy.digest(path))
                     for path in (deploy.CONFIG, deploy.DNS_CONFIG, deploy.MANAGED))

    def unchanged(self, before, name):
        self.check(name, self.state() == before)

    def policy_preserved(self, before, after):
        key = "enabled" if self.args.mode == "program" else "policy"
        return before[key] == after[key] and before["running"] == after["running"]

    def rejected_property_query(self, property_name, bundle=None):
        key = "BASH_FUNC_systemctl%%"
        deploy.require(key not in self.env, "property_fault_function_already_set")
        self.env[key] = ('() { if [[ $1 == show && $2 == --property=' + property_name
                         + ' ]]; then return 42; fi; command systemctl "$@"; }')
        try:
            self.update("reject_failed_" + property_name + "_query", bundle=bundle, expected=1)
        finally:
            self.env.pop(key)

    def revised_bundle(self):
        binary = self.output / "revised-node"
        deploy.private_write(binary, (self.bundle / "jz-node").read_bytes()
                             + b"\nSRnodes update-existing isolated acceptance revision\n")
        os.chmod(binary, 0o700)
        original, _ = self.command("original_version", [self.bundle / "jz-node", "--version"])
        revised, _ = self.command("revised_version", [binary, "--version"])
        deploy.require(original.stdout == revised.stdout and deploy.digest(binary) != self.binary_sha,
                       "revised_binary_version_and_digest")
        return self.bundle_copy(self.output / "revised-bundle", binary=binary)

    def argument_and_identity_cases(self):
        self.phase = "update_arguments_and_managed_identity"
        before, files = self.state(), self.files()
        sha = deploy.digest(deploy.MANAGED)
        for extra in (("--create-only",), ("--replace-legacy",), ("--bind-ipv4", "127.0.0.1"),
                      ("--bind-ipv6", "off"), ("--proxy-protocol", "off"),
                      ("--outbound-preference", "ipv4"), ("--update-existing", sha)):
            self.update("reject_mixed_update_arguments", expected=1, extra=extra)
        for args in ((self.args.mode, "--update-existing", sha),
                     (self.args.mode, "--node-id", "901", "--update-existing", "invalid"),
                     (self.args.mode, "--node-id", "901", "--update-existing", sha.upper())):
            response, _ = self.command("reject_update_arguments", ["/bin/bash", self.bundle / "install.sh", *args],
                                       expected=1)
            deploy.require(response.returncode == 1, "argument_failure_exact_status")
        bad_sha = "0" * 64
        deploy.require(sha != bad_sha, "synthetic_digest_distinct")
        self.update("reject_listed_managed_digest_changed", expected=1, digest=bad_sha)
        original = deploy.MANAGED.read_bytes()
        try:
            deploy.private_rewrite(deploy.MANAGED, original + b"\n")
            self.update("reject_managed_changed_since_listing", expected=1, digest=sha)
            self.update("reject_six_line_managed", expected=1)
            deploy.private_rewrite(deploy.MANAGED, original.rstrip(b"\n"))
            self.update("reject_noncanonical_managed", expected=1)
        finally:
            deploy.private_rewrite(deploy.MANAGED, original)
        original_config = deploy.CONFIG.read_bytes()
        try:
            deploy.private_rewrite(deploy.CONFIG, original_config + b"\n")
            self.update("reject_config_digest_changed", expected=1)
        finally:
            deploy.private_rewrite(deploy.CONFIG, original_config)
        response, _ = self.install("reject_other_deployment_mode", by_id=True,
                                   mode="docker" if self.args.mode == "program" else "program", expected=1,
                                   extra_options=("--update-existing", sha))
        deploy.require(response.returncode == 1, "mode_mismatch_exact_status")
        self.check("update_arguments_and_identity_fail_without_mutation", self.files() == files)
        self.unchanged(before, "rejected_update_keeps_backend_identity")

    def state_matrix(self):
        revised = self.revised_bundle()
        current_bundle = self.bundle
        if self.args.mode == "program":
            rows = [(running, enabled, None) for running in (True, False) for enabled in (True, False)]
        else:
            rows = [(running, None, policy) for running in (True, False)
                    for policy in ("unless-stopped", "no", "always", "on-failure:7")]
        for index, (running, enabled, policy) in enumerate(rows):
            self.phase = "state_matrix_" + str(index)
            self.control(running, enabled=enabled, policy=policy)
            before, files = self.state(), self.files()
            next_bundle = revised if current_bundle == self.bundle else self.bundle
            self.update("replace_preserving_state_" + str(index), bundle=next_bundle)
            after = self.state()
            self.check("replace_preserves_requested_state_" + str(index),
                       self.policy_preserved(before, after) and self.files() == files
                       and before["current"] != after["current"], running=running,
                       enabled=enabled, restart_policy=policy)
            if running:
                self.health()
            elif self.args.mode == "docker":
                self.check("stopped_replacement_was_never_started_" + str(index), after["state"] == "created")
            else:
                self.check("stopped_service_has_no_pid_" + str(index),
                           after["instance"] == "0" and before["exit"] == after["exit"])
            self.update("same_version_preserves_state_" + str(index), bundle=next_bundle)
            self.unchanged(after, "same_version_does_not_restart_or_enable_" + str(index))
            current_bundle = next_bundle
        # Restore the original version before fault/rollback comparisons.
        if current_bundle != self.bundle:
            self.update("restore_original_version")
        self.control(True, enabled=False, policy="on-failure:7")

    def backend_identity_cases(self):
        self.phase = "backend_identity_rejections"
        if self.args.mode == "program":
            original = deploy.UNIT_PATH.read_bytes()
            before = self.state()
            try:
                deploy.private_rewrite(deploy.UNIT_PATH, original + b"# external change\n")
                self.update("reject_changed_unit_definition", expected=1)
            finally:
                deploy.private_rewrite(deploy.UNIT_PATH, original)
            self.unchanged(before, "changed_unit_rejection_does_not_stop_service")
            files = self.files()
            for property_name in ("FragmentPath", "DropInPaths", "SubState"):
                self.rejected_property_query(property_name, bundle=self.output / "revised-bundle")
                self.unchanged(before, "failed_" + property_name + "_query_cannot_switch_or_restart")
            self.check("failed_systemd_identity_queries_preserve_files", self.files() == files)
            return
        item = self.inspect(deploy.CONTAINER_NAME)
        self.dc("pause_owned_container", "pause", item["id"])
        try:
            before = self.state()
            self.update("reject_paused_container", expected=1)
            self.unchanged(before, "paused_container_untouched")
        finally:
            self.dc("unpause_owned_container", "unpause", item["id"])
        self.health()
        self.control(False, policy="no")
        self.dc("hold_owned_container", "rename", item["id"], "jz-update-held-" + self.nonce)
        unknown = None
        try:
            unknown = self.synthetic_container(item["image"])
            before = self.inspect(unknown)
            self.update("reject_unknown_same_name_container", expected=1)
            self.check("unknown_container_not_stopped_or_replaced", self.inspect(unknown) == before)
        finally:
            if unknown is not None:
                self.remove_container(unknown)
            self.dc("restore_owned_name", "rename", item["id"], deploy.CONTAINER_NAME)
        self.control(True, policy="on-failure:7")

    def rollback_cases(self):
        self.phase = "failed_update_rollback"
        self.fault = self.fault_bundle()
        before, files = self.state(), self.files()
        response, elapsed = self.update("real_failed_update", bundle=self.fault, expected=1)
        expected = "程序健康检查超时。" if self.args.mode == "program" else "Rust 容器健康检查超时。"
        deploy.require(expected.encode() in response.stderr and elapsed >= 30, "failed_update_reached_health_window")
        self.health()
        after = self.state()
        self.check("failed_update_restores_running_and_policy",
                   self.policy_preserved(before, after) and before["current"] == after["current"]
                   and self.files() == files and (self.args.mode == "program" or before["instance"] == after["instance"]))

        self.phase = "cancelled_update_rollback"
        before, files = self.state(), self.files()
        args = ["/bin/bash", self.fault / "install.sh", self.args.mode, "--node-id", "901",
                "--update-existing", deploy.digest(deploy.MANAGED)]
        process = subprocess.Popen([str(value) for value in args], stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env=self.env, cwd=self.output, start_new_session=True)
        observed = False
        try:
            deadline = time.monotonic() + 45
            fault_sha = deploy.digest(self.fault / "jz-node")
            while process.poll() is None and time.monotonic() < deadline:
                if self.args.mode == "program":
                    response, _ = self.command("observe_fault_program_exit", ["systemctl", "show",
                                               "--property=ExecMainStatus", "--value", deploy.UNIT])
                    observed = (os.readlink(deploy.CURRENT) == "releases/" + fault_sha
                                and response.stdout.strip() == b"42")
                else:
                    response = self.dc("observe_new_fault_container", "container", "inspect", "--format",
                                       '{{.State.ExitCode}}|{{index .Config.Labels "io.jznode.binary-sha256"}}',
                                       deploy.CONTAINER_NAME, expected=None)
                    observed = response.returncode == 0 and response.stdout.strip().decode() == "42|" + fault_sha
                if observed:
                    break
                time.sleep(0.05)
            deploy.require(observed, "cancel_did_not_reach_actual_switch")
            process.send_signal(signal.SIGTERM)
            stdout, stderr = process.communicate(timeout=90)
            deploy.private_write(self.output / "cancel.stdout.log", self.redact(stdout))
            deploy.private_write(self.output / "cancel.stderr.log", self.redact(stderr))
            deploy.require(process.returncode == 143, "cancel_exact_status_after_rollback")
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
                process.communicate(timeout=90)
            self.remember_created()
        self.health()
        after = self.state()
        self.check("cancel_waits_for_identity_safe_rollback",
                   self.policy_preserved(before, after) and self.files() == files
                   and before["current"] == after["current"]
                   and (self.args.mode == "program" or before["instance"] == after["instance"]))

        self.phase = "stopped_update_failure_rollback"
        self.control(False, enabled=False, policy="on-failure:7")
        before, files = self.state(), self.files()
        # Inject one failure after the real link switch / real Docker create.
        # Every other backend command reaches the real isolated service.
        key = "BASH_FUNC_systemctl%%" if self.args.mode == "program" else "BASH_FUNC_docker%%"
        if self.args.mode == "program":
            value = '() { if [[ $1 == daemon-reload ]]; then return 42; fi; command systemctl "$@"; }'
        else:
            value = '() { if [[ ${3-} == create ]]; then command docker "$@" || return; return 42; fi; command docker "$@"; }'
        deploy.require(key not in self.env, "fault_function_already_set")
        self.env[key] = value
        try:
            self.update("stopped_switch_injected_failure", bundle=self.fault, expected=42 if self.args.mode == "program" else 1)
        finally:
            self.env.pop(key)
        after = self.state()
        self.check("stopped_failure_restores_original_without_starting",
                   self.policy_preserved(before, after) and self.files() == files
                   and before["current"] == after["current"]
                   and (self.args.mode == "program" or before["instance"] == after["instance"]))

    def uninstalled_cases(self):
        self.phase = "uninstalled_skip_and_missing_backend_rejection"
        self.control(False, enabled=False, policy="no")
        files = self.files()
        marker = deploy.CONFIG.parent / "uninstalled"
        deploy.require(not deploy.present(marker), "unexpected_uninstalled_marker")
        marker_body = ("srnodes-uninstalled-v1\n901\n" + self.args.mode + "\n"
                       + deploy.digest(deploy.CONFIG) + "\n").encode()
        held_unit, held_current = self.output / "held-unit", self.output / "held-current"
        held = None
        try:
            if self.args.mode == "program":
                os.rename(deploy.UNIT_PATH, held_unit)
                os.rename(deploy.CURRENT, held_current)
                self.command("reload_absent_unit", ["systemctl", "daemon-reload"])
            else:
                held = self.inspect(deploy.CONTAINER_NAME)
                self.dc("detach_stopped_backend", "rename", held["id"], "jz-update-uninstalled-" + self.nonce)
            self.update("missing_backend_without_marker_fails", expected=1)
            deploy.private_write(marker, marker_body.replace(b"\n901\n", b"\n902\n"))
            self.update("wrong_marker_identity_fails", expected=1)
            deploy.private_rewrite(marker, marker_body)
            if self.args.mode == "program":
                for property_name in ("FragmentPath", "DropInPaths", "ActiveState", "MainPID"):
                    self.rejected_property_query(property_name, bundle=self.fault)
            start = self.fixture.mark()
            self.update("exact_uninstalled_identity_skips", bundle=self.fault, expected=20)
            self.check("uninstalled_update_does_not_contact_api_or_recreate_backend",
                       self.files() == files and not self.fixture.event_list("request", start)
                       and (not deploy.present(deploy.UNIT_PATH) and not deploy.present(deploy.CURRENT)
                            if self.args.mode == "program" else
                            deploy.CONTAINER_NAME not in self.container_list().values()))
        finally:
            if deploy.present(marker):
                deploy.require(marker.read_bytes() in (marker_body, marker_body.replace(b"\n901\n", b"\n902\n")),
                               "marker_cleanup_identity")
                marker.unlink()
            if self.args.mode == "program":
                if deploy.present(held_unit):
                    deploy.require(not deploy.present(deploy.UNIT_PATH), "unit_restore_collision")
                    os.rename(held_unit, deploy.UNIT_PATH)
                if deploy.present(held_current):
                    deploy.require(not deploy.present(deploy.CURRENT), "link_restore_collision")
                    os.rename(held_current, deploy.CURRENT)
                self.command("reload_restored_unit", ["systemctl", "daemon-reload"])
            elif held is not None:
                self.dc("restore_detached_backend", "rename", held["id"], deploy.CONTAINER_NAME)
        self.control(True, enabled=False, policy="on-failure:7")

    def execute(self):
        self.baseline()
        # Capability must work outside the verified bundle with no other files.
        probe = self.output / "capability-only.sh"
        deploy.private_write(probe, (self.args.bundle / "install.sh").read_bytes())
        response, _ = self.command("capability_without_bundle", ["/bin/bash", probe, "--supports-update-existing"])
        self.check("exact_capability_before_environment_checks",
                   response.stdout == b"srnodes-update-existing-v1\n" and not response.stderr)
        self.setup()
        self.install("initial_install", extra_options=("--create-only",))
        self.health()
        self.argument_and_identity_cases()
        self.state_matrix()
        self.backend_identity_cases()
        self.rollback_cases()
        self.uninstalled_cases()
        self.result["scope"] = "update_existing_real_isolated_backend"


if __name__ == "__main__":
    deploy.Harness = UpdateExistingHarness
    raise SystemExit(deploy.main())
