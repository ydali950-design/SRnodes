#!/usr/bin/env python3
"""Install two real nodes in an isolated Linux environment; standard library only."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import sys
import time


NODE_IDS = (901, 902)
ALIVE_TIMEOUT = 90


class Failure(Exception):
    pass


def require(condition, code):
    if not condition:
        raise Failure(code)


def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None, "fixture_import")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Harness:
    """Borrow stable helpers, while keeping all installation ownership here."""
    def __init__(self, args, deploy, proxy, module, isolation):
        self.deploy, self.proxy = deploy, proxy
        self.forwarding = None
        self.nodes = {}
        self.units = {}
        self.owned_containers = {}
        self.install_attempted = False
        deploy.Harness.__init__(self, args, module, isolation)
        self.result.update(scope="isolated_real_install_multi", node_ids=list(NODE_IDS),
                           not_covered=["production_network", "same_api_origin_for_both_nodes",
                                        "ipv6_forwarding", "reboot", "power_loss_or_sigkill",
                                        "upgrade_rollback", "conflicting_third_install",
                                        "proxy_rejection_and_exact_accounting"])
        self.save()

    def save(self):
        return self.deploy.Harness.save(self)

    def check(self, name, condition=True, **evidence):
        return self.deploy.Harness.check(self, name, condition, **evidence)

    def command(self, *args, **kwargs):
        return self.deploy.Harness.command(self, *args, **kwargs)

    def dc(self, *args, **kwargs):
        return self.deploy.Harness.dc(self, *args, **kwargs)

    def container_list(self):
        return self.deploy.Harness.container_list(self)

    def inspect(self, container):
        return self.deploy.Harness.inspect(self, container)

    def redact(self, data):
        if self.forwarding:
            for fixture in self.forwarding.fixtures:
                for secret in fixture.sensitive:
                    data = data.replace(secret.encode(), b"[redacted]")
        return data

    def baseline(self):
        self.deploy.Harness.baseline(self)
        # The reused baseline already checks 901 and the three shared roots.
        unit = "jznode-rust-902.service"
        require(not self.deploy.present(Path("/etc/systemd/system") / unit), "second_unit_exists")
        if shutil.which("systemctl"):
            response, _ = self.command("second_unit_absent", ["systemctl", "cat", unit], expected=None)
            require(response.returncode != 0, "second_unit_definition_exists")
        if self.docker:
            require(not {"jznode-902", "JZ902"}.intersection(self.container_list().values()),
                    "second_container_exists")
        self.check("both_node_identities_absent_before_install")

    def setup(self):
        self.phase = "fixture_setup"
        self.source_snapshot = {name: (self.deploy.identity(self.args.bundle / name),
                                      self.deploy.digest(self.args.bundle / name))
                                for name in self.deploy.BUNDLE_FILES}
        require(os.access(self.args.bundle / "jz-node", os.X_OK)
                and os.access(self.args.client, os.X_OK), "executable_inputs_required")
        folder = self.output / "fixtures"
        folder.mkdir(mode=0o700)
        self.forwarding = self.proxy.Harness(self.args.bundle / "jz-node", self.args.client, folder)
        require(callable(self.forwarding.client), "proxy_fixture_client_method_required")
        self.forwarding.result.update(scope="installed_forwarding_fixtures", mode=self.args.mode)
        self.forwarding.save()
        ports = None
        for node_id, bind, source in ((901, "127.0.0.2", "198.51.100.31"),
                                      (902, "127.0.0.3", "198.51.100.32")):
            fixture = self.forwarding.fixture(node_id, bind, source, ports)
            require([row["id"] for row in fixture.rows] == [1101, 1102], "fixture_user_ids")
            ports = [row["port"] for row in fixture.rows]
            self.fixture = fixture  # bundle_copy reads only this fixture's synthetic CA.
            bundle = self.deploy.Harness.bundle_copy(self, self.output / ("bundle-" + str(node_id)))
            config = self.deploy.CONFIG_ROOT / str(node_id) / "config.json"
            current = self.deploy.PROGRAM_ROOT / "nodes" / str(node_id) / "current"
            unit = "jznode-rust-" + str(node_id) + ".service"
            self.nodes[node_id] = {"id": node_id, "fixture": fixture, "bundle": bundle,
                                   "config": config, "current": current, "unit": unit,
                                   "unit_path": Path("/etc/systemd/system") / unit,
                                   "name": "jznode-" + str(node_id),
                                   "site_sha": hashlib.sha256(fixture.url.encode()).hexdigest()}
        self.fixture = None
        self.result.update(binary_sha256=self.deploy.digest(self.args.bundle / "jz-node"),
                           client_sha256=self.deploy.digest(self.args.client),
                           api_update_seconds=60, alive_timeout_seconds=ALIVE_TIMEOUT)
        self.save()

    def remember_owned(self):
        if not self.baseline_passed or not self.install_attempted:
            return
        for path in self.deploy.ROOTS:
            if self.deploy.present(path):
                self.deploy.safe_path(path, directory=True)
                require(stat.S_IMODE(path.stat().st_mode) == 0o700, "created_root_mode")
                current = self.deploy.identity(path)
                require(path not in self.created_roots or self.created_roots[path] == current,
                        "created_root_identity_changed")
                self.created_roots[path] = current
        for node_id, node in self.nodes.items():
            path = node["unit_path"]
            if self.deploy.present(path):
                require(self.args.mode == "program", "unexpected_unit_in_docker_test")
                self.deploy.safe_path(path)
                body = path.read_bytes()
                expected = ("ExecStart=" + str(node["current"] / "jz-node")
                            + " run --config " + str(node["config"]) + "\n").encode()
                require(expected in body, "created_unit_command")
                item = (self.deploy.identity(path), hashlib.sha256(body).hexdigest())
                require(node_id not in self.units or self.units[node_id] == item,
                        "created_unit_identity_changed")
                self.units[node_id] = item
        if self.docker:
            for container, name in self.container_list().items():
                if container in self.baseline_containers:
                    continue
                node = next((value for value in self.nodes.values() if value["name"] == name), None)
                require(node is not None and self.args.mode == "docker", "unowned_new_container")
                item = self.inspect(container)
                require(item["site"] == node["site_sha"] and item["node"] == str(node["id"])
                        and item["runtime"] == "rust-v1" and item["name"] == "/" + node["name"]
                        and type(item["install"]) is str and item["install"].startswith(".install."),
                        "created_container_labels")
                owned = (node["id"], item["install"])
                require(container not in self.owned_containers or self.owned_containers[container] == owned,
                        "created_container_identity_changed")
                self.owned_containers[container] = owned
                node["container"] = container

    def unit_state(self, node):
        require(node["id"] in self.units, "unit_not_registered")
        path = node["unit_path"]
        self.deploy.safe_path(path)
        require((self.deploy.identity(path), self.deploy.digest(path)) == self.units[node["id"]],
                "unit_identity_changed")
        properties = ("Id", "FragmentPath", "DropInPaths", "MainPID", "ActiveState", "SubState")
        result, _ = self.command("unit_state_" + str(node["id"]),
                                ["systemctl", "show", "--all", "--no-pager",
                                 *("--property=" + key for key in properties), node["unit"]])
        value = dict(line.split("=", 1) for line in result.stdout.decode().splitlines() if "=" in line)
        require(set(value) == set(properties) and value["Id"] == node["unit"]
                and value["FragmentPath"] == str(path) and not value["DropInPaths"], "unit_state_identity")
        require(value["MainPID"].isdecimal(), "unit_pid_shape")
        return value

    def container_state(self, node):
        container = node.get("container")
        require(container in self.owned_containers, "container_not_registered")
        item = self.inspect(container)
        require(self.owned_containers[container] == (node["id"], item["install"])
                and item["id"] == container and item["site"] == node["site_sha"]
                and item["node"] == str(node["id"]) and item["runtime"] == "rust-v1"
                and item["name"] == "/" + node["name"], "container_identity_changed")
        return item

    def install(self, node, by_id=False):
        args = ["/bin/bash", node["bundle"] / "install.sh", self.args.mode]
        data = None
        if by_id:
            args += ["--node-id", str(node["id"])]
        else:
            fixture = node["fixture"]
            args += ["--bind-ipv4", fixture.proxy_bind, "--bind-ipv6", "off",
                     "--proxy-protocol", "required"]
            data = (fixture.url + "\n" + fixture.api_key + "\n" + str(node["id"]) + "\n").encode()
        self.install_attempted = True
        try:
            self.command(("reuse_" if by_id else "install_") + str(node["id"]),
                         args, data=data, seconds=150, log=True)
        finally:
            self.remember_owned()

    def health(self, node):
        if self.args.mode == "program":
            state = self.unit_state(node)
            require(state["ActiveState"] == "active" and int(state["MainPID"]) > 0, "unit_not_active")
            args = [node["current"] / "jz-node", "health", "--config", node["config"]]
        else:
            require(self.container_state(node)["state"] == "running", "container_not_running")
            args = [*self.docker, "exec", node["container"], "/usr/local/bin/jz-node", "health",
                    "--config", "/etc/jznode-rust/config.json"]
        result, _ = self.command("health_" + str(node["id"]), args, seconds=6)
        value = json.loads(result.stdout)
        require(type(value) is dict and set(value) == self.module.HEALTH_FIELDS
                and value["ready"] and not value["shutting_down"]
                and value["users"] == 2 and value["listeners"] == 2, "installed_health_contract")
        return value

    def snapshot(self, node):
        fixture, config = node["fixture"], node["config"]
        self.deploy.safe_path(config)
        data = config.read_bytes()
        require(json.loads(data) == {"WEBAPI_URL": fixture.url, "WEBAPI_TOKEN": fixture.api_key,
                                    "NODE_ID": node["id"], "BIND_IPV4": fixture.proxy_bind,
                                    "BIND_IPV6": None, "PROXY_PROTOCOL": True}, "exact_six_field_config")
        managed = config.parent / "managed"
        self.deploy.safe_path(managed)
        config_sha = hashlib.sha256(data).hexdigest()
        require(managed.read_text().splitlines() == ["jznode-rust-managed-v1", str(node["id"]),
                node["site_sha"], self.args.mode, config_sha], "managed_config_identity")
        require(all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in (config, managed)),
                "private_config_permissions")
        value = {"config_inode": self.deploy.identity(config), "config_digest": config_sha,
                 "managed_inode": self.deploy.identity(managed), "managed_digest": self.deploy.digest(managed)}
        if self.args.mode == "program":
            state = self.unit_state(node)
            require(state["ActiveState"] == "active" and int(state["MainPID"]) > 0, "unit_not_running")
            require(os.readlink(node["current"]) == "releases/" + self.result["binary_sha256"],
                    "installed_release_identity")
            value.update(instance=int(state["MainPID"]), current=os.readlink(node["current"]),
                         unit_identity=self.units[node["id"]])
        else:
            state = self.container_state(node)
            require(state["state"] == "running" and state["restart"] == "unless-stopped",
                    "installed_container_state")
            value.update(instance=state["id"], started=state["started"], restart=state["restart"],
                         image=state["image"])
        return value

    def stop_node(self, node, cleanup=False):
        if self.args.mode == "program":
            self.unit_state(node)
            self.command("stop_" + str(node["id"]), ["systemctl", "stop", node["unit"]], seconds=60)
            state = self.unit_state(node)
            require(int(state["MainPID"]) == 0 and state["ActiveState"] in ("inactive", "failed"),
                    "unit_did_not_stop")
        else:
            self.container_state(node)
            if cleanup:
                self.dc("disable_container_restart", "update", "--restart=no", node["container"])
            self.dc("stop_" + str(node["id"]), "stop", "--time", "45", node["container"], seconds=60)
            require(self.container_state(node)["state"] in ("exited", "created"), "container_did_not_stop")

    def exercise(self):
        self.phase = "real_tcp_udp_and_claimed_source"
        for node_id, node in self.nodes.items():
            fixture = node["fixture"]
            version = 1 if node_id == 901 else 2
            node["cursor"] = fixture.mark()
            for name, row in zip(("tcp", "udp"), fixture.rows):
                forwarder = self.forwarding.route(fixture, row, version)
                self.forwarding.client(fixture, name, row, ("127.0.0.1", forwarder.port))
                node[name + "_forwarder"] = forwarder
            node["held"] = fixture.tcp("tcp", b"installed-tcp-payload" * 128, keep=True)
            fixture.udp("udp", b"installed-udp-payload" * 16)
        deadline, keepalive = time.monotonic() + ALIVE_TIMEOUT, time.monotonic()
        while True:
            proven = all(self.forwarding.alive(node["fixture"], uid, node["cursor"])
                         for node in self.nodes.values() for uid in (1101, 1102))
            if proven:
                break
            require(time.monotonic() < deadline, "claimed_source_report_deadline")
            if time.monotonic() >= keepalive:
                for node in self.nodes.values():
                    node["fixture"].echo(node["held"], "awaiting-installed-alive")
                    node["fixture"].udp("udp", b"installed-udp-keepalive")
                keepalive = time.monotonic() + 5
            time.sleep(0.1)
        for node_id, node in self.nodes.items():
            self.health(node)
            self.check("installed_" + str(node_id) + "_tcp_udp_and_claimed_sources",
                       node["tcp_forwarder"].counts["tcp_headers"] > 0
                       and node["udp_forwarder"].counts["udp_headers"] > 0,
                       tcp_proxy_version=1 if node_id == 901 else 2, udp_proxy_version=2,
                       tcp_user_id=1101, udp_user_id=1102, declared_sources_matched=True)

    def execute(self):
        self.baseline()
        self.setup()
        for node in self.nodes.values():
            self.phase = "install_" + str(node["id"])
            self.install(node)
            self.health(node)
            self.snapshot(node)
        first, second = self.nodes[901], self.nodes[902]
        self.check("installed_two_ids_same_ports_different_bind_ips",
                   [r["port"] for r in first["fixture"].rows] == [r["port"] for r in second["fixture"].rows]
                   and first["fixture"].proxy_bind != second["fixture"].proxy_bind,
                   node_ids=list(NODE_IDS), listener_ports_shared=True, both_installed_healthy=True)
        self.exercise()
        before = self.snapshot(second)
        self.phase = "stop_first_preserve_second"
        self.stop_node(first)
        second["fixture"].echo(second["held"], "first-service-stopped")
        second["fixture"].tcp("tcp", b"new-tcp-after-first-service-stop")
        second["fixture"].udp("udp", b"new-udp-after-first-service-stop")
        self.health(second)
        self.check("stopping_901_preserves_902_identity_old_and_new_tcp_udp",
                   before == self.snapshot(second), config_and_instance_unchanged=True)
        self.phase = "reuse_second_by_id"
        self.install(second, by_id=True)
        self.health(second)
        second["fixture"].echo(second["held"], "same-install-reused")
        second["fixture"].tcp("tcp", b"new-tcp-after-id-reuse")
        second["fixture"].udp("udp", b"new-udp-after-id-reuse")
        self.check("node_id_902_reinstall_preserves_config_and_instance",
                   before == self.snapshot(second), no_credentials_or_settings_passed=True)

    def cleanup(self):
        errors = []
        if self.install_attempted:
            try:
                self.remember_owned()
            except Exception:
                errors.append("adopt_installed_objects")
            for node in reversed(tuple(self.nodes.values())):
                owned = node["id"] in self.units if self.args.mode == "program" else "container" in node
                if not owned:
                    continue
                try:
                    self.stop_node(node, cleanup=True)
                except Exception:
                    errors.append("stop_owned_" + str(node["id"]))
            # Do not remove any shared root unless every registered service stopped.
            if not errors:
                try:
                    if self.args.mode == "program":
                        for node_id in self.units:
                            node = self.nodes[node_id]
                            state = self.unit_state(node)
                            require(int(state["MainPID"]) == 0
                                    and state["ActiveState"] in ("inactive", "failed"),
                                    "unit_restarted_before_cleanup")
                            self.command("disable_unit", ["systemctl", "disable", node["unit"]])
                            state = self.unit_state(node)
                            require(int(state["MainPID"]) == 0
                                    and state["ActiveState"] in ("inactive", "failed"),
                                    "unit_restarted_before_unlink")
                            node["unit_path"].unlink()
                        if self.units:
                            self.command("reload_units", ["systemctl", "daemon-reload"])
                    else:
                        for container, (node_id, _) in self.owned_containers.items():
                            require(self.nodes[node_id]["container"] == container, "container_record_changed")
                            item = self.container_state(self.nodes[node_id])
                            require(item["state"] in ("exited", "created") and item["restart"] == "no",
                                    "container_not_safe_to_remove")
                            self.dc("remove_owned_container", "rm", container)
                except Exception:
                    errors.append("remove_owned_services")
        if self.forwarding:
            try:
                self.forwarding.result["status"] = self.result["status"] if not errors else "failed"
                if not self.forwarding.cleanup():
                    errors.append("forwarding_fixture_cleanup")
                    self.forwarding.result["status"] = "failed"
                self.forwarding.save()
            except Exception:
                errors.append("forwarding_fixture_cleanup")
        if self.install_attempted and not errors:
            try:
                children = {self.deploy.CONFIG_ROOT: {"deploy.lock", "901", "902"},
                            self.deploy.PROGRAM_ROOT: {"nodes"},
                            self.deploy.RUNTIME_ROOT: {"901", "902"}}
                for path in self.created_roots:
                    self.deploy.safe_path(path, directory=True)
                    require({item.name for item in path.iterdir()} <= children[path],
                            "unexpected_shared_root_content")
                nodes = self.deploy.PROGRAM_ROOT / "nodes"
                if self.deploy.present(nodes):
                    self.deploy.safe_path(nodes, directory=True)
                    require({item.name for item in nodes.iterdir()} <= {"901", "902"},
                            "unexpected_program_node")
            except Exception:
                errors.append("shared_root_content_validation")
        if self.install_attempted and not errors:
            for path, expected in reversed(tuple(self.created_roots.items())):
                try:
                    require(self.deploy.identity(path) == expected and not path.is_symlink(),
                            "created_root_identity_changed")
                    shutil.rmtree(path)
                except Exception:
                    errors.append("created_root_cleanup")
        try:
            for path in self.output.rglob("*.log"):
                self.deploy.safe_path(path)
                data = path.read_bytes()
                clean = self.redact(data)
                if clean != data:
                    fd = os.open(path, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(clean)
                    self.result["redacted_log_files"] = self.result.get("redacted_log_files", 0) + 1
            if self.source_snapshot is not None:
                unchanged = all((self.deploy.identity(self.args.bundle / name),
                                 self.deploy.digest(self.args.bundle / name)) == old
                                for name, old in self.source_snapshot.items())
                self.result["original_bundle_unchanged"] = unchanged
                require(unchanged, "original_bundle_changed")
        except Exception:
            errors.append("private_output_or_source_validation")
        self.result.update(cleanup_errors=errors, cleanup_completed=not errors,
                           registered_units=len(self.units), registered_containers=len(self.owned_containers))
        return not errors


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Failure("arguments")


def main():
    os.umask(0o077)
    harness = None
    phase = "arguments"

    def terminate(signum, frame):
        raise InterruptedError("termination")

    signal.signal(signal.SIGTERM, terminate)
    try:
        parser = Parser(allow_abbrev=False, add_help=False)
        parser.add_argument("--mode", choices=("program", "docker"), required=True)
        for name in ("bundle", "client", "output"):
            parser.add_argument("--" + name, type=Path, required=True)
        args = parser.parse_args()
        require(sys.platform == "linux" and os.geteuid() == 0 and os.uname().machine == "x86_64",
                "isolated_linux_amd64_root_required")
        script = Path(__file__).absolute()
        deploy = load_module(script.with_name("run.py"), "srnodes_install_fixture")
        deploy.safe_path(script)
        proxy_path = script.parents[2] / "rust-runtime-acceptance/proxy_multi.py"
        for path in (proxy_path, proxy_path.with_name("run.py"), script.with_name("run.py")):
            deploy.safe_path(path)
        proxy = load_module(proxy_path, "srnodes_install_proxy_fixture")
        module = proxy.load_fixture(901)
        deploy.safe_path(args.bundle, directory=True)
        deploy.safe_path(args.client)
        for name in deploy.BUNDLE_FILES:
            deploy.safe_path(args.bundle / name)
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
            known = [Failure, harness.deploy.Failure, harness.proxy.Failure]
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
    print("PASSED multi_instance_install" if passed else "FAILED " +
          (harness.result.get("failed_stage", phase) if harness else phase))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
