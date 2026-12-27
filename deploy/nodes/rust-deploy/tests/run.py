#!/usr/bin/env python3
"""Real, isolated installation tests. Importing this module starts nothing."""
import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import threading
import time


NODE_ID = 901
UNIT = "jznode-rust-901.service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT
CONFIG_ROOT = Path("/etc/jznode-rust")
CONFIG = CONFIG_ROOT / "901/config.json"
DNS_CONFIG = CONFIG_ROOT / "901/DNS.toml"
MANAGED = CONFIG_ROOT / "901/managed"
PROGRAM_ROOT = Path("/opt/jznode-rust")
CURRENT = PROGRAM_ROOT / "nodes/901/current"
RUNTIME_ROOT = Path("/run/jznode-rust")
ROOTS = (CONFIG_ROOT, PROGRAM_ROOT, RUNTIME_ROOT)
IMMUTABLE = ("jz-node", "ca-certificates.crt", "install.sh", "Dockerfile", ".dockerignore")
BUNDLE_FILES = (*IMMUTABLE, "configured-install.sh", "SHA256SUMS")
CONTAINER_NAME = "jznode-901"
HEX64 = re.compile(r"[0-9a-f]{64}\Z")


class Failure(Exception):
    pass


def require(condition, code):
    if not condition:
        raise Failure(code)


def identity(path):
    info = path.lstat()
    return info.st_dev, info.st_ino


def present(path):
    return path.exists() or path.is_symlink()


def safe_path(path, directory=False):
    require(path.is_absolute() and all(c not in str(path) for c in "\n\r\t"), "absolute_path_required")
    require(".." not in path.parts, "parent_traversal")
    for parent in reversed((path.parent, *path.parent.parents)):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                "unsafe_ancestor")
    info = path.lstat()
    wanted = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    require(wanted and info.st_uid == 0 and not info.st_mode & 0o022
            and (directory or info.st_nlink == 1), "unsafe_input")
    return path


def private_write(path, data):
    if isinstance(data, str):
        data = data.encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def private_rewrite(path, data):
    if isinstance(data, str):
        data = data.encode()
    before = identity(path)
    fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require((info.st_dev, info.st_ino) == before and stat.S_ISREG(info.st_mode)
                and info.st_uid == 0 and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600,
                "private_rewrite_identity")
        os.ftruncate(fd, 0)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def namespace_equal(left, right):
    a, b = os.stat(left), os.stat(right)
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


class IsolationProbe:
    def check(self, name, condition=True, **evidence):
        require(condition, name)
        self.evidence = evidence


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Failure("arguments")


class InstallDiagnostics:
    """Passive, bounded collection while the installer owns its transaction."""

    def __init__(self, harness, name, serial):
        self.harness = harness
        self.folder = harness.output / ("diagnostics-" + str(serial) + "-" + name)
        self.folder.mkdir(mode=0o700)
        self.started = time.monotonic()
        self.since = "@" + str(int(time.time()))
        self.cancel = threading.Event()
        self.lock = threading.Lock()
        self.process = None
        self.thread = threading.Thread(target=self.collect, daemon=True)
        self.last_states = {}
        self.last_logs = {}
        self.first_logs = set()
        self.unit_identity = None
        self.summary = {"operation": name, "directory": self.folder.name, "state_records": 0,
                        "matched_containers": [], "errors": {}, "stopped": False}
        fd = os.open(self.folder / "states.jsonl", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        self.states = os.fdopen(fd, "wb")

    def error(self, code):
        self.summary["errors"][code] = self.summary["errors"].get(code, 0) + 1

    def command(self, tag, args):
        with self.lock:
            if self.cancel.is_set():
                return None
            process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, env=self.harness.env,
                                       start_new_session=True)
            self.process = process
        try:
            try:
                stdout, stderr = process.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                stdout, stderr = process.communicate(timeout=2)
                self.error(tag + "_timeout")
            if process.returncode != 0 and not self.cancel.is_set():
                self.error(tag + "_unavailable")
            return process.returncode, stdout, stderr
        finally:
            if process.poll() is None:
                process.kill()
                try:
                    process.communicate(timeout=2)
                except subprocess.TimeoutExpired:
                    self.error(tag + "_cleanup_timeout")
            with self.lock:
                if process.poll() is not None:
                    self.process = None

    def snapshot(self, stem, data):
        # Redact before truncating, so a size boundary cannot expose half a key.
        data = self.harness.redact(data)[-128 * 1024:]
        if not data or self.last_logs.get(stem) == data:
            return
        if stem not in self.first_logs:
            private_write(self.folder / (stem + ".first.log"), data)
            self.first_logs.add(stem)
        temporary = self.folder / (stem + ".new")
        private_write(temporary, data)
        os.replace(temporary, self.folder / (stem + ".latest.log"))
        self.last_logs[stem] = data

    def state(self, key, value):
        encoded = self.harness.redact(json.dumps(value, sort_keys=True).encode())
        if self.last_states.get(key) == encoded:
            return
        self.last_states[key] = encoded
        if self.summary["state_records"] >= 256:
            self.summary["state_limit_reached"] = True
            return
        event = {"seconds": round(time.monotonic() - self.started, 3), "state": json.loads(encoded)}
        self.states.write(json.dumps(event, sort_keys=True).encode() + b"\n")
        self.states.flush()
        self.summary["state_records"] += 1

    def docker(self):
        fields = {"id": ".Id", "name": ".Name", "site": 'index .Config.Labels "io.jznode.site-sha256"',
                  "node": 'index .Config.Labels "io.jznode.node-id"',
                  "runtime": 'index .Config.Labels "io.jznode.runtime"'}
        template = "{" + ",".join(json.dumps(key) + ":{{json (" + value + ")}}"
                                     for key, value in fields.items()) + "}"
        result = self.command("docker_identity", [*self.harness.docker, "container", "inspect", "--format",
                                                  template, CONTAINER_NAME])
        if result is None or result[0] != 0:
            return
        item = json.loads(result[1])
        if not (type(item) is dict and set(item) == set(fields) and type(item["id"]) is str
                and HEX64.fullmatch(item["id"]) and item["name"] == "/" + CONTAINER_NAME
                and item["site"] == self.harness.site_sha and item["node"] == "901"
                and item["runtime"] == "rust-v1"):
            self.error("docker_identity_not_owned")
            return
        container = item["id"]
        if container not in self.summary["matched_containers"]:
            if len(self.summary["matched_containers"]) >= 8:
                self.error("docker_identity_limit")
                return
            self.summary["matched_containers"].append(container)
        # Once the immutable ID and labels match, query only fixed state fields.
        template = ('{"name":{{json .Name}},"status":{{json .State.Status}},'
                    '"exit_code":{{json .State.ExitCode}},"error":{{json .State.Error}},'
                    '"oom_killed":{{json .State.OOMKilled}},"health":'
                    '{{if .State.Health}}{{json .State.Health.Status}}{{else}}null{{end}},'
                    '"health_exit_codes":[{{if .State.Health}}{{range $i,$v := .State.Health.Log}}'
                    '{{if $i}},{{end}}{{json $v.ExitCode}}{{end}}{{end}}]}')
        result = self.command("docker_state", [*self.harness.docker, "container", "inspect", "--format",
                                               template, container])
        if result is None or result[0] != 0:
            return
        value = json.loads(result[1])
        if value["name"] != "/" + CONTAINER_NAME:
            return
        require(type(value["error"]) is str and type(value["health_exit_codes"]) is list,
                "diagnostic_state_shape")
        value["error"] = self.harness.redact(value["error"].encode()).decode(errors="replace")[:4096]
        value["health_exit_codes"] = value["health_exit_codes"][-8:]
        self.state(container, {"container": container, **value})
        result = self.command("docker_logs", [*self.harness.docker, "logs", "--timestamps", "--tail", "160", container])
        if result is not None:
            if result[0] == 0:
                self.snapshot("docker-" + container + ".stdout", result[1])
                self.snapshot("docker-" + container + ".stderr", result[2])
            else:
                self.snapshot("docker-" + container + ".logs-command-error", result[2])

    def program(self):
        if not present(UNIT_PATH):
            return
        safe_path(UNIT_PATH)
        current_identity = identity(UNIT_PATH)
        if self.unit_identity is None:
            require(b"ExecStart=/opt/jznode-rust/nodes/901/current/jz-node run --config /etc/jznode-rust/901/config.json\n"
                    in UNIT_PATH.read_bytes(), "diagnostic_unit_not_owned")
            self.unit_identity = current_identity
        require(current_identity == self.unit_identity, "diagnostic_unit_identity_changed")
        properties = ("Id", "FragmentPath", "DropInPaths", "MainPID", "ActiveState", "SubState",
                      "ExecMainCode", "ExecMainStatus", "Result")
        result = self.command("unit_state", ["systemctl", "show", "--all", "--no-pager",
                                              *("--property=" + key for key in properties), UNIT])
        if result is None or result[0] != 0:
            return
        value = dict(line.split("=", 1) for line in result[1].decode().splitlines() if "=" in line)
        require(set(value) == set(properties), "diagnostic_unit_state_shape")
        if value["Id"] != UNIT or value["FragmentPath"] != str(UNIT_PATH) or value["DropInPaths"]:
            self.error("unit_state_not_owned")
            return
        self.state(UNIT, {"unit": UNIT, "status": value["ActiveState"], "substatus": value["SubState"],
                         "main_pid": int(value["MainPID"]), "exit_code": int(value["ExecMainCode"]),
                         "exit_status": int(value["ExecMainStatus"]), "result": value["Result"]})
        result = self.command("unit_journal", ["journalctl", "--no-pager", "--quiet", "--boot",
                                                "--output=short-monotonic", "--lines=160",
                                                "--since=" + self.since, "--unit=" + UNIT])
        if result is not None:
            self.snapshot("unit-journal", result[1])
            self.snapshot("unit-journal-command-error", result[2])

    def collect(self):
        while not self.cancel.is_set():
            try:
                if self.harness.args.mode == "docker":
                    self.docker()
                else:
                    self.program()
            except Exception as error:
                self.error("collector_" + type(error).__name__)
            self.cancel.wait(1)

    def start(self):
        self.thread.start()

    def stop(self):
        self.cancel.set()
        with self.lock:
            process = self.process
            if process is not None and process.poll() is None:
                process.terminate()
        if self.thread.ident is not None:
            self.thread.join(timeout=5)
            if self.thread.is_alive():
                with self.lock:
                    process = self.process
                    if process is not None and process.poll() is None:
                        process.kill()
                self.thread.join(timeout=3)
        with self.lock:
            process = self.process
        if process is not None and process.poll() is None:
            process.kill()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.error("collector_process_cleanup_timeout")
        stopped = not self.thread.is_alive() and (process is None or process.poll() is not None)
        if stopped and not self.states.closed:
            self.states.close()
        self.summary["stopped"] = stopped
        return stopped


class Harness:
    def __init__(self, args, module, isolation):
        self.args, self.module, self.output = args, module, args.output
        self.phase = "baseline"
        self.created_roots = {}
        self.unit_identity = None
        self.containers = {}
        self.baseline_containers = set()
        self.baseline_passed = False
        self.command_serial = 0
        self.diagnostic_monitors = []
        self.fixture = None
        self.site_sha = None
        self.source_snapshot = None
        self.docker = None
        self.nonce = secrets.token_hex(12)
        self.result = {"status": "running", "mode": args.mode, "checks": [], "commands": [],
                       "started": time.time(), "isolation": isolation,
                       "not_covered": ["real_legacy_python_or_sqlite", "legacy_failure_rollback",
                                       "power_loss_or_sigkill", "daemon_or_host_reboot",
                                       "production_network", "parallel_nodes"]}
        self.env = dict(os.environ)
        for key in ("WEBAPI_URL", "WEBAPI_TOKEN", "NODE_ID", "SSL_CERT_FILE", "SSL_CERT_DIR",
                    "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH",
                    "BUILDX_BUILDER"):
            self.env.pop(key, None)
        self.save()

    def save(self):
        temporary = self.output / "result.new"
        private_write(temporary, json.dumps(self.result, indent=2))
        os.replace(temporary, self.output / "result.json")

    def check(self, name, condition=True, **evidence):
        self.result["checks"].append({"name": name, "status": "passed" if condition else "failed",
                                      "evidence": evidence})
        self.save()
        require(condition, name)

    def redact(self, data):
        if self.fixture:
            for value in self.fixture.sensitive:
                data = data.replace(value.encode(), b"[redacted]")
        return data

    def command(self, name, args, data=None, expected=0, seconds=25, log=False):
        self.command_serial += 1
        started = time.monotonic()
        process = subprocess.Popen([str(arg) for arg in args], stdin=subprocess.PIPE if data is not None
                                   else subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, env=self.env, cwd=self.output,
                                   start_new_session=True)
        try:
            stdout, stderr = process.communicate(data, timeout=seconds)
        except BaseException:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.communicate(timeout=75)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.communicate(timeout=10)
            raise
        elapsed = time.monotonic() - started
        self.result["commands"].append({"name": name, "exit_code": process.returncode,
                                        "seconds": round(elapsed, 3)})
        if log:
            stem = str(self.command_serial) + "-" + name
            private_write(self.output / (stem + ".stdout.log"), self.redact(stdout))
            private_write(self.output / (stem + ".stderr.log"), self.redact(stderr))
        self.save()
        if expected is not None:
            require((process.returncode == 0) if expected == 0 else process.returncode != 0,
                    name + "_exit_status")
        return subprocess.CompletedProcess(args, process.returncode, stdout, stderr), elapsed

    def dc(self, name, *args, **kwargs):
        require(self.docker is not None, "docker_not_available")
        return self.command(name, [*self.docker, *args], **kwargs)[0]

    def container_list(self):
        result = self.dc("container_list", "container", "ls", "--all", "--no-trunc",
                         "--format", "{{.ID}}|{{.Names}}")
        rows = {}
        for line in result.stdout.decode().splitlines():
            parts = line.split("|")
            require(len(parts) == 2 and HEX64.fullmatch(parts[0]), "container_list_shape")
            rows[parts[0]] = parts[1]
        return rows

    def inspect(self, container):
        fields = {"id": ".Id", "name": ".Name", "state": ".State.Status",
                  "started": ".State.StartedAt", "exit_code": ".State.ExitCode",
                  "restart": ".HostConfig.RestartPolicy.Name", "image": ".Image",
                  "site": 'index .Config.Labels "io.jznode.site-sha256"',
                  "node": 'index .Config.Labels "io.jznode.node-id"',
                  "runtime": 'index .Config.Labels "io.jznode.runtime"',
                  "install": 'index .Config.Labels "io.jznode.install-id"',
                  "test": 'index .Config.Labels "io.jznode.deploy-test"'}
        template = "{" + ",".join(json.dumps(key) + ":{{json (" + value + ")}}"
                                     for key, value in fields.items()) + "}"
        result = self.dc("container_identity", "container", "inspect", "--format", template, container)
        value = json.loads(result.stdout)
        require(type(value) is dict and set(value) == set(fields) and HEX64.fullmatch(value["id"]),
                "container_identity_shape")
        return value

    def baseline(self):
        for path in (*ROOTS, UNIT_PATH):
            require(not present(path), "deployment_baseline_present")
        if self.args.mode == "program":
            require(Path("/proc/1/comm").read_text().strip() == "systemd", "real_systemd_pid1_required")
            require(namespace_equal("/proc/1/root", "/")
                    and namespace_equal("/proc/1/ns/net", "/proc/self/ns/net"),
                    "systemd_outside_isolated_rootfs_or_network")
            state, _ = self.command("systemd_state", ["systemctl", "is-system-running"], expected=None)
            require(state.stdout.strip() in (b"running", b"degraded"), "systemd_not_ready")
        if shutil.which("systemctl"):
            value, _ = self.command("unit_absent", ["systemctl", "cat", UNIT], expected=None)
            require(value.returncode != 0, "existing_unit_definition")
        executable = shutil.which("docker")
        if executable:
            endpoint = Path("/var/run/docker.sock")
            info = endpoint.lstat()
            require(stat.S_ISSOCK(info.st_mode) and info.st_uid == 0, "local_docker_socket_required")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.connect(str(endpoint))
                pid, uid, _ = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET,
                                                                       socket.SO_PEERCRED, 12))
            require(pid > 0 and uid == 0 and namespace_equal("/proc/" + str(pid) + "/root", "/")
                    and namespace_equal("/proc/" + str(pid) + "/ns/net", "/proc/self/ns/net"),
                    "docker_outside_isolated_rootfs_or_network")
            self.docker = [executable, "--host", "unix:///var/run/docker.sock"]
            self.dc("docker_ready", "info", "--format", "{{.ServerVersion}}")
            rows = self.container_list()
            require(not {CONTAINER_NAME, "jznode", "JZ901"}.intersection(rows.values()),
                    "conflicting_container_baseline")
            self.baseline_containers = set(rows)
        require(self.args.mode != "docker" or self.docker is not None, "docker_required")
        self.baseline_passed = True
        self.check("no_deployment_baseline_and_daemons_are_isolated")

    def remember_created(self):
        if not self.baseline_passed:
            return
        for path in ROOTS:
            if present(path) and path not in self.created_roots:
                safe_path(path, directory=True)
                require(stat.S_IMODE(path.stat().st_mode) == 0o700, "created_directory_mode")
                self.created_roots[path] = identity(path)
        if present(UNIT_PATH) and self.unit_identity is None:
            safe_path(UNIT_PATH)
            require(b"ExecStart=/opt/jznode-rust/nodes/901/current/jz-node run --config /etc/jznode-rust/901/config.json\n"
                    in UNIT_PATH.read_bytes(), "unexpected_created_unit")
            self.unit_identity = identity(UNIT_PATH)
        if self.docker and self.site_sha is not None:
            for container in set(self.container_list()) - self.baseline_containers - set(self.containers):
                item = self.inspect(container)
                if item["test"] == self.nonce:
                    self.containers[container] = ("test", self.nonce)
                elif (item["site"] == self.site_sha and item["node"] == "901"
                      and item["runtime"] == "rust-v1" and type(item["install"]) is str
                      and item["install"].startswith(".install.")):
                    self.containers[container] = ("installed", item["install"])

    def bundle_copy(self, destination, binary=None):
        source = self.args.bundle
        expected = {}
        for name in BUNDLE_FILES:
            safe_path(source / name)
        for line in (source / "SHA256SUMS").read_text().splitlines():
            parts = line.split("  ")
            require(len(parts) == 2 and HEX64.fullmatch(parts[0]) and parts[1] in IMMUTABLE
                    and parts[1] not in expected, "source_manifest_shape")
            expected[parts[1]] = parts[0]
        require(set(expected) == set(IMMUTABLE)
                and all(digest(source / name) == value for name, value in expected.items()),
                "source_manifest_mismatch")
        template = (source / "configured-install.sh").read_text()
        require(all(re.findall(r"(?m)^" + key + r"=.*$", template) == [key + "=''"]
                    for key in ("SITE_URL", "WEBAPI_TOKEN", "NODE_ID")), "source_template_not_empty")
        destination.mkdir(mode=0o700)
        for name in BUNDLE_FILES:
            if name == "SHA256SUMS":
                continue
            origin = (binary or source / name) if name == "jz-node" else source / name
            if name == "ca-certificates.crt":
                origin = self.fixture.output / "tls/ca.pem"
            private_write(destination / name, origin.read_bytes())
        os.chmod(destination / "jz-node", 0o700)
        private_write(destination / "SHA256SUMS", "".join(
            digest(destination / name) + "  " + name + "\n" for name in IMMUTABLE))
        return destination

    def setup(self):
        self.phase = "fixture_setup"
        for name in BUNDLE_FILES:
            safe_path(self.args.bundle / name)
        self.source_snapshot = {name: (identity(self.args.bundle / name), digest(self.args.bundle / name))
                                for name in BUNDLE_FILES}
        require(os.access(self.args.bundle / "jz-node", os.X_OK)
                and os.access(self.args.client, os.X_OK), "executable_inputs_required")
        folder = self.output / "fixture"
        folder.mkdir(mode=0o700)
        self.fixture = self.module.Fixture(self.args.bundle / "jz-node", self.args.client, folder)
        self.fixture.setup()
        self.fixture.rows = self.fixture.rows[:2]
        self.fixture.update(users=self.fixture.rows)
        require(self.module.NODE_ID == NODE_ID and [row["id"] for row in self.fixture.rows] == [1101, 1102],
                "fixture_identity_contract")
        self.site_sha = hashlib.sha256(self.fixture.url.encode()).hexdigest()
        self.bundle = self.bundle_copy(self.output / "test-bundle")
        self.binary_sha = digest(self.bundle / "jz-node")
        self.result["binary_sha256"] = self.binary_sha
        self.result["client_sha256"] = digest(self.args.client)
        for reservation in self.fixture.reservations:
            for stream in reservation:
                stream.close()
        self.save()

    def install(self, name, by_id=False, expected=0, mode=None, bundle=None, wrong_token=False,
                legacy=False, extra_options=(), omit_listener_options=False, node="901"):
        args = ["/bin/bash", (bundle or self.bundle) / "install.sh", mode or self.args.mode]
        data = None
        if by_id:
            args += ["--node-id", node]
        else:
            token = self.fixture.secret() if wrong_token else self.fixture.api_key
            data = (self.fixture.url + "\n" + token + "\n" + node + "\n").encode()
            if self.args.listener_options and not omit_listener_options:
                args += ["--bind-ipv4", "127.0.0.1", "--bind-ipv6", "off",
                         "--proxy-protocol", "off"]
        args += list(extra_options)
        if legacy:
            args.append("--replace-legacy")
        monitor = InstallDiagnostics(self, name, len(self.diagnostic_monitors) + 1)
        self.diagnostic_monitors.append(monitor)
        monitor.start()
        try:
            result = self.command(name, args, data=data, expected=expected, seconds=150, log=True)
            if "--create-only" in extra_options and expected is not None:
                require(result[0].returncode == expected, name + "_exact_create_only_exit")
            return result
        finally:
            stopped = monitor.stop()
            summary = monitor.summary if stopped else {"operation": name, "directory": monitor.folder.name,
                                                        "stopped": False}
            self.result.setdefault("install_diagnostics", []).append(summary)
            self.save()
            self.remember_created()
            require(stopped, "install_diagnostic_monitor_not_stopped")

    def health(self):
        if self.args.mode == "program":
            args = [CURRENT / "jz-node", "health", "--config", CONFIG]
        else:
            args = [*self.docker, "exec", CONTAINER_NAME, "/usr/local/bin/jz-node", "health",
                    "--config", "/etc/jznode-rust/config.json"]
        deadline = time.monotonic() + 15
        while True:
            response, _ = self.command("installed_health", args, expected=None, seconds=6)
            if response.returncode == 0:
                value = json.loads(response.stdout)
                require(type(value) is dict and set(value) == self.module.HEALTH_FIELDS
                        and value["ready"] and not value["shutting_down"] and value["users"] == 2
                        and value["listeners"] >= 2, "installed_health_shape")
                return value
            require(time.monotonic() < deadline, "installed_health_deadline")
            time.sleep(0.2)

    def snapshot(self):
        data = CONFIG.read_bytes()
        snapshot = {"config_inode": identity(CONFIG), "config_hash": hashlib.sha256(data).hexdigest(),
                    "dns_inode": identity(DNS_CONFIG), "dns_hash": digest(DNS_CONFIG),
                    "managed": MANAGED.read_bytes(),
                    "backups": sorted(path.name for path in (CONFIG.parent / "backups").iterdir())
                    if (CONFIG.parent / "backups").is_dir() else []}
        if self.args.mode == "program":
            result, _ = self.command("unit_pid", ["systemctl", "show", "--property=MainPID", "--value", UNIT])
            pid = int(result.stdout.strip())
            require(pid > 0, "unit_has_no_pid")
            snapshot.update(instance=pid, current=os.readlink(CURRENT))
        else:
            item = self.inspect(CONTAINER_NAME)
            require(item["state"] == "running", "container_not_running")
            snapshot.update(instance=item["id"], started=item["started"], restart=item["restart"],
                            current=item["image"])
        return snapshot

    def same_instance(self, before, name):
        after = self.snapshot()
        self.check(name, before == after, same_instance=before["instance"] == after["instance"],
                   config_inode_unchanged=before["config_inode"] == after["config_inode"])
        self.health()

    def permissions(self):
        paths = [CONFIG_ROOT, CONFIG.parent]
        if self.args.mode == "program":
            paths += [PROGRAM_ROOT, PROGRAM_ROOT / "nodes", CURRENT.parent, CURRENT.parent / "releases",
                      CURRENT.parent / os.readlink(CURRENT), RUNTIME_ROOT, RUNTIME_ROOT / "901"]
            self.command("unit_active", ["systemctl", "is-active", "--quiet", UNIT])
            self.command("unit_enabled", ["systemctl", "is-enabled", "--quiet", UNIT])
            require(os.readlink(CURRENT) == "releases/" + self.binary_sha, "release_identity")
        for path in paths:
            info = path.lstat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700,
                    "installed_directory_permissions")
        for path in (CONFIG, DNS_CONFIG, MANAGED):
            safe_path(path)
            require(stat.S_IMODE(path.stat().st_mode) == 0o600, "installed_file_permissions")
        data = CONFIG.read_bytes()
        config = json.loads(data)
        expected_config = {"WEBAPI_URL": self.fixture.url, "WEBAPI_TOKEN": self.fixture.api_key,
                           "NODE_ID": NODE_ID}
        if self.args.listener_options:
            expected_config.update(BIND_IPV4="127.0.0.1", BIND_IPV6=None, PROXY_PROTOCOL=False)
        require(config == expected_config, "installed_config_not_exact_requested_fields")
        require(MANAGED.read_text().splitlines() == ["jznode-rust-managed-v1", "901", self.site_sha,
                self.args.mode, hashlib.sha256(data).hexdigest()], "managed_identity_digest")
        require(DNS_CONFIG.read_bytes() == b'DNS1 = "1.1.1.1"\nDNS2 = "8.8.8.8"\n',
                "installed_default_dns")
        self.check("private_permissions_and_exact_managed_config_digest", default_refresh_seconds=60)

    def dns_cases(self):
        self.phase = "dns_custom_upgrade"
        private_rewrite(DNS_CONFIG, '# Custom resolvers remain byte-for-byte intact.\n'
                        'DNS1 = "8.8.8.8"\nDNS2 = "1.1.1.1"\n')
        before = self.snapshot()
        self.install("custom_dns_same_version", by_id=True)
        self.same_instance(before, "custom_dns_does_not_change_managed_config_or_restart")

        self.phase = "dns_invalid_precheck"
        custom = DNS_CONFIG.read_bytes()
        try:
            private_rewrite(DNS_CONFIG, 'DNS1 = "invalid-ip"\nDNS2 = "1.1.1.1"\n')
            invalid = self.snapshot()
            response, _ = self.install("invalid_dns", by_id=True, expected=1)
            require("DNS 配置初始化或校验失败，未切换实例。".encode() in response.stderr,
                    "invalid_dns_rejection_stage")
            self.same_instance(invalid, "invalid_dns_preserves_running_instance_and_health")
        finally:
            private_rewrite(DNS_CONFIG, custom)
        self.same_instance(before, "restored_custom_dns_keeps_original_instance")

        self.phase = "dns_instance_isolation"
        first = self.output / "dns-instance-902"
        second = self.output / "dns-instance-903"
        for folder, node in ((first, 902), (second, 903)):
            folder.mkdir(mode=0o700)
            data = json.loads(CONFIG.read_bytes())
            data["NODE_ID"] = node
            if node == 902:
                data.update(DNS1="9.9.9.9", DNS2="8.8.4.4")
            private_write(folder / "config.json", json.dumps(data))
            self.command("isolated_dns_init_" + str(node), [self.bundle / "jz-node", "dns-init",
                         "--config", folder / "config.json"], log=True)
        first_dns, second_dns = first / "DNS.toml", second / "DNS.toml"
        require(first_dns.read_bytes() == b'DNS1 = "9.9.9.9"\nDNS2 = "8.8.4.4"\n'
                and second_dns.read_bytes() == b'DNS1 = "1.1.1.1"\nDNS2 = "8.8.8.8"\n',
                "dns_per_instance_json_migration")
        private_rewrite(first_dns, 'DNS1 = "1.0.0.1"\nDNS2 = "8.8.4.4"\n')
        isolated = [(identity(path), digest(path)) for path in (first_dns, second_dns, DNS_CONFIG)]
        for folder in (first, second):
            self.command("isolated_dns_init_repeat", [self.bundle / "jz-node", "dns-init",
                         "--config", folder / "config.json"], log=True)
        self.check("dns_initialization_isolated_and_existing_custom_file_unchanged",
                   isolated == [(identity(path), digest(path)) for path in (first_dns, second_dns, DNS_CONFIG)])

        self.phase = "dns_custom_restart"
        if self.args.mode == "program":
            self.command("restart_custom_dns", ["systemctl", "restart", UNIT], seconds=60)
        else:
            self.dc("restart_custom_dns", "restart", "--time", "45", CONTAINER_NAME, seconds=60)
        self.health()
        after = self.snapshot()
        self.check("custom_dns_instance_restart_healthy",
                   all(before[key] == after[key] for key in ("config_inode", "config_hash", "dns_inode",
                                                             "dns_hash", "managed")),
                   custom_resolver_queries_verified=False)
        self.traffic("after_custom_dns_restart")

    def traffic(self, stage, start_clients=False):
        for index, name in enumerate(("chacha", "aes256")):
            if start_clients:
                self.fixture.start_client(name, self.fixture.rows[index])
            payload = (stage + "-" + name + "-tcp-").encode() * 2048
            datagram = (stage + "-" + name + "-udp-").encode() * 17
            self.fixture.tcp(name, payload)
            self.fixture.udp(name, datagram)
            self.check(stage + "_" + name + "_actual_mihomo_tcp_udp_echo",
                       tcp_bytes=len(payload), udp_bytes=len(datagram))

    def negative_cases(self):
        self.phase = "idempotence"
        before = self.snapshot()
        response, _ = self.install("create_only_existing", expected=20,
                                   extra_options=("--create-only",))
        require("节点配置目录已存在，已跳过；未修改已有节点。".encode() in response.stderr
                and "安装失败".encode() not in response.stderr, "create_only_skip_message")
        self.same_instance(before, "create_only_preserves_config_dns_and_running_instance")
        self.install("create_only_wrong_token", expected=20, wrong_token=True,
                     extra_options=("--create-only",))
        self.same_instance(before, "create_only_skips_before_api_authentication")
        self.install("create_only_node_id_rejected", by_id=True, expected=1,
                     extra_options=("--create-only",))
        self.same_instance(before, "create_only_never_enters_update_path")
        if self.args.mode == "docker":
            self.install("create_only_legacy_rejected", legacy=True, expected=1,
                         extra_options=("--create-only",))
            self.same_instance(before, "create_only_never_enters_legacy_replacement")
        residue = CONFIG_ROOT / "902"
        require(not residue.exists() and not residue.is_symlink(), "create_only_residue_path_absent")
        lock_path = CONFIG_ROOT / "deploy.lock"
        safe_path(lock_path)
        lock_identity = identity(lock_path)
        start = self.fixture.mark()
        with lock_path.open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            require(identity(lock_path) == lock_identity, "create_only_lock_identity")
            response, _ = self.install("create_only_lock_busy", expected=1, node="902", wrong_token=True,
                                       extra_options=("--create-only",))
            require("已有安装正在进行。".encode() in response.stderr and not present(residue),
                    "create_only_busy_lock_precedes_new_directory")
            residue.mkdir(mode=0o700)
            old_identity = identity(residue)
        try:
            self.install("create_only_after_lock_release", expected=20, node="902", wrong_token=True,
                         extra_options=("--create-only",))
            require(identity(residue) == old_identity and list(residue.iterdir()) == [],
                    "create_only_rechecks_existing_directory_after_lock")
            self.check("create_only_lock_and_skip_make_no_account_requests",
                       all(event["contract"] for event in self.fixture.event_list("request", start)))
            self.same_instance(before, "create_only_lock_interleaving_preserves_running_node")
        finally:
            require(identity(residue) == old_identity, "create_only_lock_residue_cleanup_identity")
            residue.rmdir()
        for kind in ("directory", "symlink", "file"):
            if kind == "directory":
                residue.mkdir(mode=0o700)
            elif kind == "symlink":
                residue.symlink_to(self.output / "absent-residue-target")
            else:
                private_write(residue, b"synthetic retained state\n")
            old_identity = identity(residue)
            try:
                self.install("create_only_residue_" + kind, expected=20, node="902",
                             extra_options=("--create-only",))
                require(identity(residue) == old_identity, "create_only_residue_identity")
                if kind == "directory":
                    require(list(residue.iterdir()) == [], "create_only_residue_directory_unchanged")
                elif kind == "symlink":
                    require(os.readlink(residue) == str(self.output / "absent-residue-target"),
                            "create_only_residue_link_unchanged")
                else:
                    require(residue.read_bytes() == b"synthetic retained state\n",
                            "create_only_residue_file_unchanged")
                self.same_instance(before, "create_only_" + kind + "_preserves_existing_node")
            finally:
                require(identity(residue) == old_identity, "create_only_residue_cleanup_identity")
                if kind == "directory":
                    residue.rmdir()
                else:
                    residue.unlink()
        self.install("same_stdin")
        self.same_instance(before, "same_stdin_does_not_restart_or_change_config")
        self.install("same_node_id", by_id=True)
        self.same_instance(before, "node_id_without_stdin_does_not_restart")
        response, _ = self.install("node_id_cannot_change_listener_settings", by_id=True, expected=1,
                                   extra_options=("--bind-ipv4", "127.0.0.2"))
        require("不能同时修改监听".encode() in response.stderr, "node_id_settings_rejection_stage")
        self.same_instance(before, "node_id_settings_rejected_before_configuration_change")
        for name, options in (
            ("duplicate_bind", ("--bind-ipv4", "127.0.0.1", "--bind-ipv4", "127.0.0.2")),
            ("invalid_bind", ("--bind-ipv4", "not-an-ip")),
            ("invalid_proxy_mode", ("--proxy-protocol", "invalid")),
        ):
            self.install(name, expected=1, extra_options=options, omit_listener_options=True)
            self.same_instance(before, name + "_preserves_running_instance")
        if self.args.listener_options:
            self.install("omitted_existing_listener_settings", expected=1, omit_listener_options=True)
            self.same_instance(before, "omitted_listener_settings_do_not_replace_configuration")
        self.phase = "input_conflicts"
        self.install("wrong_token", expected=1, wrong_token=True)
        self.same_instance(before, "wrong_token_input_preserves_running_instance")
        other = "docker" if self.args.mode == "program" else "program"
        response, _ = self.install("cross_mode", by_id=True, mode=other, expected=1)
        require("节点已由另一种部署模式管理。".encode() in response.stderr, "cross_mode_rejection_stage")
        self.same_instance(before, "cross_mode_rejected_before_other_daemon")
        self.phase = "config_tamper"
        original = CONFIG.read_bytes()
        fd = os.open(CONFIG, os.O_WRONLY | os.O_NOFOLLOW)
        restorable = False
        try:
            info = os.fstat(fd)
            require((info.st_dev, info.st_ino) == before["config_inode"], "tamper_inode_changed")
            restorable = True
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(original + b"\n")
                stream.flush()
                os.fsync(fd)
            response, _ = self.install("tampered_config", by_id=True, expected=1)
            require("已有配置内容已变更".encode() in response.stderr, "tamper_rejection_stage")
        finally:
            if restorable:
                os.lseek(fd, 0, os.SEEK_SET)
                os.ftruncate(fd, 0)
                with os.fdopen(fd, "wb", closefd=False) as stream:
                    stream.write(original)
                    stream.flush()
                    os.fsync(fd)
            os.close(fd)
        self.same_instance(before, "config_digest_tamper_rejected_and_original_inode_restored")

    def fault_bundle(self):
        compiler = shutil.which("rustc")
        require(compiler is not None, "rustc_with_musl_target_required")
        delegate = json.dumps(str(self.bundle / "jz-node"), ensure_ascii=False)
        source = self.output / "run-failure.rs"
        private_write(source, 'use std::os::unix::process::CommandExt;\nfn main() {\n'
                      ' let args: Vec<_> = std::env::args_os().skip(1).collect();\n'
                      ' if matches!(args.first().and_then(|v| v.to_str()), Some("run" | "health")) '
                      '{ std::process::exit(42); }\n'
                      ' let _ = std::process::Command::new(' + delegate + ').args(args).exec();\n'
                      ' std::process::exit(43);\n}\n')
        binary = self.output / "run-failure"
        self.command("compile_fault_shim", [compiler, "--edition=2021", "--target",
                     "x86_64-unknown-linux-musl", "-O", source, "-o", binary], seconds=90, log=True)
        require(digest(binary) != self.binary_sha, "fault_binary_must_have_new_digest")
        return self.bundle_copy(self.output / "fault-bundle", binary=binary)

    def rollback(self):
        self.phase = "fault_shim_build"
        fault = self.fault_bundle()
        self.phase = "failed_upgrade_rollback"
        before = self.snapshot()
        start = self.fixture.mark()
        stop = threading.Event()
        observed = {"exit_42": False}
        fault_sha = digest(fault / "jz-node")

        def observe_fault():
            while not stop.is_set():
                try:
                    if self.args.mode == "program":
                        if os.readlink(CURRENT) == "releases/" + fault_sha:
                            value = subprocess.run(["systemctl", "show", "--property=ExecMainStatus",
                                                    "--value", UNIT], stdout=subprocess.PIPE,
                                                   stderr=subprocess.DEVNULL, env=self.env, timeout=2)
                            observed["exit_42"] |= value.returncode == 0 and value.stdout.strip() == b"42"
                    else:
                        template = '{{.State.ExitCode}}|{{index .Config.Labels "io.jznode.binary-sha256"}}'
                        value = subprocess.run([*self.docker, "container", "inspect", "--format",
                                                template, CONTAINER_NAME], stdout=subprocess.PIPE,
                                               stderr=subprocess.DEVNULL, env=self.env, timeout=2)
                        observed["exit_42"] |= (value.returncode == 0
                                                and value.stdout.strip() == ("42|" + fault_sha).encode())
                except (OSError, subprocess.TimeoutExpired):
                    pass
                stop.wait(0.25)

        monitor = threading.Thread(target=observe_fault, daemon=True)
        monitor.start()
        try:
            response, elapsed = self.install("upgrade_run_failure", by_id=True, expected=1, bundle=fault)
        finally:
            stop.set()
            monitor.join(timeout=6)
        require(not monitor.is_alive() and observed["exit_42"], "fault_run_exit_42_not_observed")
        expected_error = "程序健康检查超时。" if self.args.mode == "program" else "Rust 容器健康检查超时。"
        require(expected_error.encode() in response.stderr and elapsed >= 30, "fault_did_not_reach_health_window")
        requests = self.fixture.event_list("request", start)
        require(any(event["method"] == "GET" and event["contract"] for event in requests),
                "fault_precheck_did_not_reach_actual_api")
        self.health()
        after = self.snapshot()
        preserved = all(before[key] == after[key] for key in ("config_inode", "config_hash", "dns_inode",
                                                             "dns_hash", "managed", "current", "backups"))
        if self.args.mode == "docker":
            preserved &= before["instance"] == after["instance"] and before["restart"] == after["restart"]
        self.check("real_failed_upgrade_restores_old_release_or_container", preserved,
                   health_window_seconds=round(elapsed, 3), old_instance_restored=before["instance"] == after["instance"],
                   api_requests=len(requests), observed_run_exit=42)
        self.traffic("after_rollback")

    def docker_security(self):
        item = self.inspect(CONTAINER_NAME)
        fields = {"network": ".HostConfig.NetworkMode", "readonly": ".HostConfig.ReadonlyRootfs",
                  "cap_drop": ".HostConfig.CapDrop", "cap_add": ".HostConfig.CapAdd",
                  "security": ".HostConfig.SecurityOpt", "tmpfs": ".HostConfig.Tmpfs",
                  "mounts": ".Mounts", "logs": ".HostConfig.LogConfig",
                  "auto_remove": ".HostConfig.AutoRemove"}
        template = "{" + ",".join(json.dumps(key) + ":{{json " + value + "}}"
                                     for key, value in fields.items()) + "}"
        response = self.dc("docker_security_fields", "container", "inspect", "--format", template, item["id"])
        value = json.loads(response.stdout)
        require(set(value) == set(fields), "docker_security_shape")
        require(value["network"] == "host" and value["readonly"] is True and value["auto_remove"] is False,
                "docker_network_or_filesystem")
        # Exact forms observed in the prior isolated smoke and Debian Engine
        # 26.1.5+dfsg1. Both represent the sole requested capability; do not
        # normalize arbitrary strings or accept additional capabilities.
        require(value["cap_drop"] == ["ALL"]
                and value["cap_add"] in (["CAP_NET_BIND_SERVICE"], ["NET_BIND_SERVICE"]),
                "docker_capabilities")
        require(value["security"] == ["no-new-privileges=true"], "docker_no_new_privileges")
        require(value["tmpfs"] == {"/run/jznode-rust": "rw,noexec,nosuid,nodev,mode=0700"}, "docker_tmpfs")
        mounts = [mount for mount in value["mounts"] if mount["Type"] == "bind"]
        expected_mounts = {"/etc/jznode-rust/config.json": str(CONFIG),
                           "/etc/jznode-rust/DNS.toml": str(DNS_CONFIG)}
        require(len(mounts) == len(expected_mounts)
                and {mount["Destination"]: mount["Source"] for mount in mounts} == expected_mounts
                and all(mount["RW"] is False for mount in mounts), "docker_config_and_dns_mounts")
        require(all(mount["Type"] in ("bind", "tmpfs") and mount["Destination"] in
                    ("/etc/jznode-rust/config.json", "/etc/jznode-rust/DNS.toml", "/run/jznode-rust")
                    for mount in value["mounts"]),
                "docker_unexpected_mount")
        require(value["logs"] == {"Type": "json-file", "Config": {"max-size": "10m", "max-file": "1"}}
                and item["restart"] == "unless-stopped", "docker_logs_or_restart")
        self.check("docker_exact_security_parameters", readonly_config_mount=True,
                   readonly_per_instance_dns_mount=True, restart="unless-stopped")
        archive = self.output / ("container-filesystem-" + item["id"] + ".tar")
        self.dc("docker_filesystem_export", "container", "export", "--output", archive, item["id"], seconds=60)
        executable_names, forbidden = [], []
        with tarfile.open(archive, mode="r:") as files:
            for member in files:
                if member.isfile() and member.size > 0 and member.mode & 0o111:
                    executable_names.append(member.name)
                base = Path(member.name).name
                if base in ("sh", "ash", "bash", "dash", "busybox", "python", "python2", "python3") or base.startswith("python3."):
                    forbidden.append(member.name)
        self.check("scratch_filesystem_has_only_node_executable_and_no_shell_python",
                   executable_names == ["usr/local/bin/jz-node"] and not forbidden,
                   nonempty_executable_files=len(executable_names), forbidden_files=len(forbidden))

    def remove_container(self, container):
        if container not in self.container_list():
            return
        require(container in self.containers, "unowned_container_cleanup")
        item = self.inspect(container)
        kind, tag = self.containers[container]
        require((kind == "test" and item["test"] == tag)
                or (kind == "installed" and item["install"] == tag and item["site"] == self.site_sha
                    and item["node"] == "901" and item["runtime"] == "rust-v1"),
                "container_cleanup_identity_changed")
        self.dc("cleanup_container_policy", "update", "--restart=no", container)
        self.dc("cleanup_container_stop", "stop", "--time", "45", container, seconds=60)
        self.dc("cleanup_container_remove", "rm", container)

    def synthetic_container(self, image, legacy=False):
        args = ["create", "--name", CONTAINER_NAME, "--network", "none", "--restart", "no",
                "--label", "io.jznode.deploy-test=" + self.nonce]
        if legacy:
            args += ["--label", "io.jznode.site-sha256=" + self.site_sha,
                     "--label", "io.jznode.node-id=901", "--label", "io.jznode.traffic-mode=plain-v1",
                     "--label", "io.jznode.runtime="]
        args += [image, "--version"]
        response = self.dc("create_synthetic_container", *args)
        container = response.stdout.decode().strip()
        require(HEX64.fullmatch(container), "synthetic_container_id")
        self.containers[container] = ("test", self.nonce)
        return container

    def docker_cases(self):
        self.phase = "docker_missing_dns_mount_upgrade"
        held = self.inspect(CONTAINER_NAME)
        self.dc("hold_dns_container_policy", "update", "--restart=no", held["id"])
        self.dc("hold_dns_container_stop", "stop", "--time", "45", held["id"], seconds=60)
        self.dc("hold_dns_container_rename", "rename", held["id"], "jz-deploy-dns-held-" + self.nonce)
        response = self.dc("create_previous_dns_mount_layout", "create", "--name", CONTAINER_NAME,
                           "--network", "host", "--read-only", "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE",
                           "--security-opt", "no-new-privileges=true", "--tmpfs",
                           "/run/jznode-rust:rw,noexec,nosuid,nodev,mode=0700", "--mount",
                           "type=bind,source=" + str(CONFIG) + ",target=/etc/jznode-rust/config.json,readonly",
                           "--log-driver", "json-file", "--log-opt", "max-size=10m", "--log-opt", "max-file=1",
                           "--restart", "unless-stopped", "--stop-timeout", "45", "--label",
                           "io.jznode.site-sha256=" + self.site_sha, "--label", "io.jznode.node-id=901",
                           "--label", "io.jznode.runtime=rust-v1", "--label",
                           "io.jznode.binary-sha256=" + self.binary_sha, "--label",
                           "io.jznode.ca-sha256=" + digest(self.bundle / "ca-certificates.crt"),
                           "--label", "io.jznode.deploy-test=" + self.nonce, held["image"])
        previous = response.stdout.decode().strip()
        require(HEX64.fullmatch(previous), "previous_dns_layout_container_identity")
        self.containers[previous] = ("test", self.nonce)
        self.dc("start_previous_dns_mount_layout", "start", previous)
        self.health()
        mount_response = self.dc("verify_previous_dns_mount_absent", "container", "inspect", "--format",
                                '{{range .Mounts}}{{if eq .Destination "/etc/jznode-rust/DNS.toml"}}{{.Source}}{{end}}{{end}}',
                                previous)
        require(not mount_response.stdout.strip(), "previous_container_has_dns_mount")
        before = self.snapshot()
        self.install("same_version_missing_dns_mount", by_id=True)
        after, backup = self.snapshot(), self.inspect(previous)
        self.check("same_binary_and_ca_without_dns_mount_requires_replacement",
                   after["instance"] != previous and backup["restart"] == "no"
                   and backup["state"] in ("created", "exited")
                   and all(before[key] == after[key] for key in
                           ("config_inode", "config_hash", "dns_inode", "dns_hash", "managed")))
        self.health()
        self.docker_security()

        self.phase = "docker_restart_policy"
        old = self.inspect(CONTAINER_NAME)
        self.dc("change_restart_policy", "update", "--restart=no", old["id"])
        self.install("repair_restart_policy", by_id=True)
        new, backup = self.inspect(CONTAINER_NAME), self.inspect(old["id"])
        self.check("restart_no_requires_replacement_and_stopped_no_restart_backup",
                   new["id"] != old["id"] and new["restart"] == "unless-stopped"
                   and backup["restart"] == "no" and backup["state"] in ("created", "exited"))
        require(stat.S_IMODE((CONFIG.parent / "backups").stat().st_mode) == 0o700,
                "backup_directory_permissions")
        self.health()
        self.phase = "unknown_container"
        self.dc("hold_current_policy", "update", "--restart=no", new["id"])
        self.dc("hold_current_stop", "stop", "--time", "45", new["id"], seconds=60)
        self.dc("hold_current_rename", "rename", new["id"], "jz-deploy-held-" + self.nonce)
        unknown = self.synthetic_container(new["image"])
        before = self.inspect(unknown)
        self.install("unknown_same_name", by_id=True, expected=1)
        self.check("unknown_same_name_container_untouched", self.inspect(unknown) == before)
        self.remove_container(unknown)
        self.phase = "legacy_migration"
        legacy = self.synthetic_container(new["image"], legacy=True)
        before = self.inspect(legacy)
        response, _ = self.install("legacy_without_flag", by_id=True, expected=1)
        require("旧容器迁移需要显式 --replace-legacy。".encode() in response.stderr, "legacy_rejection_stage")
        self.check("legacy_without_flag_untouched", self.inspect(legacy) == before)
        self.install("legacy_with_explicit_flag", by_id=True, legacy=True)
        old = self.inspect(legacy)
        require(old["name"].startswith("/jznode-901-backup-"), "legacy_backup_name")
        record = CONFIG.parent / "backups" / old["name"][1:]
        require(record.read_text().splitlines() == ["jznode-rust-backup-v1", "901", self.site_sha,
                legacy, CONTAINER_NAME, old["name"][1:], "no", "0"], "legacy_backup_record")
        self.check("explicit_synthetic_legacy_migration_preserves_stopped_backup",
                   old["restart"] == "no" and old["state"] in ("created", "exited")
                   and stat.S_IMODE(record.stat().st_mode) == 0o600,
                   real_legacy_python_executed=False)
        self.health()
        self.traffic("after_legacy_migration")

    def execute(self):
        self.baseline()
        self.setup()
        self.phase = "first_install"
        self.install("first_install", extra_options=("--create-only",))
        health = self.health()
        self.check("first_install_healthy", health=health)
        self.phase = "installed_permissions"
        self.permissions()
        self.phase = "first_install_traffic"
        self.traffic("first_install", start_clients=True)
        if self.args.mode == "docker":
            self.phase = "docker_security"
            self.docker_security()
        self.negative_cases()
        self.dns_cases()
        self.rollback()
        if self.args.mode == "docker":
            self.docker_cases()

    def cleanup(self):
        errors = []
        for monitor in self.diagnostic_monitors:
            if not monitor.stop():
                errors.append("install_diagnostic_monitor_cleanup")
        if self.baseline_passed:
            try:
                self.remember_created()
            except Exception:
                errors.append("adopt_created_objects")
            if self.unit_identity is not None:
                try:
                    require(identity(UNIT_PATH) == self.unit_identity, "unit_cleanup_identity")
                    self.command("cleanup_unit_stop", ["systemctl", "stop", UNIT], seconds=60)
                    self.command("cleanup_unit_disable", ["systemctl", "disable", UNIT])
                    require(identity(UNIT_PATH) == self.unit_identity, "unit_cleanup_identity")
                    UNIT_PATH.unlink()
                    self.command("cleanup_unit_reload", ["systemctl", "daemon-reload"])
                except Exception:
                    errors.append("unit_cleanup")
            for container in reversed(tuple(self.containers)):
                try:
                    self.remove_container(container)
                except Exception:
                    errors.append("container_cleanup")
            # Retain configuration when stopping an owned instance failed.
            if not errors:
                for path, expected in reversed(tuple(self.created_roots.items())):
                    try:
                        require(identity(path) == expected and not path.is_symlink(), "directory_cleanup_identity")
                        shutil.rmtree(path)
                    except Exception:
                        errors.append("directory_cleanup")
        if self.fixture:
            try:
                if not self.fixture.cleanup():
                    errors.append("fixture_cleanup")
            except Exception:
                errors.append("fixture_cleanup")
            for path in self.output.rglob("*.log"):
                try:
                    data = path.read_bytes()
                    redacted = self.redact(data)
                    if data != redacted:
                        with path.open("wb") as stream:
                            stream.write(redacted)
                        self.result.setdefault("redacted_log_files", 0)
                        self.result["redacted_log_files"] += 1
                except Exception:
                    errors.append("log_redaction")
            self.fixture.result["status"] = "services_cleaned" if not errors else "cleanup_failed"
            self.fixture.save()
        if self.source_snapshot is not None:
            try:
                unchanged = all((identity(self.args.bundle / name), digest(self.args.bundle / name)) == old
                                for name, old in self.source_snapshot.items())
                self.result["original_bundle_unchanged"] = unchanged
                if not unchanged:
                    errors.append("original_bundle_changed")
            except Exception:
                errors.append("original_bundle_verification")
        self.result["cleanup_errors"] = errors
        self.result["cleanup_completed"] = not errors
        return not errors


def main():
    os.umask(0o077)
    harness = None
    phase = "arguments"
    output = None

    def terminate(signum, frame):
        raise InterruptedError("termination")

    signal.signal(signal.SIGTERM, terminate)
    try:
        parser = Parser(allow_abbrev=False, add_help=False)
        parser.add_argument("--mode", choices=("program", "docker"), required=True)
        parser.add_argument("--listener-options", action="store_true")
        for name in ("bundle", "client", "fixture", "output"):
            parser.add_argument("--" + name, type=Path, required=True)
        args = parser.parse_args()
        require(sys.platform == "linux" and os.geteuid() == 0 and os.uname().machine == "x86_64",
                "linux_amd64_root_required")
        phase = "isolation"
        safe_path(args.bundle, directory=True)
        safe_path(args.client)
        safe_path(args.fixture)
        spec = importlib.util.spec_from_file_location("jz_deploy_runtime_fixture", args.fixture)
        require(spec is not None and spec.loader is not None, "fixture_module")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        probe = IsolationProbe()
        module.Fixture.isolation(probe)
        phase = "output_directory"
        require(args.output.is_absolute() and not present(args.output) and args.output.name not in ("", ".", ".."),
                "output_must_be_new_absolute_directory")
        require(not any(c in str(args.output) for c in "\n\r\t") and ".." not in args.output.parts,
                "unsafe_output_path")
        safe_path(args.output.parent, directory=True)
        args.output.mkdir(mode=0o700)
        output = args.output
        harness = Harness(args, module, probe.evidence)
        harness.execute()
        harness.result["status"] = "passed"
    except BaseException as error:
        if harness:
            harness.result["status"] = "failed"
            harness.result["failed_stage"] = harness.phase
            harness.result["failure_type"] = type(error).__name__
            if isinstance(error, (Failure, harness.module.Failure)):
                harness.result["failure_code"] = str(error)
        elif output:
            private_write(output / "result.json", json.dumps({"status": "failed", "failed_stage": phase,
                          "failure_type": type(error).__name__}))
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        if harness:
            try:
                clean = harness.cleanup()
            except BaseException:
                clean = False
                harness.result["cleanup_completed"] = False
            if not clean:
                harness.result["status"] = "failed"
                harness.result.setdefault("failed_stage", "cleanup")
            harness.result["finished"] = time.time()
            harness.save()
    passed = harness is not None and harness.result["status"] == "passed"
    print("PASSED deployment_acceptance" if passed else "FAILED " + (harness.result.get("failed_stage", phase)
          if harness else phase))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
