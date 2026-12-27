#!/usr/bin/env python3
"""Real Mihomo acceptance for mixed direct/PROXY traffic on one Auto port."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import sys
import threading
import time

import proxy_multi as shared


class MalformedV1(shared.Forwarder):
    def header(self, transport, source_port):
        # TCP recognizes the full v1 prefix before rejecting its invalid IP.
        # A v1 header on UDP is unsupported and must not reach the SSR decoder.
        return b"PROXY TCP4 invalid 127.0.0.1 1 1\r\n"


class MalformedV2(shared.Forwarder):
    def header(self, transport, source_port):
        # Complete signature, then an invalid version/command. Appended bytes
        # are still real Mihomo SSR; recognizing a signature must not downgrade.
        return shared.SIGNATURE + bytes((0x2f, 0x11 if transport == "tcp" else 0x12, 0, 0))


class AutoHarness(shared.Harness):
    def __init__(self, binary, client, output):
        super().__init__(binary, client, output)
        self.result["scope"] = "isolated_runtime_proxy_auto"
        self.result["configurations"] = []
        self.save()

    @staticmethod
    def sources(fixture, uid, cursor):
        return {row["source_label"] for event in fixture.event_list("proxy_alive", cursor)
                for row in event["rows"] if row["user_id"] == uid}

    @staticmethod
    def target_transports(fixture, uid):
        with fixture.lock:
            return dict(fixture.target_counts[uid])

    @staticmethod
    def proxy_failures(fixture):
        count = 0
        for line in fixture.logs().splitlines(keepends=True):
            if line.endswith(b"\n") and line.startswith(b"event=connection_summary "):
                fields = dict(item.split(b"=", 1) for item in line.split())
                if (fields[b"stage"] == b"proxy_header" and fields[b"outcome"] == b"failure"
                        and fields[b"reason"] == b"runtime_proxy_header_invalid"):
                    count += int(fields[b"count"])
        return count

    def mixed_transfer(self, fixture, label, jobs, parallel=False, keep=False):
        """Each job is (known route label, exact transport, payload bytes)."""
        self.phase = label
        uid = fixture.rows[0]["id"]
        fixture.quiet()
        before_upload = fixture.traffic_total("u")[uid]
        before_target = self.target_transports(fixture, uid)
        cursor = fixture.mark()
        gate = threading.Barrier(len(jobs)) if parallel else None

        def transfer(job):
            route, transport, payload = job
            if gate is not None:
                gate.wait(timeout=5)
            if transport == "tcp":
                return fixture.tcp(route, payload, keep=keep)
            fixture.udp(route, payload)
            return None

        if parallel:
            with ThreadPoolExecutor(max_workers=len(jobs)) as workers:
                futures = [workers.submit(transfer, job) for job in jobs]
                streams = [future.result() for future in futures]
        else:
            streams = [transfer(job) for job in jobs]
        payload_bytes = sum(len(payload) for _, _, payload in jobs)
        expected_sources = {route for route, _, _ in jobs}
        fixture.wait(lambda: expected_sources <= self.sources(fixture, uid, cursor),
                     "auto_transport_sources_reported")
        fixture.wait(lambda: fixture.traffic_total("u")[uid] >= before_upload + payload_bytes,
                     "auto_payload_upload_reported")
        fixture.quiet()
        after_target = self.target_transports(fixture, uid)
        target_deltas = {transport: after_target[transport] - before_target[transport]
                         for transport in ("tcp", "udp")}
        expected_deltas = {transport: sum(len(payload) for _, kind, payload in jobs if kind == transport)
                           for transport in ("tcp", "udp")}
        upload_delta = fixture.traffic_total("u")[uid] - before_upload
        sources = self.sources(fixture, uid, cursor)
        self.check(label, upload_delta == payload_bytes and target_deltas == expected_deltas
                   and expected_sources <= sources and "unexpected" not in sources,
                   jobs=len(jobs), parallel=parallel, payload_bytes=payload_bytes,
                   upload_delta=upload_delta, target_deltas=target_deltas,
                   source_labels=sorted(sources), one_user_and_listener=True)
        return [stream for stream in streams if stream is not None]

    def healthy(self, fixture, held, pid, label):
        for index, stream in enumerate(held):
            fixture.echo(stream, label + "-" + str(index))
        self.check(label, fixture.runtime.pid == pid and fixture.runtime.poll() is None
                   and fixture.ready(users=2, listeners=2) is not None,
                   held_streams=len(held), original_process_preserved=True)

    def malformed(self, fixture, version, held, pid, label):
        self.phase = label
        row = fixture.rows[0]
        fixture.quiet()
        before = (fixture.target_total(), fixture.traffic_total("u"), fixture.traffic_total("d"))
        failures = self.proxy_failures(fixture)
        cursor = fixture.mark()
        forwarder_type = MalformedV1 if version == 1 else MalformedV2
        forwarder = forwarder_type(fixture, (fixture.proxy_bind, row["port"]),
                                   "198.51.100.49", version, "malformed")
        self.forwarders.append(forwarder)
        info = self.client(fixture, label, row, ("127.0.0.1", forwarder.port))
        rejected = {"tcp": False, "udp": False}
        attempts = {}
        fixed_failure_codes = {
            "socks_reply_rejected", "socks_negotiation", "socks_address_type",
            "tcp_payload_mismatch", "udp_payload_mismatch", "udp_relay_not_loopback",
        }
        for transport in rejected:
            started = time.monotonic()
            attempt = {"exception_type": None, "failure_code": None}
            try:
                if transport == "tcp":
                    fixture.tcp(label, b"invalid-header-target-sentinel", wait_for_target=False)
                else:
                    fixture.udp(label, b"invalid-header-target-sentinel", timeout=0.8)
            except (fixture.proxy_module.Failure, OSError, EOFError) as error:
                rejected[transport] = True
                attempt["exception_type"] = type(error).__name__
                if isinstance(error, fixture.proxy_module.Failure):
                    code = str(error)
                    attempt["failure_code"] = (code if code in fixed_failure_codes
                                               else "unclassified_fixture_failure")
            attempt["elapsed_seconds"] = time.monotonic() - started
            attempts[transport] = attempt
        fixture.stop(info["process"], seconds=8)
        forwarder.close()
        self.forwarders.remove(forwarder)
        # Persist fault-hit evidence before a diagnostic wait can fail. A SOCKS
        # or local transport error alone does not prove runtime header rejection.
        snapshot = {
            "name": label, "rejected": dict(rejected), "attempts": attempts,
            "forwarding_attempts": dict(forwarder.counts),
            "forwarder_errors": list(forwarder.errors),
            "before": {"target_bytes": before[0], "upload": before[1], "download": before[2]},
            "after_close": {"target_bytes": fixture.target_total(),
                            "upload": fixture.traffic_total("u"),
                            "download": fixture.traffic_total("d")},
            "proxy_failure_count_before": failures,
            "proxy_failure_count_after_close": self.proxy_failures(fixture),
            "online_rows_after_close": sum(len(event["rows"])
                                           for event in fixture.event_list("proxy_alive", cursor)),
        }
        self.result.setdefault("malformed_probes", []).append(snapshot)
        self.save()
        shared.require(forwarder.counts["tcp_headers"] > 0 and forwarder.counts["udp_headers"] > 0,
                       "auto_malformed_tcp_udp_injection_not_observed")
        fixture.wait(lambda: self.proxy_failures(fixture) > failures,
                     "auto_malformed_rejected_at_proxy_header_stage", seconds=8)
        fixture.quiet()
        after = (fixture.target_total(), fixture.traffic_total("u"), fixture.traffic_total("d"))
        alive_rows = [row for event in fixture.event_list("proxy_alive", cursor) for row in event["rows"]]
        self.check(label, all(rejected.values()) and before == after and not alive_rows
                   and not forwarder.errors and all(forwarder.counts.values()),
                   rejected=rejected, target_and_counters_unchanged=before == after,
                   online_rows=len(alive_rows), complete_signature=True,
                   failure_stage="proxy_header", forwarding_attempts=dict(forwarder.counts))
        self.healthy(fixture, held, pid, label + "_healthy_connections_preserved")

    def configuration(self, node_id, bind, mode):
        self.phase = mode + "_setup"
        fixture = self.fixture(node_id, bind, "127.0.0.1", proxy=None if mode == "omitted" else "auto")
        fixture.expected_source_labels = {"127.0.0.1": "direct",
                                          "198.51.100.41": "v1", "198.51.100.42": "v2"}
        config_bytes = fixture.config.read_bytes()
        config = json.loads(config_bytes)
        config_hash = hashlib.sha256(config_bytes).hexdigest()
        configured = ("PROXY_PROTOCOL" not in config if mode == "omitted"
                      else config["PROXY_PROTOCOL"] == "auto")
        self.check(mode + "_configuration_exact", configured,
                   field_present="PROXY_PROTOCOL" in config,
                   field_value=config.get("PROXY_PROTOCOL"), config_sha256=config_hash)
        self.result["configurations"].append({"node_id": node_id, "mode": mode,
                                               "config_sha256": config_hash})
        self.save()
        self.start(fixture)
        pid = fixture.runtime.pid
        row = fixture.rows[0]
        endpoint = (fixture.proxy_bind, row["port"])
        self.client(fixture, "direct", row, endpoint)
        routes = []
        for version in (1, 2):
            forwarder = shared.Forwarder(fixture, endpoint,
                                         "198.51.100.41" if version == 1 else "198.51.100.42", version)
            self.forwarders.append(forwarder)
            routes.append(forwarder)
            self.client(fixture, "v" + str(version), row, ("127.0.0.1", forwarder.port))

        held = []
        # Alternate framing on the same listener, not separate nodes or ports.
        for round_number, order in enumerate((("direct", "v1", "v2"), ("v2", "direct", "v1"))):
            for route in order:
                for transport in ("tcp", "udp"):
                    label = mode + "_alternating_" + str(round_number) + "_" + route + "_" + transport
                    payload = label.encode("ascii") * (97 if transport == "tcp" else 7)
                    keep = round_number == 0 and route in ("direct", "v2") and transport == "tcp"
                    held.extend(self.mixed_transfer(fixture, label, [(route, transport, payload)], keep=keep))
            self.healthy(fixture, held, pid, mode + "_alternating_" + str(round_number) + "_healthy")

        for round_number in range(2):
            label = mode + "_parallel_" + str(round_number)
            jobs = [(route, transport, (label + route + transport).encode("ascii") * 67)
                    for route in ("direct", "v1", "v2") for transport in ("tcp", "udp")]
            self.mixed_transfer(fixture, label, jobs, parallel=True)
            self.healthy(fixture, held, pid, label + "_healthy")

        for version in (1, 2):
            self.malformed(fixture, version, held, pid, mode + "_malformed_v" + str(version))
        fixture.quiet()
        self.check(mode + "_final_payload_accounting_and_configuration_unchanged",
                   fixture.traffic_total("u") == fixture.target_total()
                   and fixture.config.read_bytes() == config_bytes,
                   uploads=fixture.traffic_total("u"), target_bytes=fixture.target_total(),
                   config_sha256=config_hash, configuration_unchanged=True)
        self.check(mode + "_both_proxy_versions_forwarded_tcp_and_udp",
                   all(all(forwarder.counts.values()) and not forwarder.errors for forwarder in routes),
                   tcp_versions=[1, 2], udp_version=2,
                   forwarding_attempts=[dict(forwarder.counts) for forwarder in routes])
        # Keep the next configuration independent from this fixture's counters.
        fixture.stop(fixture.runtime)

    def execute(self):
        self.configuration(905, "127.0.0.5", "omitted")
        self.configuration(906, "127.0.0.6", "explicit_auto")


if __name__ == "__main__":
    sys.exit(shared.main(AutoHarness, "proxy_auto_acceptance"))
