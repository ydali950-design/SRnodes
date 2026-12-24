"""Bounded, offline receive-chain comparison. Inputs travel only over stdin."""
import json
from pathlib import Path
import subprocess
import sys
import time

from run import Failure, json_bytes, require


MAX_WIRE = 2 * 1024 * 1024
MAX_JSON = 5 * 1024 * 1024
RESULT_FIELDS = {"status", "reason", "failure_kind", "wire_bytes", "submitted_bytes", "returned_plaintext_bytes",
                 "matching_plaintext_bytes", "payload_bytes_verified", "first_difference",
                 "first_missing", "input_finished"}
REFERENCE_REASONS = {"reference_obfs_rejected", "reference_auth_rejected", "reference_input_incomplete",
                     "reference_obfs_exception", "reference_auth_exception", "reference_cipher_exception",
                     "reference_control_exception"}
FIXTURE_REASONS = {"reference_fixture_failed", "receiver_request_invalid"}
FAILURE_CODES = {"comparison_wire_limit", "comparison_chunk_style", "comparison_chunk_limit",
                 "comparison_result_shape", "comparison_result_reason", "comparison_result_count",
                 "comparison_result_acceptance", "comparison_request_limit", "comparison_deadline",
                 "comparison_worker_timeout", "comparison_worker_failed", "comparison_result_json",
                 "comparison_capture_invalid", "comparison_attribution_invalid", "comparison_stream_missing",
                 "comparison_no_complete_aes_stream", "comparison_no_accepted_control"}


def chunk_sizes(length, style):
    require(type(length) is int and 0 < length <= MAX_WIRE, "comparison_wire_limit")
    require(style in ("bounded", "fragmented"), "comparison_chunk_style")
    # Use a fixed initial block, then deterministic small/large boundaries. This
    # does not claim the legacy reference supports arbitrary handshake fragments.
    pattern = (65536,) if style == "bounded" else (1, 7, 31, 257, 4096, 8191)
    sizes = [] if style == "bounded" else [min(length, 4096)]
    remaining = length - sum(sizes)
    index = 0
    while remaining:
        size = min(remaining, pattern[index % len(pattern)])
        sizes.append(size)
        remaining -= size
        index += 1
    require(len(sizes) <= 4096, "comparison_chunk_limit")
    return sizes


def validate_result(value, wire_bytes, rust_reasons):
    if (isinstance(value, dict) and set(value) == {"status", "reason", "failure_kind"}
            and value["status"] == "fixture_failed" and value["failure_kind"] == "fixture_failed"
            and value["reason"] in FIXTURE_REASONS):
        return value
    require(isinstance(value, dict) and set(value) == RESULT_FIELDS, "comparison_result_shape")
    require(value["status"] in ("accepted", "rejected", "fixture_failed") and type(value["input_finished"]) is bool,
            "comparison_result_shape")
    require(value["failure_kind"] in {"none", "protocol_rejected", "content_mismatch", "content_incomplete",
                                      "input_incomplete", "fixture_failed"}, "comparison_result_shape")
    require((value["status"] == "fixture_failed") == (value["failure_kind"] == "fixture_failed"),
            "comparison_result_shape")
    require((value["status"] == "accepted") == (value["failure_kind"] == "none"), "comparison_result_shape")
    allowed = REFERENCE_REASONS | rust_reasons | {"receiver_identity_mismatch", "receiver_output_limit"}
    require(value["reason"] is None or value["reason"] in allowed, "comparison_result_reason")
    for name in ("wire_bytes", "submitted_bytes", "returned_plaintext_bytes", "matching_plaintext_bytes",
                 "payload_bytes_verified"):
        require(type(value[name]) is int and 0 <= value[name] <= MAX_WIRE, "comparison_result_count")
    require(value["wire_bytes"] == wire_bytes and value["submitted_bytes"] <= wire_bytes
            and value["returned_plaintext_bytes"] <= wire_bytes
            and value["matching_plaintext_bytes"] <= value["returned_plaintext_bytes"]
            and value["payload_bytes_verified"] <= 188416, "comparison_result_count")
    for name in ("first_difference", "first_missing"):
        require(value[name] is None or type(value[name]) is int and 0 <= value[name] <= MAX_WIRE,
                "comparison_result_count")
    if value["status"] == "accepted":
        require(value["failure_kind"] == "none" and value["reason"] is None
                and value["input_finished"] and value["first_difference"] is None
                and value["submitted_bytes"] == wire_bytes
                and value["first_missing"] is None and value["returned_plaintext_bytes"] == 188423
                and value["matching_plaintext_bytes"] == 188423 and value["payload_bytes_verified"] == 188416,
                "comparison_result_acceptance")
    return value


def run_receiver(argv, request, deadline, rust_reasons):
    data = json_bytes(request)
    require(len(data) <= MAX_JSON, "comparison_request_limit")
    seconds = min(10.0, deadline - time.monotonic())
    require(seconds > 0, "comparison_deadline")
    # Both bundled workers emit one fixed-size metadata object, never input.
    # subprocess.run kills and waits for its exact child on timeout/interruption.
    try:
        result = subprocess.run(argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=seconds, check=False, close_fds=True)
    except subprocess.TimeoutExpired:
        raise Failure("comparison_worker_timeout") from None
    require(result.returncode in (0, 2) and len(result.stdout) <= 16384, "comparison_worker_failed")
    try:
        parsed = json.loads(result.stdout)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise Failure("comparison_result_json") from None
    parsed = validate_result(parsed, len(request["wire_hex"]) // 2, rust_reasons)
    require(result.returncode == 0 or parsed["status"] == "fixture_failed", "comparison_worker_failed")
    return parsed


def compare_attempts(fixture, evidence, retained, receiver, reference_root, rust_reasons):
    result = {"status": "complete", "profile": "aes256", "wire_limit": MAX_WIRE,
              "styles": ["bounded", "fragmented"], "compared_attempts": 0,
              "accepted_control_runs": 0, "raw_data_persisted": False,
              "accepted_controls_by_style": {"bounded": 0, "fragmented": 0},
              "outer_record_error_attempts": 0,
              "rejected_runs": 0, "fixture_failed_runs": 0, "online_success_offline_rejections": 0,
              "byte_counts": "only_plaintext_returned_by_successful_receive_calls",
              "difference_offsets": "plaintext_offset_including_7_byte_target_header",
              "causation": "not_established"}
    require(evidence["status"] == "complete", "comparison_capture_invalid")
    flows = {flow["flow"]: flow for flow in evidence["flows"]}
    deadline = time.monotonic() + 120.0
    worker = Path(__file__).with_name("reference_receive.py")
    for attempt in fixture.result["attempts"]:
        attempt["receive_comparison"] = {"status": "not_selected"}
        if attempt["profile"] != "aes256":
            continue
        require(attempt["capture_attribution"] == "unique", "comparison_attribution_invalid")
        number = attempt["flows"][0]
        flow = flows[number]
        require(flow["evidence_valid"], "comparison_capture_invalid")
        require(number in retained, "comparison_stream_missing")
        wire = retained[number]
        require(0 < len(wire) <= MAX_WIRE, "comparison_wire_limit")
        control_eligible = attempt["outcome"] == "echo_equal" and flow["status"] == "record_boundaries_valid"
        comparison = {"status": "complete", "runs": [], "outer_record_status": flow["status"],
                      "outer_record_first_error": flow["first_error"], "control_eligible": control_eligible}
        result["outer_record_error_attempts"] += int(flow["status"] == "record_boundary_error")
        attempt["receive_comparison"] = comparison
        for style in result["styles"]:
            request = {"password": fixture.rows[1]["passwd"], "port": fixture.rows[1]["port"],
                       "target_port": fixture.targets[1102]["tcp"],
                       "unix_seconds": attempt["unix_seconds"], "wire_hex": wire.hex(),
                       "chunks": chunk_sizes(len(wire), style)}
            rust = run_receiver([str(receiver)], request, deadline, rust_reasons)
            reference = run_receiver([sys.executable, "-B", str(worker), "--source-root", str(reference_root)],
                                     request, deadline, rust_reasons)
            accepted = (rust["status"] == "accepted", reference["status"] == "accepted")
            unavailable = rust["status"] == "fixture_failed" or reference["status"] == "fixture_failed"
            relation = ("comparison_unavailable" if unavailable else
                        {(True, True): "both_accept", (True, False): "rust_accept_reference_reject",
                         (False, True): "rust_reject_reference_accept", (False, False): "both_reject"}[accepted])
            comparison["runs"].append({"style": style, "chunk_count": len(request["chunks"]),
                                       "rust": rust, "reference": reference, "relation": relation})
            if unavailable:
                comparison["status"] = "failed"
                result["fixture_failed_runs"] += 1
            elif not all(accepted):
                result["rejected_runs"] += 1
                result["online_success_offline_rejections"] += int(attempt["outcome"] == "echo_equal")
            result["accepted_control_runs"] += int(control_eligible and all(accepted))
            result["accepted_controls_by_style"][style] += int(control_eligible and all(accepted))
            del request
        result["compared_attempts"] += 1
    require(result["compared_attempts"] > 0, "comparison_no_complete_aes_stream")
    if result["fixture_failed_runs"] or not all(result["accepted_controls_by_style"].values()):
        result["status"] = "failed"
        result["reason"] = ("comparison_worker_failed" if result["fixture_failed_runs"]
                            else "comparison_no_accepted_control")
    require(time.monotonic() <= deadline, "comparison_deadline")
    return result
