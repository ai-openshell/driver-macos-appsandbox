# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Pure checks for gateway evidence parsing and latency statistics."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


MODULE_PATH = Path(__file__).resolve().parents[1] / "scripts/benchmark-lifecycle.py"
SPEC = importlib.util.spec_from_file_location("benchmark_lifecycle", MODULE_PATH)
BENCH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BENCH)


def ready_record():
    return {"id": "object-a", "name": "owned-a", "workspace": "default",
            "labels": {BENCH.OWNER_LABEL: "run-a"}, "phase": "Ready",
            "conditions": [{"type": "Ready", "status": "True"}],
            "configuration_admission": {"state": "accepted"}}


class GatewayEvidenceTests(unittest.TestCase):
    def parse(self, value, **overrides):
        options = {"name": "owned-a", "workspace": "default", "run_id": "run-a",
                   "object_id": "object-a", "phase": "Ready", **overrides}
        return BENCH.sandbox_snapshot(json.dumps(value), **options)

    def test_ready_requires_current_owned_identity_and_admission(self):
        self.assertEqual(self.parse(ready_record())["id"], "object-a")
        for field, wrong in (("id", "replacement"), ("workspace", "elsewhere"),
                             ("name", "someone-else"), ("labels", {}),
                             ("phase", "Provisioning"), ("conditions", []),
                             ("configuration_admission", None),
                             ("configuration_admission", {"state": "pending"})):
            with self.subTest(field=field, wrong=wrong), self.assertRaises(ValueError):
                self.parse({**ready_record(), field: wrong})

    def test_stopped_does_not_require_ready_admission(self):
        value = {**ready_record(), "phase": "Stopped", "configuration_admission": None}
        self.assertEqual(self.parse(value, phase="Stopped")["phase"], "Stopped")

    def test_list_requires_complete_pagination_envelope(self):
        rows, token = BENCH.sandbox_page(json.dumps({"sandboxes": [ready_record()], "next_page_token": "page-two"}))
        self.assertEqual(rows[0]["id"], "object-a")
        self.assertEqual(token, "page-two")
        for invalid in ([], {"sandboxes": []}, {"sandboxes": [], "next_page_token": None},
                        {"sandboxes": ["not-an-object"], "next_page_token": ""}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                BENCH.sandbox_page(json.dumps(invalid))

    def test_status_matches_pinned_release_json(self):
        target = {"name": "native", "gateway": "owned", "endpoint": "https://localhost:18780"}
        status = {"gateway": "owned", "server": "https://localhost:18780", "status": "connected", "version": "0.1.2"}
        self.assertEqual(BENCH.gateway_status(json.dumps(status), target, "0.1.2"), status)
        for field, wrong in (("gateway", "another"), ("server", "https://localhost:18770"),
                             ("status", "disconnected"), ("version", "different")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                BENCH.gateway_status(json.dumps({**status, field: wrong}), target, "0.1.2")

    def test_protected_endpoint_comparison_covers_loopback_aliases(self):
        expected = BENCH.endpoint_key("https://localhost:18770")
        for host in ("127.0.0.1", "127.12.34.56", "[::1]", "[0:0:0:0:0:0:0:1]",
                     "[::ffff:127.0.0.1]", "[0:0:0:0:0:ffff:7f00:1]", "localhost."):
            with self.subTest(host=host):
                self.assertEqual(expected, BENCH.endpoint_key(f"https://{host}:18770/"))
        self.assertNotEqual(expected, BENCH.endpoint_key("https://localhost:18780"))
        for invalid in ("https://user:secret@example.com", "https://example.com/?token=x", "file:///tmp/socket"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                BENCH.endpoint_key(invalid)

    def test_ambiguous_numeric_and_malformed_hosts_reject(self):
        for host in ("127.1", "2130706433", "0177.0.0.1", "0x7f000001", "0x7f.1",
                     "127.0.0.1.", "localhost..", "[::1%25lo0]", "%31%32%37.0.0.1"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                BENCH.endpoint_key(f"https://{host}:18770")
        for value in (" https://localhost:18770", "https://local\nhost:18770", "https://localhost:", "https://localhost:0"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                BENCH.endpoint_key(value)

    def test_plan_parser_rejects_protected_listener_with_different_scheme(self):
        config = {"schema_version": 1, "samples": 1, "warmups": 0, "random_seed": 1,
                  "command_timeout_seconds": 1, "state_timeout_seconds": 1, "poll_seconds": 0.1,
                  "main_argv": ["/bin/sleep", "30"], "exec_argv": ["/bin/echo", "ok"],
                  "exec_stdout": "ok\n", "expected_cli_version": "openshell 0.1.2",
                  "expected_gateway_version": "0.1.2", "cli": None,
                  "protected_endpoints": ["https://localhost:18770"],
                  "targets": [{"name": "candidate", "endpoint": "http://127.0.0.1:18770"}]}
        with self.assertRaisesRegex(ValueError, "protected"):
            BENCH.validate_config(config)

    def test_protected_ports_cover_dns_aliases(self):
        config = json.loads((MODULE_PATH.parent / "benchmark-config.example.json").read_text())
        config["protected_ports"] = [18770, 18775]
        for host in ("[0:0:0:0:0:0:0:1]", "[::ffff:127.0.0.1]", "another-alias.example.com"):
            config["targets"][0]["endpoint"] = f"https://{host}:18770"
            with self.subTest(host=host), self.assertRaisesRegex(ValueError, "protected"):
                BENCH.validate_config(config)

    def test_exclusive_gateway_writer_confirmation_is_an_execution_gate(self):
        config = json.loads((MODULE_PATH.parent / "benchmark-config.example.json").read_text())
        self.assertTrue(any("exclusive_gateway_writers" in gate for gate in BENCH.validate_config(config)))
        config["exclusive_gateway_writers"] = True
        self.assertFalse(any("exclusive_gateway_writers" in gate for gate in BENCH.validate_config(config)))

    def test_local_gateway_lock_serializes_aliases_and_releases(self):
        with tempfile.TemporaryDirectory() as directory:
            config = {"writer_lock_directory": directory, "targets": [{"endpoint": "https://localhost:18780"}]}
            alias = {**config, "targets": [{"endpoint": "http://[0:0:0:0:0:0:0:1]:18780"}]}
            with BENCH.gateway_writer_locks(config):
                with self.assertRaisesRegex(ValueError, "writer lock"):
                    with BENCH.gateway_writer_locks(alias):
                        self.fail("a second harness acquired the same gateway")
            with BENCH.gateway_writer_locks(alias):
                pass


class FakeLifecycleRunner(BENCH.Runner):
    """Use in-memory gateway responses; no CLI or workload can be launched."""

    def __init__(self, replace_at):
        target = {"name": "native", "gateway": "owned-gateway", "endpoint": "https://localhost:18780",
                  "workspace": "default", "source": "appsandbox:offline", "policy": {"path": "/not-used"}}
        config = {"cli": {"path": "/not-used"}, "targets": [target], "main_argv": ["/bin/sleep", "30"],
                  "exec_argv": ["/bin/echo", "ok"], "exec_stdout": "ok\n", "state_timeout_seconds": 1}
        super().__init__(config, Path("/not-used"), {"run_id": "run-a", "cycles": []})
        self.row = None
        self.replace_at = replace_at
        self.events = []
        self.mutations = []
        self.creates = []

    def save(self):
        pass

    def replace(self):
        self.row = {**self.row, "id": "replacement", "labels": {BENCH.OWNER_LABEL: "another-run"}}

    def command(self, target, operation, argv):
        self.events.append(operation)
        stdout = ""
        if operation == "list":
            stdout = json.dumps({"sandboxes": [self.row] if self.row else [], "next_page_token": ""})
            if self.row and self.replace_at == "after-cleanup-list":
                self.replace()
        elif operation == "create":
            self.creates.append(list(argv))
            options = argv[:argv.index("--")]
            labels = dict(options[index + 1].split("=", 1)
                          for index, option in enumerate(options) if option == "--label")
            self.row = {**ready_record(), "name": argv[argv.index("--name") + 1], "labels": labels}
            stdout = json.dumps(self.row)
        elif operation == "get":
            stdout = json.dumps(self.row)
            if self.row["phase"] == "Stopped" and self.replace_at == "after-stopped-get":
                self.replace()
        elif operation.startswith("exec-"):
            stdout = self.config["exec_stdout"]
            if operation == "exec-before_stop" and self.replace_at == "after-exec":
                self.replace()
        elif operation in {"stop", "start", "delete"}:
            self.mutations.append((operation, self.row["id"]))
            if operation == "delete":
                self.row = None
            else:
                self.row["phase"] = "Stopped" if operation == "stop" else "Ready"
        else:
            raise AssertionError(f"unexpected fake operation: {operation}")
        return {"stdout": stdout, "elapsed_ms": 1.0}


class LifecycleOwnershipTests(unittest.TestCase):
    def setUp(self):
        forbidden = patch.object(BENCH.subprocess, "Popen", side_effect=AssertionError("real commands forbidden"))
        forbidden.start()
        self.addCleanup(forbidden.stop)

    def completed_create_name(self, run_id, target_name, round_index):
        runner = FakeLifecycleRunner(None)
        runner.record["run_id"] = run_id
        target = runner.config["targets"][0]
        target["name"] = target_name
        target["labels"] = {"benchmark-target": target_name}
        with patch.object(BENCH, "input_pin", return_value=None):
            runner.cycle(target, round_index, False)
        self.assertEqual(runner.record["cycles"][0]["status"], "passed")
        self.assertEqual(len(runner.creates), 1)
        argv = runner.creates[0]
        labels = [argv[index + 1] for index, option in enumerate(argv) if option == "--label"]
        self.assertIn(f"{BENCH.OWNER_LABEL}={run_id}", labels)
        self.assertIn(f"benchmark-target={target_name}", labels)
        name = argv[argv.index("--name") + 1]
        self.assertEqual(runner.record["cycles"][0]["name"], name)
        return name

    def test_create_names_fit_gateway_limit(self):
        for target_name, round_index in (("native", 0), ("vm", 119), ("native-stage", 119)):
            with self.subTest(target=target_name, round=round_index):
                name = self.completed_create_name("0123456789abcdef0123456789abcdef", target_name, round_index)
                self.assertLessEqual(len(name.encode("utf-8")), 19)
                self.assertRegex(name, r"^[a-z][a-z0-9-]*[a-z0-9]$")

    def test_create_names_use_full_run_target_and_round(self):
        first = ("0123456789ab00000000000000000000", "native", 0)
        inputs = (first, ("0123456789abffffffffffffffffffff", "native", 0),
                  (first[0], "vm", 0), (first[0], "native", 1))
        names = [self.completed_create_name(*item) for item in inputs]
        self.assertEqual(len(set(names)), len(inputs))
        self.assertEqual(self.completed_create_name(*first), names[0])

    def test_plan_examples_match_first_cycle_names(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "plan"
            argv = [str(MODULE_PATH), "plan", "--config", str(MODULE_PATH.parent / "benchmark-config.example.json"),
                    "--output", str(output)]
            with (patch.object(BENCH.sys, "argv", argv), patch("builtins.print"),
                  patch.object(BENCH.platform, "platform", return_value="test-host")):
                self.assertEqual(BENCH.main(), 0)
            record = json.loads((output / "run.json").read_text())
        for target_name, argv in record["example_create_argv"].items():
            with self.subTest(target=target_name):
                expected = self.completed_create_name(record["run_id"], target_name, 0)
                self.assertEqual(argv[argv.index("--name") + 1], expected)

    def test_existing_generated_name_blocks_create(self):
        name = self.completed_create_name("run-a", "native", 0)
        runner = FakeLifecycleRunner(None)
        runner.row = {**ready_record(), "name": name, "labels": {BENCH.OWNER_LABEL: "another-run"}}
        with self.assertRaisesRegex(ValueError, "generated sandbox name already exists"):
            runner.cycle(runner.config["targets"][0], 0, False)
        self.assertEqual(runner.events, ["list"])
        self.assertEqual(runner.creates, [])
        self.assertEqual(runner.mutations, [])
        self.assertEqual(runner.record["cycles"][0]["status"], "failed")

    def failed_cycle(self, replace_at):
        runner = FakeLifecycleRunner(replace_at)
        with patch.object(BENCH, "input_pin", return_value=None):
            with self.assertRaisesRegex(ValueError, "identity or ownership"):
                runner.cycle(runner.config["targets"][0], 0, False)
        self.assertEqual(runner.record["cycles"][0]["status"], "failed")
        return runner

    def test_observed_replacement_before_stop_is_not_mutated(self):
        runner = self.failed_cycle("after-exec")
        self.assertEqual(runner.mutations, [])
        self.assertNotIn("stop", runner.events)

    def test_observed_replacement_before_start_is_not_mutated(self):
        runner = self.failed_cycle("after-stopped-get")
        self.assertEqual(runner.mutations, [("stop", "object-a")])
        self.assertNotIn("start", runner.events)

    def test_cleanup_rechecks_identity_after_listing(self):
        runner = FakeLifecycleRunner("after-cleanup-list")
        runner.row = ready_record()
        with self.assertRaisesRegex(ValueError, "identity or ownership"):
            runner.remove_owned(runner.config["targets"][0], {"name": "owned-a", "object_id": "object-a"})
        self.assertEqual(runner.mutations, [])


class StatisticsTests(unittest.TestCase):
    def test_nearest_rank_p95_and_dispersion(self):
        result = BENCH.summarize(list(range(1, 21)))
        self.assertEqual(result, {"n": 20, "median_ms": 10.5, "p95_ms": 19,
                                  "min_ms": 1, "max_ms": 20, "mad_ms": 5.0})

    def test_empty_and_invalid_samples(self):
        self.assertEqual(BENCH.summarize([]), {"n": 0})
        for sample in (-1, float("nan"), float("inf")):
            with self.subTest(sample=sample), self.assertRaises(ValueError):
                BENCH.summarize([sample])

    def test_failed_cycles_and_warmups_cannot_improve_summary(self):
        cycles = [
            {"target": "native", "warmup": False, "status": "passed",
             "metrics": {key: 25.0 for key in BENCH.METRICS}},
            {"target": "native", "warmup": False, "status": "failed",
             "metrics": {key: 0.01 for key in BENCH.METRICS}},
            {"target": "native", "warmup": True, "status": "passed",
             "metrics": {key: 1000.0 for key in BENCH.METRICS}},
        ]
        result = BENCH.summaries(cycles, ["native", "vm"])
        for key in BENCH.METRICS:
            self.assertEqual(result["native"][key]["n"], 1)
            self.assertEqual(result["native"][key]["median_ms"], 25.0)
            self.assertEqual(result["vm"][key], {"n": 0})


if __name__ == "__main__":
    unittest.main()
