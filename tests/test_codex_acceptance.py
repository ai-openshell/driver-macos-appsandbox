# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Ensure coding-agent evidence cannot pass on completion text alone."""

import importlib.util
import json
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location(
    "codex_acceptance", Path(__file__).resolve().parents[1] / "scripts/e2e-codex.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class CodexEvidenceTests(unittest.TestCase):
    def test_completion_without_successful_tool_is_not_execution_evidence(self):
        events = [
            {"type": "item.completed", "item": {"type": "agent_message", "text": "ALPHA6_AGENT_OK"}},
            {"type": "item.started", "item": {"type": "command_execution", "exit_code": 0}},
            {"type": "item.completed", "item": {"type": "command_execution", "exit_code": 1}},
        ]
        self.assertEqual(MODULE.completed_commands("\n".join(map(json.dumps, events))), [])

    def test_successful_command_event_is_execution_evidence(self):
        output = "diagnostic\n" + json.dumps({"type": "item.completed", "item": {
            "type": "command_execution", "command": "python3 -m unittest", "exit_code": 0}})
        self.assertEqual(MODULE.completed_commands(output), ["python3 -m unittest"])


if __name__ == "__main__":
    unittest.main()
