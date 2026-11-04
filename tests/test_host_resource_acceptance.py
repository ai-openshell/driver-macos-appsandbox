# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Temporary attachment gates must preserve TLS and production configuration."""

import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("host_resources", ROOT / "scripts/e2e-host-resources.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class HostResourceProfileTests(unittest.TestCase):
    def test_only_attachment_gates_change(self):
        original = (ROOT / "deploy/gateway.toml.example").read_text()
        selected = MODULE.enable_test_gates(original)
        self.assertEqual(selected, original.replace("allow_driver_config = false", "allow_driver_config = true")
            .replace("[openshell.drivers.appsandbox.resource_admission]\nenabled = true",
                     "[openshell.drivers.appsandbox.resource_admission]\nenabled = false"))
        self.assertIn("[openshell.gateway.mtls_auth]\nenabled = true", selected)
        self.assertEqual((ROOT / "deploy/gateway.toml.example").read_text(), original)

    def test_unexpected_existing_gates_are_refused(self):
        original = (ROOT / "deploy/gateway.toml.example").read_text()
        for text in [original.replace("allow_driver_config = false", "allow_driver_config = true"),
                     original.replace("[openshell.drivers.appsandbox.resource_admission]\nenabled = true",
                                      "[openshell.drivers.appsandbox.resource_admission]\nenabled = false")]:
            with self.assertRaises(ValueError):
                MODULE.enable_test_gates(text)


if __name__ == "__main__":
    unittest.main()
