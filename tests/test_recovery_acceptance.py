# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""A recovery checkpoint must not adopt unrelated cleanup authority."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location(
    "recovery_acceptance", Path(__file__).resolve().parents[1] / "scripts/e2e-recovery.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class RecoveryCheckpointTests(unittest.TestCase):
    def test_checkpoint_is_bound_to_operator_release_and_test_namespace(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "source-manifest.json").write_text('{"version":"fixture"}')
            checkpoint = root / "checkpoint.json"
            value = {"operator_uid": 502, "bundle_manifest_sha256": MODULE.installed.sha256(
                root / "source-manifest.json"), "name": "r-012345abcdef", "uid": 62010,
                "mode": "reboot-prepare"}
            checkpoint.write_text(json.dumps(value))
            self.assertEqual(MODULE.load_checkpoint(checkpoint, root, 502), value)
            for key, invalid in [("operator_uid", 503), ("bundle_manifest_sha256", "0" * 64),
                                 ("name", "user-workload"), ("uid", 502), ("mode", "gateway")]:
                with self.subTest(key=key):
                    checkpoint.write_text(json.dumps(dict(value, **{key: invalid})))
                    with self.assertRaises(ValueError):
                        MODULE.load_checkpoint(checkpoint, root, 502)


if __name__ == "__main__":
    unittest.main()
