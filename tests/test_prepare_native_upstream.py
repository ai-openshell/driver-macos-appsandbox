# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Patch preparation must work inside a parent Git checkout."""

import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class NativePreparationTests(unittest.TestCase):
    def test_nested_checkout_applies_patches_and_preserves_pristine_source(self):
        source = Path(__file__).resolve().parents[1] / "scripts/prepare-native-upstream.py"
        spec = importlib.util.spec_from_file_location("prepare_native", source)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory(prefix="native-patches-") as temporary:
            parent = Path(temporary)
            subprocess.run(["git", "init", "-q", str(parent)], check=True)
            root = parent / "driver"
            base = root / ".upstream/OpenShell"
            base.mkdir(parents=True)
            (base / "example.txt").write_text("before\n")
            patches = root / "patches/OpenShell"
            patches.mkdir(parents=True)
            (patches / "0001.patch").write_text(
                "diff --git a/example.txt b/example.txt\n"
                "--- a/example.txt\n+++ b/example.txt\n"
                "@@ -1 +1 @@\n-before\n+after\n"
            )
            script = root / "scripts/prepare-native-upstream.py"
            script.parent.mkdir()
            script.write_text(source.read_text().replace(
                module.BASE_DIGEST, module.digest(module.inventory(base))
            ))
            for _ in range(2):
                subprocess.run([sys.executable, str(script)], check=True, capture_output=True)
                self.assertEqual((root / ".upstream/OpenShell-native/example.txt").read_text(), "after\n")
                self.assertEqual((base / "example.txt").read_text(), "before\n")


if __name__ == "__main__":
    unittest.main()
