# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Exercise the shipped download resolver, including the CLI's symlink guard."""

from pathlib import Path
import subprocess
import tempfile
import unittest


class RealpathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory(prefix="appsandbox-realpath-")
        cls.executable = Path(cls.build.name) / "realpath"
        subprocess.run(
            ["/usr/bin/clang", "-O2", "-Wall", "-Wextra", "-Werror",
             str(Path(__file__).resolve().parents[1] / "src/realpath.c"),
             "-o", str(cls.executable)], check=True, capture_output=True,
        )

    @classmethod
    def tearDownClass(cls):
        cls.build.cleanup()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="appsandbox-paths-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.file = self.root / "file with 'quotes' and $characters"
        self.file.write_text("content")

    def resolve(self, *args):
        return subprocess.run([str(self.executable), *map(str, args)],
                              cwd=self.root, capture_output=True, text=True, timeout=5)

    def test_cli_probe_and_relative_paths(self):
        result = self.resolve("-e", "--", self.file.name)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, str(self.file) + "\n")
        self.assertEqual(self.resolve(".").stdout, str(self.root) + "\n")

    def test_resolves_symlinks_and_parent_components(self):
        (self.root / "link").symlink_to(self.file)
        (self.root / "directory").mkdir()
        result = self.resolve("-e", "--", "directory/../link")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, str(self.file) + "\n")

    def test_external_symlink_stays_visible_to_the_cli_guard(self):
        (self.root / "outside").symlink_to("/etc")
        result = self.resolve("-e", "--", "outside")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, str(Path("/etc").resolve()) + "\n")

    def test_missing_targets_and_symlink_loops_fail(self):
        (self.root / "dangling").symlink_to("absent")
        (self.root / "loop").symlink_to("loop")
        for path in ["absent", "absent/child", "dangling", "loop"]:
            with self.subTest(path=path):
                result = self.resolve("-e", "--", path)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")

    def test_option_separator_and_quiet_errors(self):
        (self.root / "-e").touch()
        self.assertEqual(self.resolve("-e", "--", "-e").stdout,
                         str(self.root / "-e") + "\n")
        result = self.resolve("-q", "--", "absent")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, "")
        self.assertEqual(self.resolve("-m", "absent").returncode, 2)
        self.assertEqual(self.resolve("-e", "--").returncode, 2)

    def test_multiple_paths_preserve_failure_status(self):
        result = self.resolve("-e", "--", "absent", self.file)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, str(self.file) + "\n")


if __name__ == "__main__":
    unittest.main()
