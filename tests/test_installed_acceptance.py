# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Failure-path checks for the installed acceptance harness, without a helper."""

import importlib.util
import json
from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "installed_acceptance", Path(__file__).resolve().parents[1] / "scripts/accept-installed-release.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class InstalledAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="appsandbox-acceptance-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def test_checksums_reject_tampering_traversal_and_symlinks(self):
        member = self.root / "tool"
        member.write_bytes(b"verified fixture")
        manifest = self.root / "checksums"
        manifest.write_text(f"{MODULE.sha256(member)}  tool\n")
        self.assertEqual(MODULE.verify_inventory(self.root, manifest), 1)
        member.write_bytes(b"tampered fixture")
        with self.assertRaises(ValueError):
            MODULE.verify_inventory(self.root, manifest)
        for relative in ["../tool", "/tool", "tool/../tool", "tool\ninvalid"]:
            manifest.write_text(f"{'0' * 64}  {relative}\n")
            with self.subTest(relative=relative), self.assertRaises(ValueError):
                MODULE.verify_inventory(self.root, manifest)
        (self.root / "alias").symlink_to(member)
        manifest.write_text(f"{MODULE.sha256(member)}  alias\n")
        with self.assertRaises(ValueError):
            MODULE.verify_inventory(self.root, manifest)

    def test_account_cleanup_waits_for_account_and_process_absence(self):
        acceptance = MODULE.Acceptance(self.root, self.root)
        acceptance.created = {"owned-test": 62001}
        with patch.object(acceptance, "openshell") as cli, \
                patch.object(acceptance, "names", side_effect=[{"existing", "owned-test"}, {"existing"}]), \
                patch.object(MODULE, "read_accounts", return_value={62000}), \
                patch.object(MODULE, "read_process_uids", return_value={501}), \
                patch.object(MODULE.time, "sleep"):
            acceptance.cleanup()
        cli.assert_called_once_with("delete", "sandbox", "delete", "owned-test", missing_ok=True)
        self.assertEqual(acceptance.created, {})

    def test_cleanup_rejects_a_process_left_after_account_removal(self):
        acceptance = MODULE.Acceptance(self.root, self.root)
        acceptance.created = {"owned-test": 62001}
        with patch.object(acceptance, "openshell"), \
                patch.object(acceptance, "names", return_value={"existing"}), \
                patch.object(MODULE, "read_accounts", return_value=set()), \
                patch.object(MODULE, "read_process_uids", return_value={62001}), \
                patch.object(MODULE.time, "monotonic", side_effect=[0, 61]):
            with self.assertRaisesRegex(RuntimeError, "Cleanup incomplete"):
                acceptance.cleanup()
        self.assertIn("owned-test", acceptance.created)

    def test_failed_command_leaves_a_reviewable_receipt(self):
        acceptance = MODULE.Acceptance(self.root, self.root)
        with self.assertRaisesRegex(RuntimeError, "fixture failed"):
            acceptance.run("fixture", ["/bin/sh", "-c", "printf failed >&2; exit 7"])
        receipt = json.loads((self.root / "receipt.json").read_text())
        self.assertEqual(receipt["checks"][0]["exit"], 7)
        self.assertEqual((self.root / "01-fixture.err").read_text(), "failed")

    def test_credentials_never_reach_output_or_nested_receipt(self):
        secret = "fixture-upstream-secret-123"
        acceptance = MODULE.Acceptance(self.root, self.root, secret_values=[secret, "fixture-upstream"])
        output = acceptance.run("credential", [sys.executable, "-c",
            "import os,sys; print(os.environ['ACCEPTANCE_SECRET']); "
            "print(os.environ['ACCEPTANCE_SECRET'], file=sys.stderr)"],
            env={"ACCEPTANCE_SECRET": secret})
        self.assertEqual(output.strip(), secret, "caller can compare a credential without logging it")
        acceptance.receipt["nested"] = [{"error": secret + " rejected"}]
        acceptance.save()
        for path in self.root.iterdir():
            self.assertNotIn(secret, path.read_text(), str(path))
        receipt = json.loads((self.root / "receipt.json").read_text())
        self.assertEqual(receipt["nested"], [{"error": "[REDACTED] rejected"}])
        self.assertEqual((self.root / "01-credential.out").read_text(), "[REDACTED]\n")

    def test_expected_rejection_cannot_pass_on_success(self):
        acceptance = MODULE.Acceptance(self.root, self.root)
        with self.assertRaisesRegex(RuntimeError, "unexpectedly succeeded"):
            acceptance.run("revocation", ["/usr/bin/true"], expected_failure=True)
        self.assertNotIn("expected_failure", acceptance.receipt["checks"][0])
        acceptance.run("revocation", ["/usr/bin/false"], expected_failure=True)
        self.assertTrue(acceptance.receipt["checks"][1]["expected_failure"])

    def test_parent_recovers_resources_if_parity_is_killed(self):
        acceptance = MODULE.Acceptance(self.root, self.root)
        (self.root / "parity-resources.json").write_text(json.dumps({
            "prefix": "p-1234abcd", "sandboxes": ["p-1234abcd-main"],
            "uids": {"p-1234abcd-main": 62003}, "templates": ["p-1234abcd-cpu"],
            "cleanup_complete": False,
        }))
        with patch.object(acceptance, "run", side_effect=RuntimeError("timeout")):
            with self.assertRaisesRegex(RuntimeError, "timeout"):
                acceptance.parity(["fixture"], "p-1234abcd")
        self.assertEqual(acceptance.created, {"p-1234abcd-main": 62003})
        self.assertEqual(acceptance.templates, {"p-1234abcd-cpu"})


if __name__ == "__main__":
    unittest.main()
