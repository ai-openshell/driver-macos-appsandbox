# SPDX-License-Identifier: Apache-2.0

"""The OpenShell pin, its digests and the patch set must agree everywhere.

patches/OpenShell/patchset.json is the reviewed record. The pin is also
written in UPSTREAM_REVISION, the two preparation scripts and both workflows,
and the patch files can change without the record. Each test names the file to
fix when they drift apart.
"""

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
PATCHES = ROOT / "patches/OpenShell"


def load_preparation():
    source = ROOT / "scripts/prepare-native-upstream.py"
    spec = importlib.util.spec_from_file_location("prepare_native", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PatchsetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.patchset = json.loads((PATCHES / "patchset.json").read_text())
        cls.prepare = load_preparation()

    def test_every_patch_file_is_recorded_with_its_digest(self):
        recorded = [(patch["file"], patch["sha256"]) for patch in self.patchset["patches"]]
        actual = [
            (path.name, hashlib.sha256(path.read_bytes()).hexdigest())
            for path in sorted(PATCHES.glob("*.patch"))
        ]
        self.assertEqual(recorded, actual, "update patches/OpenShell/patchset.json")

    def test_every_patch_states_why_it_exists_and_when_it_goes(self):
        pull_request = re.compile(r"https://github\.com/ai-openshell/openshell/pull/[0-9]+")
        for patch in self.patchset["patches"]:
            for field in ("purpose", "remove_when"):
                self.assertTrue(patch.get(field), f"{patch['file']} lacks {field}")
            # An empty list is a statement too: nothing upstream carries the
            # change yet, so only the removal condition ends the patch.
            self.assertIsInstance(patch.get("upstream"), list, patch["file"])
            for url in patch["upstream"]:
                self.assertIsNotNone(pull_request.fullmatch(url), f"{patch['file']}: {url}")

    def test_pin_matches_the_revision_file_and_both_preparation_scripts(self):
        revision = (ROOT / "UPSTREAM_REVISION").read_text().strip()
        self.assertEqual(self.patchset["base_commit"], revision, "UPSTREAM_REVISION")
        shell = re.search(
            r"^expected_source_sha256=([0-9a-f]{64})$",
            (ROOT / "scripts/prepare-upstream.sh").read_text(),
            re.M,
        )
        self.assertIsNotNone(shell, "scripts/prepare-upstream.sh")
        self.assertEqual(
            {shell[1], self.prepare.BASE_DIGEST},
            {self.patchset["base_snapshot_sha256"]},
            "the pristine snapshot digest differs between the scripts and the record",
        )

    def test_workflows_use_the_recorded_compatibility_commit(self):
        for name in ("ci.yml", "release.yml"):
            text = (ROOT / ".github/workflows" / name).read_text()
            commits = set(re.findall(r"OPENSHELL_COMPATIBILITY_COMMIT: ([0-9a-f]{40})\b", text))
            self.assertEqual(commits, {self.patchset["compatibility_commit"]}, name)

    def test_prepared_tree_is_the_recorded_snapshot(self):
        native = ROOT / ".upstream/OpenShell-native"
        if not native.is_dir():
            self.skipTest("no prepared tree; run scripts/prepare-upstream.sh")
        # The release requires the compatibility commit to hold exactly this
        # tree, so a patch change that alters it needs a new commit there too.
        self.assertEqual(
            self.prepare.digest(self.prepare.inventory(native)),
            self.patchset["native_snapshot_sha256"],
            "the prepared tree differs from the record: remove a stale "
            ".upstream/OpenShell-native and prepare again, or record the new "
            "digest when the patches changed the source on purpose",
        )


if __name__ == "__main__":
    unittest.main()
