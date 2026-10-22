# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Live kernel checks of disposable signed App Sandbox profiles, without root."""

import errno
import fcntl
import json
import os
from pathlib import Path
import plistlib
import pty
import select
import shutil
import subprocess
import sys
import tempfile
import termios
import unittest
import uuid


@unittest.skipUnless(sys.platform == "darwin", "requires macOS App Sandbox")
class NativeFeaturesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(__file__).resolve().parents[1]
        cls.build = tempfile.TemporaryDirectory(prefix="appsandbox-native-features-", dir="/private/tmp")
        cls.binary = Path(cls.build.name) / "probe"
        subprocess.run(["/usr/bin/clang", "-O2", "-Wall", "-Wextra", "-Werror",
                        str(cls.root / "tests/native_features_probe.c"), "-o", str(cls.binary)],
                       check=True, capture_output=True)
        cls.constants = json.loads(subprocess.check_output([str(cls.binary), "constants"]))

    @classmethod
    def tearDownClass(cls):
        cls.build.cleanup()

    def bundle(self, *, legacy=False):
        temporary = tempfile.TemporaryDirectory(prefix="profile-", dir=self.build.name)
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        app = base / "Probe.app"
        binary = app / "Contents/MacOS/probe"
        binary.parent.mkdir(parents=True)
        shutil.copy(self.binary, binary)
        identifier = "com.nvidia.openshell.appsandbox.parityprobe." + uuid.uuid4().hex
        (app / "Contents/Info.plist").write_bytes(plistlib.dumps({
            "CFBundleIdentifier": identifier, "CFBundleExecutable": "probe",
            "CFBundlePackageType": "APPL", "CFBundleVersion": "1",
        }))
        data = base / "data"
        data.mkdir()
        entitlements = plistlib.loads((self.root / "strict-runner-entitlements.plist").read_bytes())
        forms = entitlements["com.apple.security.temporary-exception.sbpl"]
        if legacy:
            forms[:] = [form for form in forms
                        if "qtn-exec-no-quarantine" not in form and "file-ioctl" not in form]
        # A disposable operator-UID probe has no dedicated account container
        # under /private. Grant only this private fixture directory to model it.
        forms.append("(allow file-read* file-write* process-exec (subpath " + json.dumps(str(data)) + "))")
        signature = base / "entitlements.plist"
        signature.write_bytes(plistlib.dumps(entitlements))
        subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none",
                        "--entitlements", str(signature), str(app)], check=True, capture_output=True)
        return binary, data

    def terminal(self, binary):
        master, slave = pty.openpty()

        def controlling_terminal():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        process = subprocess.Popen([str(binary), "terminal"], stdin=slave, stdout=slave,
                                   stderr=slave, preexec_fn=controlling_terminal)
        os.close(slave)
        output = b""
        try:
            while select.select([master], [], [], 10)[0]:
                try:
                    block = os.read(master, 8192)
                except OSError as error:
                    if error.errno == errno.EIO:
                        break
                    raise
                if not block:
                    break
                output += block
            self.assertEqual(process.wait(timeout=10), 0, output)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)
            os.close(master)
        return json.loads(output)

    def test_new_files_execute_while_the_legacy_control_is_quarantined(self):
        for legacy in [True, False]:
            binary, data = self.bundle(legacy=legacy)
            result = subprocess.run([str(binary), "files", str(data)],
                                    check=True, capture_output=True, text=True, timeout=30)
            observed = json.loads(result.stdout)
            with self.subTest(legacy=legacy):
                self.assertEqual(observed["copied_exit"], 126 if legacy else 0)
                self.assertEqual(observed["script_exit"], 126 if legacy else 0)
                self.assertGreater(observed["quarantine_bytes"], 0) if legacy else self.assertEqual(observed["quarantine_bytes"], -1)

    def test_raw_terminal_and_job_control_preserve_input_injection_denial(self):
        for legacy in [True, False]:
            binary, _ = self.bundle(legacy=legacy)
            observed = self.terminal(binary)
            with self.subTest(legacy=legacy):
                self.assertEqual(observed["get_errno"], 0)
                for key in ["set_errno", "restore_errno", "line_errno", "foreground_errno"]:
                    self.assertEqual(observed[key], errno.EPERM if legacy else 0, key)
                self.assertIn(observed["injection_errno"], [errno.EPERM, errno.EACCES])

    def test_pinned_ioctl_numbers_match_the_host_headers(self):
        entitlements = plistlib.loads((self.root / "strict-runner-entitlements.plist").read_bytes())
        forms = entitlements["com.apple.security.temporary-exception.sbpl"]
        allowed = next(form for form in forms if form.startswith("(allow file-ioctl"))
        for name, value in self.constants.items():
            if name != "TIOCSTI":
                self.assertIn(f"(ioctl-command {value})", allowed, name)
        self.assertNotIn(f"(ioctl-command {self.constants['TIOCSTI']})", allowed)
        self.assertIn(f"(deny file-ioctl (ioctl-command {self.constants['TIOCSTI']}))", forms)


if __name__ == "__main__":
    unittest.main()
