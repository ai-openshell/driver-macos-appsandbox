#!/usr/bin/env fish

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Assembly signs copied artifacts but never executes them. All input paths are
# explicit so the coordinator can bind a candidate to its recorded build inputs.
source (status dirname)/artifact-guard.fish
or exit 1
argparse h/help 'runtime-dir=' 'native-dir=' 'assurance-dir=' 'output-dir=' 'signing-identity=' -- $argv
or exit 2
if set -q _flag_help
    printf '%s\n' \
        'Usage: assemble-installation.fish --runtime-dir PATH --native-dir PATH --assurance-dir PATH --output-dir NEW_ABSOLUTE_PATH [--signing-identity ID]' \
        'Inputs: Rust programs, raw runner/control, and signed assurance outputs. No program is executed.'
    exit 0
end
if not set -q _flag_runtime_dir; or not set -q _flag_native_dir; or not set -q _flag_assurance_dir; or not set -q _flag_output_dir; or test (count $argv) -ne 0
    printf '%s\n' 'Provide all four input/output directories.' >&2
    exit 2
end
if not string match -q '/*' -- "$_flag_output_dir"; or test -e "$_flag_output_dir"; or test -L "$_flag_output_dir"
    printf '%s\n' 'Output must be a new absolute directory.' >&2
    exit 2
end
set -l root (path resolve (status dirname)/..)
set -l runtime (path resolve "$_flag_runtime_dir")
set -l native (path resolve "$_flag_native_dir")
set -l assurance (path resolve "$_flag_assurance_dir")
set -l output (path resolve "$_flag_output_dir")
set -l identity '-'
if set -q _flag_signing_identity
    set identity "$_flag_signing_identity"
end
for name in appsandbox-helper appsandbox-supervisor openshell-driver-appsandbox
    appsandbox_require_executable "$runtime/$name"
    or exit 1
end
for name in runner appsandbox-preflight-control
    appsandbox_require_executable "$native/$name"
    or exit 1
end
for name in assurance-probe assurance-ls assurance-capabilities AssuranceProbe AssuranceLS AssuranceCapabilities
    appsandbox_require_executable "$assurance/$name"
    or exit 1
    /usr/bin/codesign --verify --strict "$assurance/$name"
    or exit 1
end
appsandbox_require_bundle "$assurance/AssuranceHandler.app" AssuranceHandler
or exit 1
/usr/bin/codesign --verify --deep --strict "$assurance/AssuranceHandler.app"
or exit 1

# mkdir without -p reserves the fresh candidate root and fails if another
# assembler won the same destination after the checks above.
/bin/mkdir "$output"
or exit 1
set -l bundle "$output/AppSandboxRunner.app"
/bin/mkdir -p "$bundle/Contents/MacOS"
or exit 1
for name in appsandbox-helper appsandbox-supervisor openshell-driver-appsandbox
    /bin/cp "$runtime/$name" "$output/$name"
    or exit 1
end
/bin/cp "$native/appsandbox-preflight-control" "$output/appsandbox-preflight-control"
or exit 1
/bin/cp "$native/runner" "$bundle/Contents/MacOS/runner"
or exit 1
/bin/cp "$native/runner" "$bundle/Contents/MacOS/helper"
or exit 1
/bin/cp "$root/RunnerInfo.plist" "$bundle/Contents/Info.plist"
or exit 1
for name in assurance-probe assurance-ls assurance-capabilities
    /bin/cp "$assurance/$name" "$output/$name"
    or exit 1
end
for name in AssuranceProbe AssuranceLS AssuranceCapabilities
    /bin/cp "$assurance/$name" "$bundle/Contents/MacOS/$name"
    or exit 1
end
/usr/bin/ditto --noacl --norsrc --noextattr "$assurance/AssuranceHandler.app" "$output/AssuranceHandler.app"
or exit 1

/usr/bin/codesign --force --sign "$identity" --timestamp=none \
    --identifier com.nvidia.openshell.appsandbox.runner.helper \
    --entitlements "$root/helper-entitlements.plist" "$bundle/Contents/MacOS/helper"
or exit 1
for name in AssuranceProbe AssuranceLS AssuranceCapabilities
    /usr/bin/codesign --force --sign "$identity" --timestamp=none --identifier "$name" \
        --entitlements "$root/helper-entitlements.plist" "$bundle/Contents/MacOS/$name"
    or exit 1
end
# The outer signature seals the complete bundle. No member changes afterward.
/usr/bin/codesign --force --sign "$identity" --timestamp=none \
    --entitlements "$root/strict-runner-entitlements.plist" "$bundle"
or exit 1
/usr/bin/codesign --force --sign "$identity" --timestamp=none \
    --identifier com.nvidia.openshell.appsandbox.preflight-control "$output/appsandbox-preflight-control"
or exit 1
for name in assurance-probe assurance-ls assurance-capabilities appsandbox-preflight-control
    /usr/bin/codesign --verify --strict "$output/$name"
    or exit 1
end
for name in AppSandboxRunner.app AssuranceHandler.app
    /usr/bin/codesign --verify --deep --strict "$output/$name"
    or exit 1
end
# Include bundle resources as well as executables so review and installation
# compare the same complete candidate. The output file does not hash itself.
pushd "$output"
or exit 1
set -l members (appsandbox_artifact_files)
/usr/bin/shasum -a 256 $members > artifacts-sha256.txt
or exit 1
set -l manifest_digest (/usr/bin/shasum -a 256 artifacts-sha256.txt | string sub -l 64)
or exit 1
popd
or exit 1
appsandbox_verify_artifact_manifest "$output" "$manifest_digest"
or exit 1
printf 'Complete installation candidate: %s\n' "$output"
printf 'Review and pin this manifest SHA-256 before installation: %s\n' "$manifest_digest"
