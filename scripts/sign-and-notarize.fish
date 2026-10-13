#!/usr/bin/env fish

# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Re-sign a complete installation candidate for distribution: Developer ID,
# hardened runtime and secure timestamp, with the same identifiers and
# entitlements that assembly uses. Then notarize it and rewrite the manifest.
function usage
    printf '%s\n' \
        'Usage: sign-and-notarize.fish --artifacts-dir PATH --output-dir NEW_ABSOLUTE_PATH' \
        '                              --signing-identity DEVELOPER_ID_APPLICATION' \
        '                              --notary-key AUTHKEY_P8 --notary-key-id ID --notary-issuer ID' \
        'Copies the candidate, signs the copy, and submits it with notarytool --wait.'
end

argparse h/help 'artifacts-dir=' 'output-dir=' 'signing-identity=' 'notary-key=' 'notary-key-id=' 'notary-issuer=' -- $argv
or exit 2
if set -q _flag_help
    usage
    exit 0
end
if not set -q _flag_artifacts_dir _flag_output_dir _flag_signing_identity _flag_notary_key _flag_notary_key_id _flag_notary_issuer; or test (count $argv) -ne 0
    usage >&2
    exit 2
end
if test "$_flag_signing_identity" = -
    printf '%s\n' 'Notarization requires a Developer ID Application identity, not ad hoc signing.' >&2
    exit 2
end
if not string match -q '/*' -- "$_flag_output_dir"; or test -e "$_flag_output_dir"; or test -L "$_flag_output_dir"
    printf '%s\n' 'Output must be a new absolute directory.' >&2
    exit 2
end
set -l root (path resolve (status dirname)/..)
source "$root/scripts/artifact-guard.fish"
or exit 1
set -l input (path resolve "$_flag_artifacts_dir")
set -l output (path resolve "$_flag_output_dir")
set -l identity "$_flag_signing_identity"
set -l notary_auth --key "$_flag_notary_key" --key-id "$_flag_notary_key_id" --issuer "$_flag_notary_issuer"

# Accept only a complete, self-consistent candidate from build-runner.fish.
set -l input_digest (/usr/bin/shasum -a 256 "$input/artifacts-sha256.txt" | string sub -l 64)
or exit 1
appsandbox_verify_artifact_manifest "$input" "$input_digest"
or exit 1
/usr/bin/ditto --noacl --norsrc --noextattr "$input" "$output"
or exit 1
/bin/rm "$output/artifacts-sha256.txt"
or exit 1

function developer_id_sign --argument-names identity
    /usr/bin/codesign --force --sign "$identity" --timestamp --options runtime $argv[2..-1]
end

# Sign inside-out: nested bundle programs before the bundle that seals them.
set -l bundle "$output/AppSandboxRunner.app"
developer_id_sign "$identity" --identifier com.nvidia.openshell.appsandbox.runner.helper \
    --entitlements "$root/helper-entitlements.plist" "$bundle/Contents/MacOS/helper"
or exit 1
for name in AssuranceProbe AssuranceLS AssuranceCapabilities
    developer_id_sign "$identity" --identifier "$name" \
        --entitlements "$root/helper-entitlements.plist" "$bundle/Contents/MacOS/$name"
    or exit 1
end
developer_id_sign "$identity" --entitlements "$root/strict-runner-entitlements.plist" "$bundle"
or exit 1
developer_id_sign "$identity" "$output/AssuranceHandler.app"
or exit 1
developer_id_sign "$identity" --identifier com.nvidia.openshell.appsandbox.preflight-control \
    "$output/appsandbox-preflight-control"
or exit 1
for name in appsandbox-helper appsandbox-supervisor openshell-driver-appsandbox assurance-probe assurance-ls assurance-capabilities
    developer_id_sign "$identity" "$output/$name"
    or exit 1
end
for name in appsandbox-helper appsandbox-supervisor openshell-driver-appsandbox appsandbox-preflight-control assurance-probe assurance-ls assurance-capabilities
    /usr/bin/codesign --verify --strict "$output/$name"
    or exit 1
end
for name in AppSandboxRunner.app AssuranceHandler.app
    /usr/bin/codesign --verify --deep --strict "$output/$name"
    or exit 1
end

# Signing changed every program, so the manifest is regenerated exactly as
# assemble-installation.fish writes it.
pushd "$output"
or exit 1
/usr/bin/shasum -a 256 (appsandbox_artifact_files) >artifacts-sha256.txt
or exit 1
set -l manifest_digest (/usr/bin/shasum -a 256 artifacts-sha256.txt | string sub -l 64)
or exit 1
popd
or exit 1
appsandbox_verify_artifact_manifest "$output" "$manifest_digest"
or exit 1

set -g appsandbox_notary_stage (/usr/bin/mktemp -d /private/tmp/appsandbox-notary.XXXXXX)
or exit 1
function remove_appsandbox_notary_stage --on-event fish_exit
    /bin/rm -rf -- "$appsandbox_notary_stage"
end
set -l submission "$appsandbox_notary_stage/submission.zip"
set -l result "$appsandbox_notary_stage/result.json"
/usr/bin/ditto -c -k --keepParent "$output" "$submission"
or exit 1
/usr/bin/xcrun notarytool submit "$submission" $notary_auth --wait --output-format json >"$result"
set -l submit_status $status
set -l notary_id (/usr/bin/plutil -extract id raw -o - "$result" 2>/dev/null)
set -l notary_status (/usr/bin/plutil -extract status raw -o - "$result" 2>/dev/null)
if test $submit_status -ne 0; or test "$notary_status" != Accepted
    printf 'Notarization failed: id=%s status=%s\n' "$notary_id" "$notary_status" >&2
    if test -n "$notary_id"
        /usr/bin/xcrun notarytool log "$notary_id" $notary_auth >&2
    end
    exit 1
end
# No stapling: a ticket cannot be stapled to a bare Mach-O, and stapling a
# bundle adds Contents/CodeResources, which the closed artifact list rejects.
# Gatekeeper fetches the ticket online instead.
printf 'Notarized installation candidate: %s (submission %s)\n' "$output" "$notary_id"
printf 'Review and pin this manifest SHA-256 before installation: %s\n' "$manifest_digest"
