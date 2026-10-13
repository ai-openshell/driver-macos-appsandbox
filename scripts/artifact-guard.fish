# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Operator-side artifact checks for building and assembling a candidate. The
# root-run installer never sources this file; helper-admin.sh carries its own
# copies of these checks. Source checks never modify the input bundles.

function appsandbox_require_executable --argument-names executable
    if not test -f "$executable"; or test -L "$executable"; or not test -x "$executable"
        printf 'Missing regular executable: %s\n' "$executable" >&2
        return 1
    end
end

function appsandbox_require_bundle --argument-names bundle
    if not test -d "$bundle"; or test -L "$bundle"
        printf 'Missing regular bundle directory: %s\n' "$bundle" >&2
        return 1
    end
    set -l unsafe_member (/usr/bin/find "$bundle" ! -type d ! -type f -print -quit)
    or return 1
    if test (count $unsafe_member) -ne 0
        printf 'Bundle contains a symlink or special file: %s\n' "$bundle" >&2
        return 1
    end
    if not test -f "$bundle/Contents/Info.plist"
        printf 'Bundle has no regular Info.plist: %s\n' "$bundle" >&2
        return 1
    end
    for name in $argv[2..-1]
        appsandbox_require_executable "$bundle/Contents/MacOS/$name"
        or return 1
    end
end

function appsandbox_require_installation_artifacts --argument-names artifacts
    for name in appsandbox-helper appsandbox-supervisor appsandbox-preflight-control assurance-probe assurance-ls assurance-capabilities openshell-driver-appsandbox
        appsandbox_require_executable "$artifacts/$name"
        or return 1
    end
    appsandbox_require_bundle "$artifacts/AppSandboxRunner.app" runner helper AssuranceProbe AssuranceLS AssuranceCapabilities
    or return 1
    appsandbox_require_bundle "$artifacts/AssuranceHandler.app" AssuranceHandler
end

# This closed list is both the assembly format and the installation contract.
# Names are canonical relative paths: no leading ./, escapes, aliases or globs.
# It must equal appsandbox_artifact_files in helper-admin.sh.
function appsandbox_artifact_files
    printf '%s\n' \
        AppSandboxRunner.app/Contents/Info.plist \
        AppSandboxRunner.app/Contents/MacOS/AssuranceCapabilities \
        AppSandboxRunner.app/Contents/MacOS/AssuranceLS \
        AppSandboxRunner.app/Contents/MacOS/AssuranceProbe \
        AppSandboxRunner.app/Contents/MacOS/helper \
        AppSandboxRunner.app/Contents/MacOS/runner \
        AppSandboxRunner.app/Contents/_CodeSignature/CodeResources \
        AssuranceHandler.app/Contents/Info.plist \
        AssuranceHandler.app/Contents/MacOS/AssuranceHandler \
        AssuranceHandler.app/Contents/_CodeSignature/CodeResources \
        appsandbox-helper \
        appsandbox-preflight-control \
        appsandbox-supervisor \
        assurance-capabilities \
        assurance-ls \
        assurance-probe \
        openshell-driver-appsandbox
end

function appsandbox_verify_artifact_manifest --argument-names artifact_root expected_digest
    if not string match -rq '^[0-9a-f]{64}$' -- "$expected_digest"
        printf '%s\n' 'Expected artifact manifest digest must be lowercase SHA-256.' >&2
        return 1
    end
    set -l manifest "$artifact_root/artifacts-sha256.txt"
    if not test -d "$artifact_root"; or test -L "$artifact_root"; or not test -f "$manifest"; or test -L "$manifest"
        printf '%s\n' 'Artifact root or manifest has an invalid file type.' >&2
        return 1
    end
    set -l size (/usr/bin/stat -f '%z' "$manifest")
    or return 1
    if test "$size" -gt 4096
        printf '%s\n' 'Artifact manifest exceeds its fixed-format size limit.' >&2
        return 1
    end
    set -l files (appsandbox_artifact_files)
    set -l lines
    while read -l line
        set -a lines "$line"
        if test (count $lines) -gt (count $files)
            printf '%s\n' 'Artifact manifest has extra records.' >&2
            return 1
        end
    end <"$manifest"
    if test (count $lines) -ne (count $files)
        printf '%s\n' 'Artifact manifest is incomplete.' >&2
        return 1
    end
    # Hash the parsed snapshot as canonical bytes. This binds every subsequent
    # record check to the supplied digest even if the source manifest changes.
    set -l reconstructed (printf '%s\n' $lines | /usr/bin/shasum -a 256)
    or return 1
    if test (string sub -l 64 -- "$reconstructed") != "$expected_digest"
        printf '%s\n' 'Artifact manifest does not match the reviewed digest.' >&2
        return 1
    end
    set -l raw_digest (/usr/bin/shasum -a 256 "$manifest")
    or return 1
    if test (string sub -l 64 -- "$raw_digest") != "$expected_digest"
        printf '%s\n' 'Artifact manifest bytes are noncanonical or changed during reading.' >&2
        return 1
    end
    appsandbox_require_installation_artifacts "$artifact_root"
    or return 1
    set -l allowed "$manifest"
    for directory in AppSandboxRunner.app AppSandboxRunner.app/Contents \
        AppSandboxRunner.app/Contents/MacOS AppSandboxRunner.app/Contents/_CodeSignature \
        AssuranceHandler.app AssuranceHandler.app/Contents \
        AssuranceHandler.app/Contents/MacOS AssuranceHandler.app/Contents/_CodeSignature
        if not test -d "$artifact_root/$directory"; or test -L "$artifact_root/$directory"
            printf 'Missing regular artifact directory: %s\n' "$directory" >&2
            return 1
        end
        set -a allowed "$artifact_root/$directory"
    end
    for index in (/usr/bin/seq (count $files))
        if not string match -rq '^[0-9a-f]{64}  [A-Za-z0-9._/-]+$' -- "$lines[$index]"; or test (string sub -s 67 -- "$lines[$index]") != "$files[$index]"
            printf '%s\n' 'Artifact manifest has an unexpected, duplicate or noncanonical path.' >&2
            return 1
        end
        set -l path "$artifact_root/$files[$index]"
        if not test -f "$path"; or test -L "$path"
            printf 'Artifact is not a regular file: %s\n' "$files[$index]" >&2
            return 1
        end
        set -l actual (/usr/bin/shasum -a 256 "$path")
        or return 1
        if test (string sub -l 64 -- "$actual") != (string sub -l 64 -- "$lines[$index]")
            printf 'Artifact differs from the reviewed manifest: %s\n' "$files[$index]" >&2
            return 1
        end
        set -a allowed "$path"
    end
    # NUL-delimited enumeration preserves unexpected newline-containing names.
    # Every directory and file must belong to the closed format above.
    set -l present (/usr/bin/find "$artifact_root" -mindepth 1 -print0 | string split0)
    if test (count $present) -ne (count $allowed)
        printf '%s\n' 'Artifact tree has extra or missing members.' >&2
        return 1
    end
    for path in $present
        if not contains -- "$path" $allowed
            printf '%s\n' 'Artifact tree contains an unlisted member.' >&2
            return 1
        end
    end
end
