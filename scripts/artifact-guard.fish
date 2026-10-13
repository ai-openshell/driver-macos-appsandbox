# Shared artifact checks and mode normalization for protected installation
# copies. Input bundles may be operator-owned; source checks never modify them.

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

# Dedicated accounts read and execute these bundles after the helper drops
# root. Apply only beneath a private parent owned by the caller, after copying
# and ownership changes; that parent keeps unchecked bytes inaccessible.
function appsandbox_public_bundle_modes --argument-names action bundle
    if test (count $argv) -ne 2; or not contains -- "$action" check apply
        printf '%s\n' 'Bundle mode operation must be check or apply with one bundle path.' >&2
        return 1
    end
    set -l name (path basename "$bundle")
    if not contains -- "$name" AppSandboxRunner.app AssuranceHandler.app
        printf '%s\n' 'Bundle mode operation requires a fixed installation bundle.' >&2
        return 1
    end
    set -l owner (/usr/bin/id -u)
    or return 1
    if test "$action" = apply
        set -l parent (path dirname "$bundle")
        if not test -d "$parent"; or test -L "$parent"; or test (/usr/bin/stat -f '%u:%Lp' "$parent") != "$owner:700"
            printf '%s\n' 'Bundle mode changes require a private parent owned by the caller.' >&2
            return 1
        end
    end

    set -l directories "$bundle" "$bundle/Contents" "$bundle/Contents/MacOS" "$bundle/Contents/_CodeSignature"
    set -l files
    set -l modes
    for file in (appsandbox_artifact_files)
        if string match -q "$name/*" -- "$file"
            set -a files "$bundle/"(string sub -s (math (string length -- "$name") + 2) -- "$file")
            if string match -q "$name/Contents/MacOS/*" -- "$file"
                set -a modes 755
            else
                set -a modes 644
            end
        end
    end
    # Check the complete closed tree before chmod: a link or extra member must
    # not let mode changes reach anything outside the public artifact set.
    for directory in $directories
        if not test -d "$directory"; or test -L "$directory"
            printf 'Invalid public bundle directory: %s\n' "$directory" >&2
            return 1
        end
    end
    for file in $files
        if not test -f "$file"; or test -L "$file"; or test (/usr/bin/stat -f '%l' "$file") != 1
            printf 'Public bundle file must be regular and have one link: %s\n' "$file" >&2
            return 1
        end
    end
    set -l allowed $directories $files
    set -l present (/usr/bin/find "$bundle" -print0 | string split0)
    if test (count $present) -ne (count $allowed)
        printf '%s\n' 'Public bundle has extra or missing members.' >&2
        return 1
    end
    for member in $present
        if not contains -- "$member" $allowed
            printf '%s\n' 'Public bundle has an unlisted member.' >&2
            return 1
        end
        if test "$action" = apply; and test (/usr/bin/stat -f '%u' "$member") != "$owner"
            printf '%s\n' 'Bundle mode changes require every member to be owned by the caller.' >&2
            return 1
        end
    end
    if test "$action" = apply
        /bin/chmod 0755 $directories
        or return 1
        for index in (/usr/bin/seq (count $files))
            /bin/chmod "$modes[$index]" "$files[$index]"
            or return 1
        end
    end
    for directory in $directories
        if test (/usr/bin/stat -f '%Lp' "$directory") != 755
            printf 'Public bundle directory must have mode 0755: %s\n' "$directory" >&2
            return 1
        end
    end
    for index in (/usr/bin/seq (count $files))
        if test (/usr/bin/stat -f '%Lp' "$files[$index]") != "$modes[$index]"
            printf 'Public bundle file has an incorrect mode: %s\n' "$files[$index]" >&2
            return 1
        end
    end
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
