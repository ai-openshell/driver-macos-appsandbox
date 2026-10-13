# Read-only prerequisite shared by the installer and its fixture checks.
# It deliberately has no top-level mutations or privileged subprocesses.

function appsandbox_parent_metadata_safe --argument-names owner permissions
    if test "$owner" != 0; or not string match -rq '^[0-7]{3,4}$' -- "$permissions"
        return 1
    end
    set -l group_mode (string sub -s -2 -l 1 -- "$permissions")
    set -l other_mode (string sub -s -1 -- "$permissions")
    if contains -- "$group_mode" 2 3 6 7; or contains -- "$other_mode" 2 3 6 7
        return 1
    end
    # /bin/ls -lde emits indexed ACL entries after its metadata line. Accept
    # deny entries; reject allow entries and any unrecognized indexed form.
    for entry in (string match -r '^[[:space:]]*[0-9]+:.*' -- $argv[3..-1])
        if not string match -rq '^[[:space:]]*[0-9]+:.*[[:space:]]deny[[:space:]]' -- "$entry"
            return 1
        end
        if string match -rq '[[:space:]]allow[[:space:]]' -- "$entry"
            return 1
        end
    end
    return 0
end

function appsandbox_check_install_parent --argument-names parent
    if not test -d "$parent"; or test -L "$parent"
        printf 'Unsafe or missing system parent: %s\n' "$parent" >&2
        return 1
    end
    set -l metadata (/usr/bin/stat -f '%u %Lp' "$parent")
    or return 1
    set -l fields (string split ' ' -- "$metadata")
    if test (count $fields) -ne 2
        return 1
    end
    set -l listing (/usr/bin/env LC_ALL=C /bin/ls -lde "$parent")
    or return 1
    if not appsandbox_parent_metadata_safe "$fields[1]" "$fields[2]" $listing
        printf 'System parent permits untrusted writes or has an unsupported ACL: %s\n' "$parent" >&2
        return 1
    end
end
