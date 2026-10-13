#!/usr/bin/env fish

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Exercise the exact pre-execution manifest gate with inert file contents. No
# installer, executable fixture, codesign, or root operation is invoked. The
# root-run helper-admin.sh and the assembly-side artifact-guard.fish each carry
# the gate; every case below must get the same verdict from both.
source (status dirname)/artifact-guard.fish
or exit 1
set -g helper_admin (path resolve (status dirname))/helper-admin.sh
function admin
    /usr/bin/env APPSANDBOX_HELPER_ADMIN_LIBRARY=1 /bin/sh -c '. "$0" && "$@"' $helper_admin $argv
end
function verify_both --argument-names root digest
    appsandbox_verify_artifact_manifest "$root" "$digest"
    set -l fish_status $status
    admin appsandbox_verify_artifact_manifest "$root" "$digest"
    set -l sh_status $status
    if test "$fish_status" != "$sh_status"
        printf 'Manifest gates disagree: fish=%s sh=%s\n' "$fish_status" "$sh_status" >&2
        exit 1
    end
    return $sh_status
end
if test "$(admin appsandbox_artifact_files | string collect)" != "$(appsandbox_artifact_files | string collect)"
    printf '%s\n' 'Artifact lists in helper-admin.sh and artifact-guard.fish differ.' >&2
    exit 1
end
set -g appsandbox_manifest_fixture (/usr/bin/mktemp -d /private/tmp/appsandbox-manifest-guard.XXXXXX)
or exit 1
function remove_appsandbox_manifest_fixture --on-event fish_exit
    /bin/rm -rf -- "$appsandbox_manifest_fixture"
end
set -l source "$appsandbox_manifest_fixture/source"
set -l copied "$appsandbox_manifest_fixture/copied"
/bin/mkdir "$source"
or exit 1
set -l files (appsandbox_artifact_files)
for file in $files
    /bin/mkdir -p (path dirname "$source/$file")
    or exit 1
    printf 'inert fixture for %s\n' "$file" > "$source/$file"
    and /bin/chmod 0755 "$source/$file"
    or exit 1
end
pushd "$source"
or exit 1
/usr/bin/shasum -a 256 $files > artifacts-sha256.txt
or exit 1
popd
or exit 1
set -l original_manifest (/bin/cat "$source/artifacts-sha256.txt")
set -l reviewed (/usr/bin/shasum -a 256 "$source/artifacts-sha256.txt" | string sub -l 64)
verify_both "$source" "$reviewed"
or exit 1

# A changed input must not reach the operation that would execute configure.
set -l helper_bytes (/bin/cat "$source/appsandbox-helper")
printf '%s\n' 'different regular helper bytes' > "$source/appsandbox-helper"
set -l execution_reached false
if verify_both "$source" "$reviewed" 2>/dev/null
    set execution_reached true
end
if test "$execution_reached" != false
    printf '%s\n' 'Changed input reached the execution marker.' >&2
    exit 1
end
printf '%s\n' "$helper_bytes" > "$source/appsandbox-helper"
verify_both "$source" "$reviewed"
or exit 1

# Simulate bytes changing during copying: the input passed, but the protected
# copy differs. The second invocation is the same gate used before configure.
/bin/cp -R "$source" "$copied"
or exit 1
verify_both "$copied" "$reviewed"
or exit 1
printf '%s\n' 'copy-time mutation' > "$copied/appsandbox-helper"
set execution_reached false
if verify_both "$copied" "$reviewed" 2>/dev/null
    set execution_reached true
end
if test "$execution_reached" != false
    printf '%s\n' 'Changed copy reached the execution marker.' >&2
    exit 1
end

# Even a caller-supplied digest for malformed bytes cannot authorize a partial,
# duplicate, reordered, absolute or traversing manifest path set.
set -l final_record "$original_manifest[-1]"
for replacement in \
        "$original_manifest[1]" \
        (string replace 'openshell-driver-appsandbox' '../openshell-driver-appsandbox' -- "$final_record") \
        (string replace 'openshell-driver-appsandbox' '/openshell-driver-appsandbox' -- "$final_record") \
        (string replace 'openshell-driver-appsandbox' './openshell-driver-appsandbox' -- "$final_record") \
        (string replace 'openshell-driver-appsandbox' 'unknown-artifact' -- "$final_record")
    printf '%s\n' $original_manifest[1..-2] "$replacement" > "$source/artifacts-sha256.txt"
    set -l malformed (/usr/bin/shasum -a 256 "$source/artifacts-sha256.txt" | string sub -l 64)
    if verify_both "$source" "$malformed" 2>/dev/null
        printf '%s\n' 'Malformed manifest path set was accepted.' >&2
        exit 1
    end
end
for count in (/usr/bin/seq 1 2)
    printf '%s\n' $original_manifest > "$source/artifacts-sha256.txt"
    if test "$count" = 1
        printf '%s\n' "$final_record" >> "$source/artifacts-sha256.txt"
    else
        printf '%s\n' $original_manifest[1..-2] > "$source/artifacts-sha256.txt"
    end
    set -l malformed (/usr/bin/shasum -a 256 "$source/artifacts-sha256.txt" | string sub -l 64)
    if verify_both "$source" "$malformed" 2>/dev/null
        printf '%s\n' 'Incomplete or extra manifest records were accepted.' >&2
        exit 1
    end
end
# A digest over noncanonical bytes, here a missing final newline, is refused.
printf '%s' (string join \n -- $original_manifest | string collect) > "$source/artifacts-sha256.txt"
set -l malformed (/usr/bin/shasum -a 256 "$source/artifacts-sha256.txt" | string sub -l 64)
if verify_both "$source" "$malformed" 2>/dev/null
    printf '%s\n' 'Manifest without a final newline was accepted.' >&2
    exit 1
end
printf '%s\n' $original_manifest > "$source/artifacts-sha256.txt"
if verify_both "$source" (string repeat -n 64 0) 2>/dev/null
    printf '%s\n' 'Wrong manifest digest was accepted.' >&2
    exit 1
end
printf '%s\n' 'unexpected extra file' > "$source/unlisted"
if verify_both "$source" "$reviewed" 2>/dev/null
    printf '%s\n' 'Unlisted artifact tree member was accepted.' >&2
    exit 1
end
/bin/rm "$source/unlisted"
or exit 1
verify_both "$source" "$reviewed"
or exit 1
printf '%s\n' 'Manifest binding, source/copy mutation and canonical file-set checks passed.'
