#!/bin/sh
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Root-run install, upgrade and uninstall of the App Sandbox helper service.
#
# Root must not execute anything the operator account can change. This script
# runs under the SIP-protected /bin/sh, sources no other file, calls only system
# programs and hash-verified installed copies, and refuses to run unless it and
# every parent directory are root-owned and not group- or world-writable. Copy
# it out of the checkout and compare it with the reviewed hash before each use;
# a release lists that hash in its notes next to the manifest hash:
#
#   sudo /usr/bin/install -d -o root -g wheel -m 0700 /private/var/root/openshell-appsandbox
#   sudo /usr/bin/install -o root -g wheel -m 0500 scripts/helper-admin.sh /private/var/root/openshell-appsandbox/
#   echo 'REVIEWED_SCRIPT_SHA256  /private/var/root/openshell-appsandbox/helper-admin.sh' | sudo /usr/bin/shasum -a 256 -c
#   sudo /bin/sh /private/var/root/openshell-appsandbox/helper-admin.sh install ...
#
# Reserve Directory Services names _osasb* and UID/GID 62000..62999 exclusively
# for this helper while its service or retained leases exist. Its ownership lock
# serializes helper instances, not administrators, MDM, or other root programs.
# Account collisions fail without repair. Before manual quarantine recovery,
# stop the helper and every owned workload; preserve leases and retired IDs.

PATH=/usr/bin:/bin:/usr/sbin:/sbin
LC_ALL=C
export PATH LC_ALL
unset CDPATH
umask 077

label=com.nvidia.openshell.appsandbox
installation=/Library/PrivilegedHelperTools/$label
staging=/Library/PrivilegedHelperTools/.$label-staging
configuration='/Library/Application Support/OpenShellAppSandbox'
runtime_root=/private/var/lib/os-asb
homes_root=/private/var/lib/openshell-appsandbox
active_service=/Library/LaunchDaemons/$label.plist
prepared_service="$configuration/$label.plist.disabled"
helper_log="$configuration/state/helper.log"
qualification_lease="$configuration/state/leases/host-qualification.json"

die() {
    printf 'helper-admin: %s\n' "$*" >&2
    exit 1
}

usage() {
    printf '%s\n' \
        'Usage: sudo /bin/sh helper-admin.sh install --artifacts-dir PATH --expected-manifest-sha256 SHA256 --credentials-dir PATH --operator-uid UID --gateway-endpoint URL [--bootstrap]' \
        '       sudo /bin/sh helper-admin.sh upgrade --artifacts-dir PATH --expected-manifest-sha256 SHA256 --operator-uid UID --gateway-endpoint URL' \
        '       sudo /bin/sh helper-admin.sh uninstall [--force] [--remove-state]' \
        'Run only a root-owned copy from a root-owned directory; see the header of this file.' \
        'install refuses an existing installation; --bootstrap also starts the LaunchDaemon.' \
        'upgrade refuses while supervisors run, archives the old tree and helper.json, then restarts the service.' \
        'uninstall refuses while leases are not retired or supervisors run, unless --force, which leaves any' \
        'accounts and their processes for manual recovery. It keeps state unless --remove-state, which still' \
        'refuses while any account in UID 62000..62999 exists.' >&2
    exit "$1"
}

# This closed list is both the assembly format and the installation contract.
# It must equal appsandbox_artifact_files in artifact-guard.sh.
appsandbox_artifact_files() {
    printf '%s\n' \
        AppSandboxRunner.app/Contents/Info.plist \
        AppSandboxRunner.app/Contents/MacOS/AssuranceCapabilities \
        AppSandboxRunner.app/Contents/MacOS/AssuranceLS \
        AppSandboxRunner.app/Contents/MacOS/AssuranceProbe \
        AppSandboxRunner.app/Contents/MacOS/appsandbox-sftp \
        AppSandboxRunner.app/Contents/MacOS/helper \
        AppSandboxRunner.app/Contents/MacOS/realpath \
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
}

# Arguments: owner UID, octal mode, and optional `ls -lde` output. Accept ACL
# deny entries; reject allow entries and any unrecognized indexed form.
appsandbox_parent_metadata_safe() {
    local mode acl
    [ "$1" = 0 ] || return 1
    case $2 in '' | *[!0-7]*) return 1 ;; esac
    [ ${#2} -ge 3 ] && [ ${#2} -le 4 ] || return 1
    mode=${2#"${2%??}"}
    case $mode in *[2367]*) return 1 ;; esac
    acl=$(printf '%s\n' "${3:-}" | grep -E '^[[:space:]]*[0-9]+:')
    [ -n "$acl" ] || return 0
    if printf '%s\n' "$acl" | grep -Evq '^[[:space:]]*[0-9]+:.*[[:space:]]deny[[:space:]]'; then
        return 1
    fi
    if printf '%s\n' "$acl" | grep -Eq '[[:space:]]allow[[:space:]]'; then
        return 1
    fi
    return 0
}

appsandbox_check_install_parent() {
    local metadata listing
    if [ ! -d "$1" ] || [ -L "$1" ]; then
        printf 'Unsafe or missing system parent: %s\n' "$1" >&2
        return 1
    fi
    metadata=$(stat -f '%u %Lp' "$1") || return 1
    listing=$(ls -lde "$1") || return 1
    if ! appsandbox_parent_metadata_safe "${metadata%% *}" "${metadata#* }" "$listing"; then
        printf 'System parent permits untrusted writes or has an unsupported ACL: %s\n' "$1" >&2
        return 1
    fi
}

# The running script and every directory above it must be immutable to the
# operator; otherwise an operator process could have replaced the code root runs.
appsandbox_require_protected_script() {
    local directory script metadata listing
    directory=$(cd -P "$(dirname "$1")" && pwd) || return 1
    script=$directory/$(basename "$1")
    if [ ! -f "$script" ] || [ -L "$script" ]; then
        printf 'Script is not a regular file: %s\n' "$script" >&2
        return 1
    fi
    metadata=$(stat -f '%u %Lp' "$script") || return 1
    listing=$(ls -le "$script") || return 1
    if ! appsandbox_parent_metadata_safe "${metadata%% *}" "${metadata#* }" "$listing"; then
        printf 'Script must be root-owned and not group- or world-writable: %s\n' "$script" >&2
        return 1
    fi
    while :; do
        appsandbox_check_install_parent "$directory" || return 1
        [ "$directory" = / ] && return 0
        directory=$(dirname "$directory")
    done
}

# A clean macOS has neither until some product installs a privileged helper or
# a /var/lib state directory. install creates them after verifying the candidate.
appsandbox_creatable_parents='/Library/PrivilegedHelperTools /private/var/lib'

appsandbox_check_install_parents() {
    for parent in / /Library /Library/PrivilegedHelperTools '/Library/Application Support' /Library/LaunchDaemons /private /private/var /private/var/lib; do
        case " $appsandbox_creatable_parents " in
            *" $parent "*) [ -e "$parent" ] || [ -L "$parent" ] || continue ;;
        esac
        appsandbox_check_install_parent "$parent" || return 1
    done
}

# mkdir fails rather than follow anything created in the meantime, and only
# root can create entries in the already checked grandparents.
appsandbox_create_install_parents() {
    for parent in $appsandbox_creatable_parents; do
        if [ ! -e "$parent" ] && [ ! -L "$parent" ]; then
            /bin/mkdir -m 0755 "$parent" && /usr/sbin/chown root:wheel "$parent" || return 1
            printf 'Created system directory: %s\n' "$parent"
        fi
        appsandbox_check_install_parent "$parent" || return 1
    done
}

appsandbox_require_executable() {
    if [ ! -f "$1" ] || [ -L "$1" ] || [ ! -x "$1" ]; then
        printf 'Missing regular executable: %s\n' "$1" >&2
        return 1
    fi
}

appsandbox_require_bundle() {
    if [ ! -d "$1" ] || [ -L "$1" ]; then
        printf 'Missing regular bundle directory: %s\n' "$1" >&2
        return 1
    fi
    if [ -n "$(find "$1" ! -type d ! -type f -print -quit)" ]; then
        printf 'Bundle contains a symlink or special file: %s\n' "$1" >&2
        return 1
    fi
    if [ ! -f "$1/Contents/Info.plist" ]; then
        printf 'Bundle has no regular Info.plist: %s\n' "$1" >&2
        return 1
    fi
}

appsandbox_require_installation_artifacts() {
    local name
    for name in appsandbox-helper appsandbox-supervisor appsandbox-preflight-control assurance-probe assurance-ls assurance-capabilities openshell-driver-appsandbox \
        AppSandboxRunner.app/Contents/MacOS/runner AppSandboxRunner.app/Contents/MacOS/helper AppSandboxRunner.app/Contents/MacOS/realpath AppSandboxRunner.app/Contents/MacOS/appsandbox-sftp \
        AppSandboxRunner.app/Contents/MacOS/AssuranceProbe AppSandboxRunner.app/Contents/MacOS/AssuranceLS \
        AppSandboxRunner.app/Contents/MacOS/AssuranceCapabilities AssuranceHandler.app/Contents/MacOS/AssuranceHandler; do
        appsandbox_require_executable "$1/$name" || return 1
    done
    appsandbox_require_bundle "$1/AppSandboxRunner.app" || return 1
    appsandbox_require_bundle "$1/AssuranceHandler.app"
}

# Hash one bounded snapshot of the manifest and parse only that snapshot, so
# every record check is bound to the reviewed digest even if the file changes.
appsandbox_verify_artifact_manifest() {
    local root expected manifest size content digest line path actual directory members
    root=$1
    expected=$2
    case $expected in '' | *[!0-9a-f]*) expected=invalid ;; esac
    if [ ${#expected} -ne 64 ]; then
        printf '%s\n' 'Expected artifact manifest digest must be lowercase SHA-256.' >&2
        return 1
    fi
    manifest=$root/artifacts-sha256.txt
    if [ ! -d "$root" ] || [ -L "$root" ] || [ ! -f "$manifest" ] || [ -L "$manifest" ]; then
        printf '%s\n' 'Artifact root or manifest has an invalid file type.' >&2
        return 1
    fi
    size=$(stat -f '%z' "$manifest") || return 1
    content=$(head -c 4097 "$manifest" && printf x) || return 1
    content=${content%x}
    if [ "$size" -gt 4096 ] || [ ${#content} -gt 4096 ]; then
        printf '%s\n' 'Artifact manifest exceeds its fixed-format size limit.' >&2
        return 1
    fi
    digest=$(printf '%s' "$content" | shasum -a 256) || return 1
    if [ "${digest%% *}" != "$expected" ]; then
        printf '%s\n' 'Artifact manifest does not match the reviewed digest.' >&2
        return 1
    fi
    case $content in *'
') ;; *)
        printf '%s\n' 'Artifact manifest bytes are noncanonical.' >&2
        return 1
        ;;
    esac
    if printf '%s' "$content" | grep -Evq '^[0-9a-f]{64}  [A-Za-z0-9._/-]+$' ||
        [ "$(printf '%s' "$content" | cut -c 67-)" != "$(appsandbox_artifact_files)" ]; then
        printf '%s\n' 'Artifact manifest has an unexpected, duplicate or noncanonical path.' >&2
        return 1
    fi
    appsandbox_require_installation_artifacts "$root" || return 1
    for directory in AppSandboxRunner.app AppSandboxRunner.app/Contents \
        AppSandboxRunner.app/Contents/MacOS AppSandboxRunner.app/Contents/_CodeSignature \
        AssuranceHandler.app AssuranceHandler.app/Contents \
        AssuranceHandler.app/Contents/MacOS AssuranceHandler.app/Contents/_CodeSignature; do
        if [ ! -d "$root/$directory" ] || [ -L "$root/$directory" ]; then
            printf 'Missing regular artifact directory: %s\n' "$directory" >&2
            return 1
        fi
    done
    while IFS= read -r line; do
        path=$root/${line#*  }
        if [ ! -f "$path" ] || [ -L "$path" ]; then
            printf 'Artifact is not a regular file: %s\n' "${line#*  }" >&2
            return 1
        fi
        actual=$(shasum -a 256 "$path") || return 1
        if [ "${actual%% *}" != "${line%%  *}" ]; then
            printf 'Artifact differs from the reviewed manifest: %s\n' "${line#*  }" >&2
            return 1
        fi
    done <<EOF
${content%?}
EOF
    # 19 files, 8 directories and the manifest. Every listed member exists, so
    # any extra member, including a newline-containing name, raises the count.
    members=$(find "$root" -mindepth 1 | wc -l | tr -d ' ')
    if [ "$members" != 28 ]; then
        printf '%s\n' 'Artifact tree has extra or missing members.' >&2
        return 1
    fi
}

# Dedicated accounts read and execute these bundles after the helper drops
# root. Apply only beneath a private parent owned by the caller, after copying
# and ownership changes; that parent keeps unchecked bytes inaccessible.
appsandbox_public_bundle_modes() {
    local action bundle name owner parent directory file path count mode pass
    if [ $# -ne 2 ] || { [ "$1" != check ] && [ "$1" != apply ]; }; then
        printf '%s\n' 'Bundle mode operation must be check or apply with one bundle path.' >&2
        return 1
    fi
    action=$1
    bundle=$2
    name=$(basename "$bundle")
    case $name in
        AppSandboxRunner.app | AssuranceHandler.app) ;;
        *)
            printf '%s\n' 'Bundle mode operation requires a fixed installation bundle.' >&2
            return 1
            ;;
    esac
    owner=$(id -u) || return 1
    if [ "$action" = apply ]; then
        parent=$(dirname "$bundle")
        if [ ! -d "$parent" ] || [ -L "$parent" ] || [ "$(stat -f '%u:%Lp' "$parent")" != "$owner:700" ]; then
            printf '%s\n' 'Bundle mode changes require a private parent owned by the caller.' >&2
            return 1
        fi
    fi
    # Check the complete closed tree before chmod: a link or extra member must
    # not let mode changes reach anything outside the public artifact set.
    for directory in "$bundle" "$bundle/Contents" "$bundle/Contents/MacOS" "$bundle/Contents/_CodeSignature"; do
        if [ ! -d "$directory" ] || [ -L "$directory" ]; then
            printf 'Invalid public bundle directory: %s\n' "$directory" >&2
            return 1
        fi
    done
    count=4
    for pass in check apply verify; do
        [ "$pass" = apply ] && [ "$action" != apply ] && continue
        if [ "$pass" = apply ]; then
            chmod 0755 "$bundle" "$bundle/Contents" "$bundle/Contents/MacOS" "$bundle/Contents/_CodeSignature" || return 1
        fi
        while IFS= read -r file; do
            case $file in "$name"/*) ;; *) continue ;; esac
            path=$bundle/${file#"$name"/}
            case $file in */Contents/MacOS/*) mode=755 ;; *) mode=644 ;; esac
            case $pass in
                check)
                    if [ ! -f "$path" ] || [ -L "$path" ] || [ "$(stat -f '%l' "$path")" != 1 ]; then
                        printf 'Public bundle file must be regular and have one link: %s\n' "$path" >&2
                        return 1
                    fi
                    count=$((count + 1))
                    ;;
                apply) chmod "$mode" "$path" || return 1 ;;
                verify)
                    if [ "$(stat -f '%Lp' "$path")" != "$mode" ]; then
                        printf 'Public bundle file has an incorrect mode: %s\n' "$path" >&2
                        return 1
                    fi
                    ;;
            esac
        done <<EOF
$(appsandbox_artifact_files)
EOF
        if [ "$pass" = check ]; then
            if [ "$(find "$bundle" | wc -l | tr -d ' ')" != "$count" ]; then
                printf '%s\n' 'Public bundle has extra or missing members.' >&2
                return 1
            fi
            if [ "$action" = apply ] && [ -n "$(find "$bundle" ! -user "$owner" -print -quit)" ]; then
                printf '%s\n' 'Bundle mode changes require every member to be owned by the caller.' >&2
                return 1
            fi
        fi
    done
    for directory in "$bundle" "$bundle/Contents" "$bundle/Contents/MacOS" "$bundle/Contents/_CodeSignature"; do
        if [ "$(stat -f '%Lp' "$directory")" != 755 ]; then
            printf 'Public bundle directory must have mode 0755: %s\n' "$directory" >&2
            return 1
        fi
    done
}

# Prints how many leases the helper still owns. Unreadable leases count. The
# host-qualification lease never runs a workload and is never retired.
appsandbox_active_leases() {
    local active lease phase
    active=0
    for lease in "$1"/*.json; do
        [ -e "$lease" ] || [ -L "$lease" ] || continue
        [ "$lease" = "$1/host-qualification.json" ] && continue
        phase=$(plutil -extract phase raw -o - "$lease" 2>/dev/null) || phase=unreadable
        [ "$phase" = retired ] || active=$((active + 1))
    done
    printf '%s\n' "$active"
}

# Prints how many accounts hold a UID in the reserved range. Fails when
# Directory Services cannot list accounts, so an empty listing from a failed
# query is never read as "no accounts".
appsandbox_dedicated_accounts() {
    local users
    users=$(dscl . -list /Users UniqueID) || return 1
    printf '%s\n' "$users" | awk '$2 >= 62000 && $2 <= 62999 { n++ } END { print n + 0 }'
}

appsandbox_running() {
    pgrep -f "$installation/$1" >/dev/null
}

# Prints one line per running process of the installed helper binary: PID,
# real UID, effective UID, parent PID, the five-field start time, and command.
# The start time makes a line name one process even if its PID is reused.
appsandbox_helper_processes() {
    ps -axww -o pid= -o ruid= -o uid= -o ppid= -o lstart= -o command= |
        while read -r pid ruid euid ppid weekday month day time year command; do
            case $command in
                *"$installation/appsandbox-helper"*)
                    printf '%s %s %s %s %s %s %s %s %s %s\n' "$pid" "$ruid" "$euid" "$ppid" \
                        "$weekday" "$month" "$day" "$time" "$year" "$command"
                    ;;
            esac
        done
}

# Prints the host-qualification account's UID from its root-owned lease.
appsandbox_qualification_uid() {
    local uid
    uid=$(plutil -extract account.uid raw -o - "$1" 2>/dev/null) || return 1
    case $uid in '' | *[!0-9]*) return 1 ;; esac
    [ ${#uid} -eq 5 ] && [ "$uid" -ge 62000 ] && [ "$uid" -le 62999 ] || return 1
    printf '%s\n' "$uid"
}

# Arguments: one appsandbox_helper_processes line and the host-qualification
# UID. Succeeds only for an orphaned cleanup-rehearsal canary: both UIDs are
# the qualification account's, launchd is the parent, and the command is the
# helper's fixed canary invocation with its 32-digit lowercase hex nonce.
appsandbox_orphaned_canary() {
    local pid ruid euid ppid weekday month day time year command prefix nonce
    read -r pid ruid euid ppid weekday month day time year command <<EOF
$1
EOF
    [ "$ruid" = "$2" ] && [ "$euid" = "$2" ] && [ "$ppid" = 1 ] || return 1
    prefix="$installation/appsandbox-helper cleanup-self-test --mode canary --sandbox-id host-qualification --nonce "
    case $command in "$prefix"*) ;; *) return 1 ;; esac
    nonce=${command#"$prefix"}
    case $nonce in '' | *[!0-9a-f]*) return 1 ;; esac
    [ ${#nonce} -eq 32 ]
}

# The qualification cleanup rehearsal leaves a detached canary that ignores
# SIGTERM and exits only through a UID sweep. A helper stopped mid-rehearsal
# can orphan it, and only the next helper start would sweep it. With the job
# booted out, nothing else creates or owns processes of that account, and only
# a process already running as that account can forge the command, so SIGKILL
# the canaries here. Signal nothing unless every helper process left is one,
# and signal a PID only while it keeps the same start time, credentials,
# parent and command.
appsandbox_reap_orphaned_canaries() {
    local uid snapshot line
    uid=$(appsandbox_qualification_uid "$qualification_lease") || return 1
    snapshot=$(appsandbox_helper_processes)
    [ -n "$snapshot" ] || return 1
    while IFS= read -r line; do
        appsandbox_orphaned_canary "$line" "$uid" || return 1
    done <<EOF
$snapshot
EOF
    while IFS= read -r line; do
        case "
$(appsandbox_helper_processes)
" in
            *"
$line
"*) ;;
            *) continue ;;
        esac
        printf 'Killing an orphaned host-qualification canary: %s\n' "$line"
        kill -KILL "${line%% *}" 2>/dev/null || true
    done <<EOF
$snapshot
EOF
}

appsandbox_report_helper_processes() {
    printf '%s\n' 'helper-admin: These processes of the installed helper still run after its service stopped:'
    appsandbox_helper_processes |
        while read -r pid ruid euid ppid weekday month day time year command; do
            printf '  pid %s, uid %s, euid %s, ppid %s, started %s %s %s %s %s: %s\n' "$pid" "$ruid" "$euid" "$ppid" \
                "$weekday" "$month" "$day" "$time" "$year" "$command"
        done
}

require_root() {
    [ "$(id -u)" = 0 ] || die 'This operation requires root. Review the inputs before running it with sudo.'
    appsandbox_require_protected_script "$0" ||
        die 'Run a root-owned copy of this script from a root-owned directory; see its header.'
}

check_operator_uid() {
    case $1 in '' | 0* | *[!0-9]*) usage 2 ;; esac
    [ ${#1} -le 9 ] || usage 2
    if [ "$1" -ge 62000 ] && [ "$1" -le 62999 ]; then
        die 'Operator UID falls inside the reserved account range.'
    fi
}

check_gateway_endpoint() {
    case $1 in https://*) ;; *) usage 2 ;; esac
}

# Verify the candidate completely before the first destination write.
verify_candidate() {
    local name
    appsandbox_verify_artifact_manifest "$1" "$2" || exit 1
    for name in AppSandboxRunner.app AssuranceHandler.app; do
        codesign --verify --deep --strict "$1/$name" || exit 1
    done
    for name in appsandbox-preflight-control assurance-probe assurance-ls assurance-capabilities; do
        codesign --verify --strict "$1/$name" || exit 1
    done
    appsandbox_check_install_parents || exit 1
}

# Copy into a private staging directory and move it to the live path only
# after the root-owned copies match the reviewed manifest. The live path, which
# the LaunchDaemon and uninstall execute as root, therefore holds a verified
# tree or nothing, even when a source file changes during the copy or the copy
# is interrupted. A failure leaves the private staging directory for
# inspection; the next run and uninstall remove it.
install_tree() {
    local name
    if [ -e "$installation" ] || [ -L "$installation" ]; then
        die "Destination already exists: $installation"
    fi
    rm -rf "$staging" || exit 1
    install -d -o root -g wheel -m 0700 "$staging" || exit 1
    for name in appsandbox-helper appsandbox-supervisor appsandbox-preflight-control assurance-probe assurance-ls assurance-capabilities openshell-driver-appsandbox; do
        install -o root -g wheel -m 0755 "$1/$name" "$staging/$name" || exit 1
    done
    install -o root -g wheel -m 0644 "$1/artifacts-sha256.txt" "$staging/artifacts-sha256.txt" || exit 1
    for name in AppSandboxRunner.app AssuranceHandler.app; do
        ditto --noacl --norsrc --noextattr "$1/$name" "$staging/$name" || exit 1
        appsandbox_require_bundle "$staging/$name" || exit 1
        chown -RP root:wheel "$staging/$name" || exit 1
        appsandbox_public_bundle_modes apply "$staging/$name" || exit 1
        codesign --verify --deep --strict "$staging/$name" || exit 1
    done
    appsandbox_verify_artifact_manifest "$staging" "$2" || exit 1
    chmod 0755 "$staging" || exit 1
    mv "$staging" "$installation" || exit 1
}

# The operator owns the credential directory and can replace a file while this
# runs. Refuse a link at the source, then copy without following one: cp -RP
# copies a symbolic link or a special file as itself and never opens it, so a
# replacement arrives in the root-only directory as a non-regular file and is
# refused before root has read its target.
install_credentials() {
    local name source destination
    for name in ca.crt client.crt client.key; do
        source=$1/$name
        destination=$configuration/tls/$name
        if [ ! -f "$source" ] || [ -L "$source" ] || [ "$(stat -f '%l' "$source")" != 1 ]; then
            die "Credential must be a regular file with one link: $source"
        fi
        cp -RPX "$source" "$destination" || exit 1
        if [ ! -f "$destination" ] || [ -L "$destination" ]; then
            die "Credential changed while it was copied: $source"
        fi
        chown root:wheel "$destination" && chmod 0600 "$destination" || exit 1
    done
}

# The definition lives only in this root-run script, never in an operator file.
# The prepared copy stays outside LaunchDaemons until start_service copies it
# in, so an interrupted install never leaves a job for launchd to boot.
# launchd keeps the log open, and newsyslog cannot copy-and-truncate, so the
# wrapper rotates a log over 10 MiB when the service starts, then execs the
# helper in place. ThrottleInterval spaces out restarts after a crash.
write_service_definition_to() {
    printf '%s\n' \
        '<?xml version="1.0" encoding="UTF-8"?>' \
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
        '<plist version="1.0"><dict>' \
        "  <key>Label</key><string>$label</string>" \
        '  <key>ProgramArguments</key><array>' \
        '    <string>/bin/sh</string>' \
        '    <string>-c</string>' \
        '    <string>log=$1; if [ -f "$log" ] &amp;&amp; [ "$(/usr/bin/stat -f %z "$log")" -gt 10485760 ]; then /bin/mv -f "$log" "$log.1"; fi; exec "$0" serve &gt;&gt;"$log" 2&gt;&amp;1</string>' \
        "    <string>$installation/appsandbox-helper</string>" \
        "    <string>$helper_log</string>" \
        '  </array>' \
        '  <key>UserName</key><string>root</string>' \
        '  <key>GroupName</key><string>wheel</string>' \
        '  <key>RunAtLoad</key><true/>' \
        '  <key>KeepAlive</key><true/>' \
        '  <key>ThrottleInterval</key><integer>30</integer>' \
        '  <key>Umask</key><integer>63</integer>' \
        '</dict></plist>' >"$1"
}

write_service_definition() {
    write_service_definition_to "$prepared_service" || exit 1
    chown root:wheel "$prepared_service" && chmod 0644 "$prepared_service" && plutil -lint "$prepared_service" || exit 1
}

# The helper authenticates taskgated and qualifies the host only as the
# LaunchDaemon (parent PID 1). The operator then runs appsandbox-helper qualify,
# as setup-operator.sh start does, and sees the result.
start_service() {
    "$installation/appsandbox-helper" check-config || exit 1
    if launchctl print "system/$label" >/dev/null 2>&1; then
        die "A launchd job $label is already loaded."
    fi
    install -o root -g wheel -m 0644 "$prepared_service" "$active_service" || exit 1
    launchctl bootstrap system "$active_service" || exit 1
    printf 'Started LaunchDaemon %s; log: %s\n' "$label" "$helper_log"
    printf 'Next, as the operator, qualify the host: %s qualify\n' "$installation/appsandbox-helper"
}

# Callers change nothing before this succeeds, so a refusal leaves the
# installed tree as it was, with its service stopped.
stop_service() {
    local wait reaped restart
    if launchctl print "system/$label" >/dev/null 2>&1; then
        launchctl bootout "system/$label" || exit 1
    fi
    wait=0
    reaped=0
    while [ -n "$(appsandbox_helper_processes)" ]; do
        if [ $wait -ge 40 ]; then
            if [ $reaped = 0 ] && appsandbox_reap_orphaned_canaries; then
                reaped=1
                wait=30
                continue
            fi
            appsandbox_report_helper_processes >&2
            restart=
            if [ -f "$active_service" ]; then
                restart=" To restart the installed helper instead, run: sudo launchctl bootstrap system $active_service"
            fi
            die "Stop them, then rerun this command. The helper service is stopped and nothing was changed.$restart"
        fi
        sleep 0.5
        wait=$((wait + 1))
    done
}

cmd_install() {
    local artifacts sha credentials uid endpoint bootstrap destination name
    bootstrap=0
    while [ $# -gt 0 ]; do
        case $1 in
            --artifacts-dir) [ $# -ge 2 ] || usage 2; artifacts=$2; shift 2 ;;
            --expected-manifest-sha256) [ $# -ge 2 ] || usage 2; sha=$2; shift 2 ;;
            --credentials-dir) [ $# -ge 2 ] || usage 2; credentials=$2; shift 2 ;;
            --operator-uid) [ $# -ge 2 ] || usage 2; uid=$2; shift 2 ;;
            --gateway-endpoint) [ $# -ge 2 ] || usage 2; endpoint=$2; shift 2 ;;
            --bootstrap) bootstrap=1; shift ;;
            *) usage 2 ;;
        esac
    done
    [ -n "${artifacts:-}" ] && [ -n "${sha:-}" ] && [ -n "${credentials:-}" ] && [ -n "${uid:-}" ] && [ -n "${endpoint:-}" ] || usage 2
    check_operator_uid "$uid"
    check_gateway_endpoint "$endpoint"
    require_root
    artifacts=$(cd -P "$artifacts" && pwd) || exit 1
    credentials=$(cd -P "$credentials" && pwd) || exit 1

    # A second install needs the upgrade or uninstall procedure. Never
    # overwrite a live helper or remove its account leases during a retry.
    for destination in "$installation" "$configuration" "$runtime_root" "$homes_root" "$active_service"; do
        if [ -e "$destination" ] || [ -L "$destination" ]; then
            die "Destination already exists; use upgrade or uninstall: $destination"
        fi
    done
    verify_candidate "$artifacts" "$sha"
    for name in ca.crt client.crt client.key; do
        if [ ! -f "$credentials/$name" ] || [ -L "$credentials/$name" ] || [ "$(stat -f '%l' "$credentials/$name")" != 1 ]; then
            die "Missing regular credential with one link: $credentials/$name"
        fi
    done

    appsandbox_create_install_parents || exit 1
    install -d -o root -g wheel -m 0755 "$configuration" || exit 1
    install -d -o root -g wheel -m 0711 "$configuration/state" "$configuration/state/leases" "$runtime_root" "$runtime_root/run" "$runtime_root/run/leases" "$homes_root" "$homes_root/homes" || exit 1
    install -d -o root -g wheel -m 0700 "$configuration/tls" || exit 1
    install_tree "$artifacts" "$sha"
    install_credentials "$credentials"
    "$installation/appsandbox-helper" configure --operator-uid "$uid" --gateway-endpoint "$endpoint" || exit 1
    write_service_definition
    if [ "$bootstrap" = 1 ]; then
        start_service
    else
        printf '%s\n' 'Helper installed and configuration validated. No service was started and no account was created.'
        printf 'Prepared service: %s\n' "$prepared_service"
    fi
}

cmd_upgrade() {
    local artifacts sha uid endpoint stamp archive
    while [ $# -gt 0 ]; do
        case $1 in
            --artifacts-dir) [ $# -ge 2 ] || usage 2; artifacts=$2; shift 2 ;;
            --expected-manifest-sha256) [ $# -ge 2 ] || usage 2; sha=$2; shift 2 ;;
            --operator-uid) [ $# -ge 2 ] || usage 2; uid=$2; shift 2 ;;
            --gateway-endpoint) [ $# -ge 2 ] || usage 2; endpoint=$2; shift 2 ;;
            *) usage 2 ;;
        esac
    done
    [ -n "${artifacts:-}" ] && [ -n "${sha:-}" ] && [ -n "${uid:-}" ] && [ -n "${endpoint:-}" ] || usage 2
    check_operator_uid "$uid"
    check_gateway_endpoint "$endpoint"
    require_root
    artifacts=$(cd -P "$artifacts" && pwd) || exit 1
    [ -d "$configuration" ] && [ ! -L "$configuration" ] || die "No existing installation at $configuration"
    # Supervisors die with their helper. Stop every sandbox before upgrading.
    if appsandbox_running appsandbox-supervisor; then
        die 'Supervisors from the installed tree are running; stop every sandbox first.'
    fi
    verify_candidate "$artifacts" "$sha"
    stop_service
    # launchd starts whatever is at the live path at the next boot. Remove the
    # job definition before the tree changes, so an upgrade that fails or is
    # interrupted leaves no job; start_service installs it again once the new
    # tree is verified and configured.
    rm -f "$active_service" || exit 1

    # Archive, never delete, the previous installation and its configuration.
    # Either may be missing after an interrupted upgrade.
    stamp=$(date -u +%Y%m%dT%H%M%SZ)
    archive=/Library/PrivilegedHelperTools/.$label-archive-$stamp
    if [ -e "$installation" ] || [ -L "$installation" ]; then
        mv "$installation" "$archive" && chmod 0700 "$archive" || exit 1
        printf 'Archived previous installation: %s\n' "$archive"
    fi
    if [ -f "$configuration/helper.json" ]; then
        mv "$configuration/helper.json" "$configuration/helper.json.archive-$stamp" || exit 1
    fi
    install_tree "$artifacts" "$sha"
    "$installation/appsandbox-helper" configure --operator-uid "$uid" --gateway-endpoint "$endpoint" || exit 1
    write_service_definition
    start_service
}

cmd_uninstall() {
    local force remove_state leases supervisors accounts
    force=0
    remove_state=0
    while [ $# -gt 0 ]; do
        case $1 in
            --force) force=1; shift ;;
            --remove-state) remove_state=1; shift ;;
            *) usage 2 ;;
        esac
    done
    require_root
    leases=$(appsandbox_active_leases "$configuration/state/leases")
    supervisors=$(pgrep -f "$installation/appsandbox-supervisor" | wc -l | tr -d ' ')
    if [ "$force" = 0 ] && { [ "$leases" != 0 ] || [ "$supervisors" != 0 ]; }; then
        die "$leases leases are not retired and $supervisors supervisors run; delete every sandbox first, or pass --force."
    fi
    stop_service
    # The host-qualification account is the helper's own; retire it through the
    # helper's normal delete path before checking for remaining accounts.
    if [ "$remove_state" = 1 ] && [ -f "$configuration/state/leases/host-qualification.json" ]; then
        [ -x "$installation/appsandbox-helper" ] ||
            die 'The helper that retires the host-qualification account is not installed; reinstall it with upgrade, then rerun uninstall --remove-state.'
        "$installation/appsandbox-helper" retire-qualification || die 'Could not retire the host-qualification account.'
    fi
    # Leases are the only record of dedicated accounts. Never drop them while
    # an account in the reserved range exists, even with --force.
    if [ "$remove_state" = 1 ]; then
        accounts=$(appsandbox_dedicated_accounts) ||
            die 'Could not list accounts through Directory Services; nothing was removed.'
        if [ "$accounts" != 0 ]; then
            die 'Accounts in UID 62000..62999 still exist; removing state would orphan them.'
        fi
    fi
    rm -f "$active_service" "$prepared_service" || exit 1
    rm -rf "$installation" "$staging" || exit 1
    if [ "$remove_state" = 1 ]; then
        rm -rf "$configuration" "$runtime_root" "$homes_root" || exit 1
        printf '%s\n' 'Removed the helper, its service, configuration, leases, credentials and homes.'
    else
        printf '%s\n' 'Removed the helper and its service. Kept configuration, leases, credentials and homes:' \
            "  $configuration" "  $runtime_root" "  $homes_root" \
            'A new install refuses while they exist. To delete them, reinstall the helper with upgrade, then run uninstall --remove-state.'
    fi
}

main() {
    case ${1:-} in
        install) shift; cmd_install "$@" ;;
        upgrade) shift; cmd_upgrade "$@" ;;
        uninstall) shift; cmd_uninstall "$@" ;;
        -h | --help) usage 0 ;;
        *) usage 2 ;;
    esac
}

# Tests source the functions without running a command.
[ "${APPSANDBOX_HELPER_ADMIN_LIBRARY:-}" = 1 ] || main "$@"
