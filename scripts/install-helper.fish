#!/usr/bin/env fish

# Install reviewed artifacts only. Service bootstrap is a separate operation so
# installation cannot silently create accounts or start sandbox workloads.
# Reserve Directory Services names _osasb* and UID/GID 62000..62999 exclusively
# for this helper while its service or retained leases exist. Its ownership lock
# serializes helper instances, not administrators, MDM, or other root programs.
# Account collisions fail without repair. Before manual quarantine recovery,
# stop the helper and every owned workload; preserve leases and retired IDs.
source (status dirname)/install-parent-guard.fish
or exit 1
source (status dirname)/artifact-guard.fish
or exit 1
argparse h/help 'artifacts-dir=' 'expected-manifest-sha256=' 'credentials-dir=' 'operator-uid=' -- $argv
or exit 2
if set -q _flag_help
    printf '%s\n' \
        'Usage: sudo fish install-helper.fish --artifacts-dir PATH --expected-manifest-sha256 SHA256 --credentials-dir PATH --operator-uid UID' \
        'Prerequisite: reserve _osasb* names and UID/GID 62000..62999 exclusively for this helper.' \
        'Administrators, MDM, and other root programs must not alter that namespace while the helper or retained leases exist.' \
        'The installer does not acquire a systemwide Directory Services lock; collisions fail without automatic repair.' \
        'Before manual quarantine recovery, stop the helper and all owned workloads, and preserve leases and retired IDs.'
    exit 0
end
if not set -q _flag_artifacts_dir; or not set -q _flag_expected_manifest_sha256; or not set -q _flag_credentials_dir; or not set -q _flag_operator_uid; or test (count $argv) -ne 0
    printf '%s\n' 'Provide --artifacts-dir, --expected-manifest-sha256, --credentials-dir and --operator-uid.' >&2
    exit 2
end
if test (/usr/bin/id -u) -ne 0
    printf '%s\n' 'Installation requires root. Review the prepared artifacts before running this installer.' >&2
    exit 1
end
if not string match -rq '^[1-9][0-9]{0,8}$' -- "$_flag_operator_uid"
    printf '%s\n' 'Invalid operator UID.' >&2
    exit 2
end
if test "$_flag_operator_uid" -ge 62000; and test "$_flag_operator_uid" -le 62999
    printf '%s\n' 'Operator UID falls inside the reserved account range.' >&2
    exit 2
end
set -l artifacts (path resolve "$_flag_artifacts_dir")
set -l credentials (path resolve "$_flag_credentials_dir")
set -l installation '/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox'
set -l configuration '/Library/Application Support/OpenShellAppSandbox'
set -l runtime /private/var/lib/os-asb/run
set -l homes /private/var/lib/openshell-appsandbox/homes
set -l active_service /Library/LaunchDaemons/com.nvidia.openshell.appsandbox.plist
set -l service "$configuration/com.nvidia.openshell.appsandbox.plist.disabled"

# A second install needs an explicit maintenance procedure. Never overwrite a
# live helper or remove its account leases during an install retry.
for destination in "$installation" "$configuration" /private/var/lib/os-asb /private/var/lib/openshell-appsandbox "$active_service"
    if test -e "$destination"; or test -L "$destination"
        printf 'Destination already exists; inspect the installation before updating: %s\n' "$destination" >&2
        exit 1
    end
end
set -l native_programs appsandbox-helper appsandbox-supervisor appsandbox-preflight-control assurance-probe assurance-ls assurance-capabilities openshell-driver-appsandbox
appsandbox_verify_artifact_manifest "$artifacts" "$_flag_expected_manifest_sha256"
or exit 1
for name in ca.crt client.crt client.key.fixture
    if not test -f "$credentials/$name"; or test -L "$credentials/$name"
        printf 'Missing regular credential: %s\n' "$credentials/$name" >&2
        exit 1
    end
end
for name in AppSandboxRunner.app AssuranceHandler.app
    /usr/bin/codesign --verify --deep --strict "$artifacts/$name"
    or exit 1
end
for name in appsandbox-preflight-control assurance-probe assurance-ls assurance-capabilities
    /usr/bin/codesign --verify --strict "$artifacts/$name"
    or exit 1
end

# Check ownership, modes, symlinks and ACLs before the first destination write.
# The guard never removes an ACL or changes a system parent's permissions.
for parent in / /Library /Library/PrivilegedHelperTools '/Library/Application Support' /Library/LaunchDaemons /private /private/var /private/var/lib
    appsandbox_check_install_parent "$parent"
    or exit 1
end
# Keep copied source bytes inaccessible until the root-owned copies have been
# checked. A copy-time source swap cannot expose unverified bytes or reach the
# privileged configure invocation; failure leaves private files for inspection.
/usr/bin/install -d -o root -g wheel -m 0700 "$installation"
or exit 1
/usr/bin/install -d -o root -g wheel -m 0755 "$configuration"
or exit 1
/usr/bin/install -d -o root -g wheel -m 0711 "$configuration/state" "$configuration/state/leases" /private/var/lib/os-asb "$runtime" "$runtime/leases" /private/var/lib/openshell-appsandbox "$homes"
or exit 1
/usr/bin/install -d -o root -g wheel -m 0700 "$configuration/tls"
or exit 1
for name in $native_programs
    /usr/bin/install -o root -g wheel -m 0755 "$artifacts/$name" "$installation/$name"
    or exit 1
end
/usr/bin/install -o root -g wheel -m 0644 "$artifacts/artifacts-sha256.txt" "$installation/artifacts-sha256.txt"
or exit 1
for name in AppSandboxRunner.app AssuranceHandler.app
    /usr/bin/ditto --noacl --norsrc --noextattr "$artifacts/$name" "$installation/$name"
    or exit 1
    appsandbox_require_bundle "$installation/$name"
    or exit 1
    /usr/sbin/chown -RP root:wheel "$installation/$name"
    or exit 1
    appsandbox_public_bundle_modes apply "$installation/$name"
    or exit 1
    /usr/bin/codesign --verify --deep --strict "$installation/$name"
    or exit 1
end
for name in ca.crt client.crt client.key.fixture
    /usr/bin/install -o root -g wheel -m 0600 "$credentials/$name" "$configuration/tls/$name"
    or exit 1
end
appsandbox_verify_artifact_manifest "$installation" "$_flag_expected_manifest_sha256"
or exit 1
/bin/chmod 0755 "$installation"
or exit 1
"$installation/appsandbox-helper" configure --operator-uid "$_flag_operator_uid"
or exit 1

# Keep the service definition outside LaunchDaemons even on interruption. A
# separate deployment procedure owns service startup and never needs a move
# through an auto-loaded directory during installation.
printf '%s\n' \
    '<?xml version="1.0" encoding="UTF-8"?>' \
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
    '<plist version="1.0"><dict>' \
    '  <key>Label</key><string>com.nvidia.openshell.appsandbox</string>' \
    '  <key>ProgramArguments</key><array>' \
    '    <string>/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox/appsandbox-helper</string>' \
    '    <string>serve</string>' \
    '  </array>' \
    '  <key>UserName</key><string>root</string>' \
    '  <key>GroupName</key><string>wheel</string>' \
    '  <key>RunAtLoad</key><true/>' \
    '  <key>KeepAlive</key><true/>' \
    '  <key>Umask</key><integer>63</integer>' \
    '  <key>StandardOutPath</key><string>/Library/Application Support/OpenShellAppSandbox/state/helper.log</string>' \
    '  <key>StandardErrorPath</key><string>/Library/Application Support/OpenShellAppSandbox/state/helper.log</string>' \
    '</dict></plist>' >"$service"
or exit 1
/usr/sbin/chown root:wheel "$service"
and /bin/chmod 0644 "$service"
and /usr/bin/plutil -lint "$service"
or exit 1
printf '%s\n' 'Helper installed and configuration validated. No service was started and no account was created.'
printf 'Prepared service: %s\n' "$service"
