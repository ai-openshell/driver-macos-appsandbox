#!/bin/bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Print an MDM privacy preferences (PPPC) profile that grants the installed
# helper Full Disk Access. An ad hoc signed build's code requirement is its
# exact code directory hash, so the profile names one build: generate it again
# for every candidate and deploy it before the upgrade. The output is an
# unsigned .mobileconfig for your MDM to import; this script installs nothing.
set -euo pipefail

usage() {
    printf '%s\n' \
        'Usage: fda-profile.sh --helper PATH [--output FILE]' \
        'PATH is the appsandbox-helper in the candidate you are about to install.' \
        'The profile names the installed path /Library/PrivilegedHelperTools/' \
        'com.nvidia.openshell.appsandbox/appsandbox-helper with the candidate'"'"'s code hash.'
}

usage_error() {
    printf '%s: %s\n' "${0##*/}" "$1" >&2
    exit 2
}

helper=""
output=""
while [ $# -gt 0 ]; do
    case $1 in
        -h | --help) usage; exit 0 ;;
        --helper) [ $# -ge 2 ] || usage_error "$1 needs a value"; helper=$2; shift ;;
        --helper=*) helper=${1#*=} ;;
        --output) [ $# -ge 2 ] || usage_error "$1 needs a value"; output=$2; shift ;;
        --output=*) output=${1#*=} ;;
        *) usage_error "unknown argument $1" ;;
    esac
    shift
done
[ -n "$helper" ] || { usage >&2; exit 2; }
if [ ! -f "$helper" ] || [ -L "$helper" ]; then
    usage_error "not a regular file: $helper"
fi

# codesign -dr prints `designated => cdhash H"<hex>"` for an ad hoc signature.
requirement=$(/usr/bin/codesign -d -r- "$helper" 2>&1 | /usr/bin/sed -n 's/^# *designated => //p')
case $requirement in
    'cdhash H"'*'"') ;;
    *)
        printf '%s: expected an ad hoc signature with a cdhash requirement, got: %s\n' "${0##*/}" "${requirement:-none}" >&2
        printf '%s\n' 'A Developer ID signed helper needs a requirement built from its team identifier instead.' >&2
        exit 1
        ;;
esac
installed=/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox/appsandbox-helper
payload_uuid=$(/usr/bin/uuidgen)
profile_uuid=$(/usr/bin/uuidgen)

profile=$(cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadType</key><string>Configuration</string>
    <key>PayloadVersion</key><integer>1</integer>
    <key>PayloadIdentifier</key><string>com.nvidia.openshell.appsandbox.fda.${profile_uuid}</string>
    <key>PayloadUUID</key><string>${profile_uuid}</string>
    <key>PayloadDisplayName</key><string>OpenShell App Sandbox helper: Full Disk Access</string>
    <key>PayloadDescription</key><string>Lets the root helper delete sandbox accounts. Names one build by its code hash.</string>
    <key>PayloadOrganization</key><string>OpenShell App Sandbox</string>
    <key>PayloadScope</key><string>System</string>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>PayloadType</key><string>com.apple.TCC.configuration-profile-policy</string>
            <key>PayloadVersion</key><integer>1</integer>
            <key>PayloadIdentifier</key><string>com.nvidia.openshell.appsandbox.fda.payload.${payload_uuid}</string>
            <key>PayloadUUID</key><string>${payload_uuid}</string>
            <key>PayloadDisplayName</key><string>Privacy Preferences Policy Control</string>
            <key>Services</key>
            <dict>
                <key>SystemPolicyAllFiles</key>
                <array>
                    <dict>
                        <key>Identifier</key><string>${installed}</string>
                        <key>IdentifierType</key><string>path</string>
                        <key>CodeRequirement</key><string>${requirement//\"/&quot;}</string>
                        <key>Authorization</key><string>Allow</string>
                        <key>Comment</key><string>appsandbox-helper</string>
                    </dict>
                </array>
            </dict>
        </dict>
    </array>
</dict>
</plist>
EOF
)

if [ -n "$output" ]; then
    printf '%s\n' "$profile" > "$output"
    /usr/bin/plutil -lint "$output" >&2
else
    printf '%s\n' "$profile"
fi
