#!/bin/bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Print an MDM privacy preferences (PPPC) profile that grants the installed
# helper Full Disk Access. Ad hoc profiles match one build. Developer ID
# profiles match the verified helper identifier and the requested Apple team.
set -euo pipefail

usage() {
    printf '%s\n' \
        'Usage: fda-profile.sh --helper PATH [--developer-id-team TEAM_ID] [--output FILE]' \
        'PATH is the appsandbox-helper in the candidate you are about to install.' \
        'The default profile uses the ad hoc candidate'"'"'s code hash.' \
        '--developer-id-team requires the candidate to match that Developer ID team.'
}

usage_error() {
    printf '%s: %s\n' "${0##*/}" "$1" >&2
    exit 2
}

helper=""
output=""
developer_id_team=""
developer_id_mode=0
while [ $# -gt 0 ]; do
    case $1 in
        -h | --help) usage; exit 0 ;;
        --helper) [ $# -ge 2 ] || usage_error "$1 needs a value"; helper=$2; shift ;;
        --helper=*) helper=${1#*=} ;;
        --developer-id-team) [ $# -ge 2 ] || usage_error "$1 needs a value"; developer_id_team=$2; developer_id_mode=1; shift ;;
        --developer-id-team=*) developer_id_team=${1#*=}; developer_id_mode=1 ;;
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

if [ "$developer_id_mode" -eq 1 ]; then
    [[ $developer_id_team =~ ^[A-Z0-9]{10}$ ]] || usage_error 'expected a 10-character Apple Developer Team ID'
    # Apple TN3127 describes the Developer ID issuer and Application leaf OIDs.
    requirement='anchor apple generic and identifier "com.nvidia.openshell.appsandbox.helper"'
    requirement+=' and certificate 1[field.1.2.840.113635.100.6.2.6] exists'
    requirement+=' and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
    requirement+=" and certificate leaf[subject.OU] = \"$developer_id_team\""
    description='Matches the helper signed by the specified Developer ID team.'
else
    # codesign displays an ad hoc requirement as `designated => cdhash H"<hex>"`.
    requirement=$(/usr/bin/codesign -d -r- "$helper" 2>&1 | /usr/bin/sed -n 's/^# *designated => //p')
    cdhash_pattern='^cdhash H"[[:xdigit:]]{40}"$'
    if [[ ! $requirement =~ $cdhash_pattern ]]; then
        printf '%s\n' 'Expected an ad hoc signature. For a Developer ID helper, specify --developer-id-team.' >&2
        exit 1
    fi
    description='Names one build by its code hash.'
fi
/usr/bin/codesign --verify --strict -R "=$requirement" "$helper"
requirement_xml=$(printf '%s\n' "$requirement" | /usr/bin/sed 's/\&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g')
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
    <key>PayloadDescription</key><string>Lets the root helper delete sandbox accounts. ${description}</string>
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
                        <key>CodeRequirement</key><string>${requirement_xml}</string>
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
