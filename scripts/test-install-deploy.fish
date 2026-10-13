#!/usr/bin/env fish
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Check the deploy/ templates that setup-operator.fish renders. Nothing is
# loaded into launchd; the log wrapper runs against /bin/echo in a temporary
# directory.
set -l deploy (path resolve (status dirname)/../deploy)
function fail
    printf 'test-install-deploy: %s\n' $argv >&2
    exit 1
end
set -g deploy_fixture (/usr/bin/mktemp -d /private/tmp/appsandbox-deploy.XXXXXX)
or exit 1
function remove_deploy_fixture --on-event fish_exit
    /bin/rm -rf -- "$deploy_fixture"
end

# setup-operator.fish fills exactly these placeholders.
set -l known @COMPUTE_SOCKET@ @GATEWAY_BIN@ @LOG_DIR@ @PORT@ @STATE_DIR@ @TLS_DIR@
for template in $deploy/gateway.toml.example $deploy/*.plist
    for placeholder in (string match -rag '(@[A-Z_]+@)' <$template)
        contains -- $placeholder $known
        or fail "unknown placeholder $placeholder in $template"
    end
end

for label in com.nvidia.openshell.appsandbox.driver com.nvidia.openshell.appsandbox.gateway
    set -l plist $deploy/$label.plist
    /usr/bin/plutil -lint $plist >/dev/null
    or fail "invalid plist: $plist"
    test (/usr/bin/plutil -extract Label raw -o - $plist) = $label
    and test (/usr/bin/plutil -extract ThrottleInterval raw -o - $plist) = 30
    or fail "unexpected Label or ThrottleInterval: $plist"

    # The wrapper appends output, rotates an oversized log once at start, and
    # execs the program with its remaining arguments unchanged.
    set -l wrapper (/usr/bin/plutil -extract ProgramArguments.2 raw -o - $plist | string collect)
    set -l log $deploy_fixture/$label.log
    /bin/sh -c $wrapper name $log /bin/echo 'a b' '${workspace}'
    or fail "wrapper failed: $plist"
    test (string collect <$log) = 'a b ${workspace}'
    or fail "wrapper changed arguments: $plist"
    /usr/bin/head -c 10485761 /dev/zero >$log
    /bin/sh -c $wrapper name $log /bin/echo next
    test -f $log.1; and test (string collect <$log) = next
    or fail "wrapper did not rotate an oversized log: $plist"
end
printf '%s\n' 'deploy templates, placeholders and LaunchAgent log wrappers passed.'
