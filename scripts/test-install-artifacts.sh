#!/bin/bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# These are inert file fixtures. The test never invokes an installer, product,
# codesign, a root command, or any application registration API. The root-run
# helper-admin.sh and artifact-guard.sh must agree on every fixture.
set -euo pipefail
scripts=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/artifact-guard.sh
source "$scripts/artifact-guard.sh" || exit 1
helper_admin=$scripts/helper-admin.sh
require_both() {
    local root=$1 bash_status=0 sh_status=0
    appsandbox_require_installation_artifacts "$root" || bash_status=$?
    # shellcheck disable=SC2016 # $0 and $@ expand in the inner shell.
    /usr/bin/env APPSANDBOX_HELPER_ADMIN_LIBRARY=1 /bin/sh -c '. "$0" && "$@"' "$helper_admin" \
        appsandbox_require_installation_artifacts "$root" || sh_status=$?
    if [ "$bash_status" != "$sh_status" ]; then
        printf 'Artifact checks disagree: bash=%s sh=%s\n' "$bash_status" "$sh_status" >&2
        exit 1
    fi
    return "$sh_status"
}
appsandbox_artifact_fixture=$(/usr/bin/mktemp -d /private/tmp/appsandbox-artifact-guard.XXXXXX) || exit 1
trap '/bin/rm -rf -- "$appsandbox_artifact_fixture"' EXIT
fixture=$appsandbox_artifact_fixture
/bin/mkdir -p "$fixture/AppSandboxRunner.app/Contents/MacOS" "$fixture/AssuranceHandler.app/Contents/MacOS" || exit 1
for bundle in AppSandboxRunner.app AssuranceHandler.app; do
    printf '%s\n' 'inert bundle metadata' >"$fixture/$bundle/Contents/Info.plist" || exit 1
done
for name in appsandbox-helper appsandbox-supervisor appsandbox-preflight-control assurance-probe assurance-ls assurance-capabilities openshell-driver-appsandbox; do
    { printf '%s\n' 'inert executable fixture' >"$fixture/$name" &&
        /bin/chmod 0755 "$fixture/$name"; } || exit 1
done
for name in runner helper realpath appsandbox-sftp AssuranceProbe AssuranceLS AssuranceCapabilities; do
    { printf '%s\n' 'inert executable fixture' >"$fixture/AppSandboxRunner.app/Contents/MacOS/$name" &&
        /bin/chmod 0755 "$fixture/AppSandboxRunner.app/Contents/MacOS/$name"; } || exit 1
done
{ printf '%s\n' 'inert executable fixture' >"$fixture/AssuranceHandler.app/Contents/MacOS/AssuranceHandler" &&
    /bin/chmod 0755 "$fixture/AssuranceHandler.app/Contents/MacOS/AssuranceHandler"; } || exit 1
require_both "$fixture" || exit 1

# Every assurance artifact is required before installation reaches its first
# destination write. Test each missing file against that exact shared guard.
for name in assurance-probe assurance-ls assurance-capabilities \
    AppSandboxRunner.app/Contents/MacOS/realpath \
    AppSandboxRunner.app/Contents/MacOS/appsandbox-sftp \
    AppSandboxRunner.app/Contents/MacOS/AssuranceProbe \
    AppSandboxRunner.app/Contents/MacOS/AssuranceLS \
    AppSandboxRunner.app/Contents/MacOS/AssuranceCapabilities \
    AssuranceHandler.app/Contents/MacOS/AssuranceHandler; do
    /bin/mv "$fixture/$name" "$fixture/missing-artifact" || exit 1
    if require_both "$fixture" 2>/dev/null; then
        printf 'Accepted incomplete assurance installation: %s\n' "$name" >&2
        exit 1
    fi
    /bin/mv "$fixture/missing-artifact" "$fixture/$name" || exit 1
done

/bin/ln -s /bin/sh "$fixture/AppSandboxRunner.app/Contents/MacOS/unexpected" || exit 1
if require_both "$fixture" 2>/dev/null; then
    printf '%s\n' 'Accepted symlink inside runner bundle.' >&2
    exit 1
fi
/bin/rm "$fixture/AppSandboxRunner.app/Contents/MacOS/unexpected" || exit 1
/usr/bin/mkfifo "$fixture/AssuranceHandler.app/Contents/unexpected" || exit 1
if require_both "$fixture" 2>/dev/null; then
    printf '%s\n' 'Accepted special file inside handler bundle.' >&2
    exit 1
fi
/bin/rm "$fixture/AssuranceHandler.app/Contents/unexpected" || exit 1
require_both "$fixture" || exit 1
printf '%s\n' 'Complete artifacts, missing assurance members, symlink and special-file checks passed.'
