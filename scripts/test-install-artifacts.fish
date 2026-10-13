#!/usr/bin/env fish

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# These are inert file fixtures. The test never invokes an installer, product,
# codesign, a root command, or any application registration API. The root-run
# helper-admin.sh and artifact-guard.fish must agree on every fixture.
source (status dirname)/artifact-guard.fish
or exit 1
set -g helper_admin (path resolve (status dirname))/helper-admin.sh
function require_both --argument-names root
    appsandbox_require_installation_artifacts "$root"
    set -l fish_status $status
    /usr/bin/env APPSANDBOX_HELPER_ADMIN_LIBRARY=1 /bin/sh -c '. "$0" && "$@"' $helper_admin \
        appsandbox_require_installation_artifacts "$root"
    set -l sh_status $status
    if test "$fish_status" != "$sh_status"
        printf 'Artifact checks disagree: fish=%s sh=%s\n' "$fish_status" "$sh_status" >&2
        exit 1
    end
    return $sh_status
end
set -g appsandbox_artifact_fixture (/usr/bin/mktemp -d /private/tmp/appsandbox-artifact-guard.XXXXXX)
or exit 1
function remove_appsandbox_artifact_fixture --on-event fish_exit
    /bin/rm -rf -- "$appsandbox_artifact_fixture"
end
set -l fixture "$appsandbox_artifact_fixture"
/bin/mkdir -p "$fixture/AppSandboxRunner.app/Contents/MacOS" "$fixture/AssuranceHandler.app/Contents/MacOS"
or exit 1
for bundle in AppSandboxRunner.app AssuranceHandler.app
    printf '%s\n' 'inert bundle metadata' > "$fixture/$bundle/Contents/Info.plist"
    or exit 1
end
for name in appsandbox-helper appsandbox-supervisor appsandbox-preflight-control assurance-probe assurance-ls assurance-capabilities openshell-driver-appsandbox
    printf '%s\n' 'inert executable fixture' > "$fixture/$name"
    and /bin/chmod 0755 "$fixture/$name"
    or exit 1
end
for name in runner helper AssuranceProbe AssuranceLS AssuranceCapabilities
    printf '%s\n' 'inert executable fixture' > "$fixture/AppSandboxRunner.app/Contents/MacOS/$name"
    and /bin/chmod 0755 "$fixture/AppSandboxRunner.app/Contents/MacOS/$name"
    or exit 1
end
printf '%s\n' 'inert executable fixture' > "$fixture/AssuranceHandler.app/Contents/MacOS/AssuranceHandler"
and /bin/chmod 0755 "$fixture/AssuranceHandler.app/Contents/MacOS/AssuranceHandler"
or exit 1
require_both "$fixture"
or exit 1

# Every assurance artifact is required before installation reaches its first
# destination write. Test each missing file against that exact shared guard.
for name in assurance-probe assurance-ls assurance-capabilities \
        AppSandboxRunner.app/Contents/MacOS/AssuranceProbe \
        AppSandboxRunner.app/Contents/MacOS/AssuranceLS \
        AppSandboxRunner.app/Contents/MacOS/AssuranceCapabilities \
        AssuranceHandler.app/Contents/MacOS/AssuranceHandler
    /bin/mv "$fixture/$name" "$fixture/missing-artifact"
    or exit 1
    if require_both "$fixture" 2>/dev/null
        printf 'Accepted incomplete assurance installation: %s\n' "$name" >&2
        exit 1
    end
    /bin/mv "$fixture/missing-artifact" "$fixture/$name"
    or exit 1
end

/bin/ln -s /bin/sh "$fixture/AppSandboxRunner.app/Contents/MacOS/unexpected"
or exit 1
if require_both "$fixture" 2>/dev/null
    printf '%s\n' 'Accepted symlink inside runner bundle.' >&2
    exit 1
end
/bin/rm "$fixture/AppSandboxRunner.app/Contents/MacOS/unexpected"
or exit 1
/usr/bin/mkfifo "$fixture/AssuranceHandler.app/Contents/unexpected"
or exit 1
if require_both "$fixture" 2>/dev/null
    printf '%s\n' 'Accepted special file inside handler bundle.' >&2
    exit 1
end
/bin/rm "$fixture/AssuranceHandler.app/Contents/unexpected"
or exit 1
require_both "$fixture"
or exit 1
printf '%s\n' 'Complete artifacts, missing assurance members, symlink and special-file checks passed.'
