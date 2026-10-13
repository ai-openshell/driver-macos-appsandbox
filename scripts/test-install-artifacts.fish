#!/usr/bin/env fish

# These are inert file fixtures. The test never invokes an installer, product,
# codesign, a root command, or any application registration API.
source (status dirname)/artifact-guard.fish
or exit 1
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
appsandbox_require_installation_artifacts "$fixture"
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
    if appsandbox_require_installation_artifacts "$fixture" 2>/dev/null
        printf 'Accepted incomplete assurance installation: %s\n' "$name" >&2
        exit 1
    end
    /bin/mv "$fixture/missing-artifact" "$fixture/$name"
    or exit 1
end

/bin/ln -s /bin/sh "$fixture/AppSandboxRunner.app/Contents/MacOS/unexpected"
or exit 1
if appsandbox_require_installation_artifacts "$fixture" 2>/dev/null
    printf '%s\n' 'Accepted symlink inside runner bundle.' >&2
    exit 1
end
/bin/rm "$fixture/AppSandboxRunner.app/Contents/MacOS/unexpected"
or exit 1
/usr/bin/mkfifo "$fixture/AssuranceHandler.app/Contents/unexpected"
or exit 1
if appsandbox_require_installation_artifacts "$fixture" 2>/dev/null
    printf '%s\n' 'Accepted special file inside handler bundle.' >&2
    exit 1
end
/bin/rm "$fixture/AssuranceHandler.app/Contents/unexpected"
or exit 1
appsandbox_require_installation_artifacts "$fixture"
or exit 1
printf '%s\n' 'Complete artifacts, missing assurance members, symlink and special-file checks passed.'
