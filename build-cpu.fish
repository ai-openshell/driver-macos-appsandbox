#!/usr/bin/env fish
# The same native executable is copied into the signed app before signing.
set -l root (path resolve (path dirname (status filename)))
set -l app $root/build/AppSandboxCPU.app
mkdir -p $app/Contents/MacOS
or exit 1
xcrun clang -O2 -Wall -Wextra -Werror $root/src/cpu_workload.c -o $root/build/cpu-native
or exit 1
cp $root/build/cpu-native $app/Contents/MacOS/probe
or exit 1
cp $root/Info.plist $app/Contents/Info.plist
or exit 1
plutil -replace CFBundleIdentifier -string com.nvidia.openshell.appsandbox.cpu $app/Contents/Info.plist
or exit 1
codesign --force --sign - --identifier com.nvidia.openshell.appsandbox.cpu $root/build/cpu-native
or exit 1
codesign --force --sign - --entitlements $root/entitlements.plist $app
or exit 1
codesign --verify --strict $app
