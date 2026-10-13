#!/usr/bin/env fish
# Keep every build product in this experiment; no installed binary is modified.
set -l root (path resolve (path dirname (status filename)))
mkdir -p $root/build/AppSandboxProbe.app/Contents/MacOS
or exit 1
xcrun clang -O2 -Wall -Wextra -Werror $root/src/probe.c -o $root/build/probe-native
or exit 1
cp $root/build/probe-native $root/build/AppSandboxProbe.app/Contents/MacOS/probe
or exit 1
cp $root/build/probe-native $root/build/AppSandboxProbe.app/Contents/MacOS/helper
or exit 1
cp $root/Info.plist $root/build/AppSandboxProbe.app/Contents/Info.plist
or exit 1
codesign --force --sign - --identifier com.nvidia.openshell.appsandbox.probe $root/build/probe-native
or exit 1
codesign --force --sign - --entitlements $root/helper-entitlements.plist $root/build/AppSandboxProbe.app/Contents/MacOS/helper
or exit 1
codesign --force --sign - --entitlements $root/entitlements.plist $root/build/AppSandboxProbe.app
or exit 1
codesign --verify --strict --verbose=2 $root/build/AppSandboxProbe.app
or exit 1
