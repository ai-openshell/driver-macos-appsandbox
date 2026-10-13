#!/usr/bin/env fish

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Build artifacts only. Installation, outer-bundle signing, handler registration,
# execution, and qualification belong to the reviewed installer/collector.
argparse h/help 'output-dir=' 'signing-identity=' -- $argv
or exit 2
if set -q _flag_help
    printf '%s\n' \
        'Usage: build-assurance-probes.fish --output-dir ABSOLUTE_PATH [--signing-identity ID]' \
        'Default signing identity is ad hoc (-). No service or handler is started.'
    exit 0
end
if not set -q _flag_output_dir; or test (count $argv) -ne 0; or not string match -q '/*' -- "$_flag_output_dir"
    printf '%s\n' 'An absolute --output-dir is required.' >&2
    exit 2
end
set -l root (path resolve (status dirname)/..)
set -l output (path resolve "$_flag_output_dir")
if test "$output" = /; or test "$output" = "$root"; or test -e "$output"
    printf '%s\n' 'Use a new output directory; existing artifacts are never overwritten.' >&2
    exit 2
end
set -l identity '-'
if set -q _flag_signing_identity
    set identity "$_flag_signing_identity"
end
mkdir -p "$output/AssuranceHandler.app/Contents/MacOS"
or exit 1

/usr/bin/clang -std=c11 -D_DARWIN_C_SOURCE -O2 -Wall -Wextra -Werror \
    -fstack-protector-strong "$root/src/assurance_probe.c" -lbsm -o "$output/assurance-probe"
or exit 1
/usr/bin/clang -std=c11 -D_DARWIN_C_SOURCE -O2 -Wall -Wextra -Werror \
    -fstack-protector-strong "$root/src/assurance_capabilities.c" -lbsm -o "$output/assurance-capabilities"
or exit 1
/usr/bin/clang -fobjc-arc -O2 -Wall -Wextra -Werror -fstack-protector-strong \
    "$root/src/assurance_ls.m" -framework AppKit -framework CoreServices -o "$output/assurance-ls"
or exit 1
/usr/bin/clang -fobjc-arc -O2 -Wall -Wextra -Werror -fstack-protector-strong \
    "$root/src/assurance_handler.m" -framework AppKit -o "$output/AssuranceHandler.app/Contents/MacOS/AssuranceHandler"
or exit 1
cp "$output/assurance-probe" "$output/AssuranceProbe"
or exit 1
cp "$output/assurance-ls" "$output/AssuranceLS"
or exit 1
cp "$output/assurance-capabilities" "$output/AssuranceCapabilities"
or exit 1

printf '%s\n' \
    '<?xml version="1.0" encoding="UTF-8"?>' \
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
    '<plist version="1.0"><dict>' \
    '<key>CFBundleIdentifier</key><string>com.nvidia.openshell.assurance-handler</string>' \
    '<key>CFBundleExecutable</key><string>AssuranceHandler</string>' \
    '<key>CFBundlePackageType</key><string>APPL</string>' \
    '<key>CFBundleVersion</key><string>1</string>' \
    '<key>LSUIElement</key><true/>' \
    '<key>CFBundleURLTypes</key><array><dict>' \
    '<key>CFBundleURLName</key><string>Owned OpenShell assurance nonce</string>' \
    '<key>CFBundleURLSchemes</key><array><string>openshell-assurance-v1-c8d67f7a</string></array>' \
    '</dict></array></dict></plist>' >"$output/AssuranceHandler.app/Contents/Info.plist"
or exit 1
for executable in assurance-probe assurance-ls assurance-capabilities AssuranceHandler.app
    /usr/bin/codesign --force --sign "$identity" --timestamp=none "$output/$executable"
    or exit 1
end
for executable in AssuranceProbe AssuranceLS AssuranceCapabilities
    # An empty entitlement dictionary preserves the parent's actual sandbox
    # without requesting Apple's separately compiled inheritance profile.
    /usr/bin/codesign --force --sign "$identity" --timestamp=none \
        --identifier "$executable" --entitlements "$root/helper-entitlements.plist" "$output/$executable"
    or exit 1
end
for executable in assurance-probe assurance-ls assurance-capabilities AssuranceProbe AssuranceLS AssuranceCapabilities AssuranceHandler.app
    /usr/bin/codesign --verify --strict "$output/$executable"
    or exit 1
end
printf 'Assurance artifacts prepared at %s\n' "$output"
