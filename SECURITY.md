<!-- rumdl-disable MD013 -->

# Security Policy

## Reporting a vulnerability

Report vulnerabilities in the OpenShell App Sandbox driver privately through [ai-openshell/openshell's private reporting form](https://github.com/ai-openshell/openshell/security/advisories/new) and name `ai-openshell/driver-macos-appsandbox` as the affected component. Do not disclose vulnerabilities in public issues, discussions, or pull requests.

The OpenShell security policy applies to this repository: the [report template, review process, and coordinated disclosure](https://github.com/ai-openshell/openshell/blob/main/SECURITY.md) are the same. Private reporting directly on this repository will be enabled once its process is set up; until then, use the form above.

## What to include for this driver

The OpenShell report template asks for the tested version and the environment. For this driver, that means:

- The release tag you installed, or the driver commit and `UPSTREAM_REVISION` for a source build.
- The macOS version and build from `sw_vers`.
- The sandbox policy and the `openshell` command that created the sandbox, with secrets removed.
- Whether you reproduced the problem on an installed release, or found it by reading the code.

## Known limits

Read the [security model](docs/security-model.md) before you report. It describes what the driver protects, what the operator account and the root helper can do, and the [accepted limitations](docs/security-model.md#accepted-limitations). A report about an accepted limitation is still useful when it shows an impact that the security model doesn't describe.

## Supported versions

The driver is in alpha and has one release line. Security fixes ship in the next prerelease, and earlier prereleases don't get backports. Upgrade to the newest [published release](https://github.com/ai-openshell/driver-macos-appsandbox/releases).
