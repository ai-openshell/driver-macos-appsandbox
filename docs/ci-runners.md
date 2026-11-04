<!-- rumdl-disable MD013 -->

# macOS CI runner eligibility

GitHub-hosted Apple silicon runners are available to this repository for
builds and rootless tests. Installed App Sandbox qualification also requires
fully enabled SIP, a sealed system volume, Full Disk Access for the exact
helper build, and the required live probes.

## Direct hosted-runner investigation, 2026-11-04

The read-only `macos-runner-probe.yml` workflow allocated both larger runners
and recorded their actual protection state:

| Runner | macOS | Architecture | SIP | Evidence |
|---|---|---|---|---|
| `macos-15-xlarge` | 15.8.2 (24H232) | arm64 | Disabled | [Probe 41784667775](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/41784667775) |
| `macos-26-xlarge` | 26.6.2 (25G83) | arm64 | Disabled | [Probe 41784674125](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/41784674125) |

Both reported authenticated-root protection enabled. SIP alone prevents them
from qualifying. No driver was installed or qualified by these probes. The
standard hosted runner matrix also demonstrated qualification refusal with SIP
disabled in [run 41780479372](https://github.com/ai-openshell/driver-macos-appsandbox/actions/runs/41780479372).
Keep the production qualification gates enabled on every runner.

Runner images change. Repeat the probe before relying on another image's
protection state. GitHub documents the available [larger runner labels](https://docs.github.com/en/actions/reference/runners/larger-runners).

## A host for installed acceptance

Use an administered SIP-enabled Apple silicon host with the verified release
already installed, its exact FDA grant, the operator services running and
Command Line Tools for the optional compilation/budget checks. The
`installed-release.yml` workflow checks the installed artifacts and running
gateway before testing. Its label is `openshell-appsandbox-qualified`; its
schedule remains disabled unless explicitly enabled by a repository variable.

A one-job local runner can be registered at repository scope using GitHub's
[`--ephemeral` mode](https://docs.github.com/en/actions/reference/runners/self-hosted-runners#ephemeral-runners-for-autoscaling).
It unregisters after one job. This executes repository code as the operator's
macOS user and requires that host owner's authorization. Restrict this use to
trusted manual workflows; retain the absence of a PR trigger. Registration on
the existing qualification Mac provides CI integration for that host. Wider
macOS coverage requires another qualified host.

At investigation time the repository runner inventory was empty. Organization
runner-pool availability remains unknown: the organization inventory endpoints
returned HTTP 403 and requested organization-runner permissions. An organization
administrator can identify and share an appropriate managed Mac with this repo.
