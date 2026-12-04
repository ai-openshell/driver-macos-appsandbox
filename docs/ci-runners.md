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

Once this repository is public, the missing PR trigger in `installed-release.yml` no longer protects a registered runner by itself. A pull request from a fork runs the workflow files in the fork, so it can add a workflow that asks for the `openshell-appsandbox-qualified` label. GitHub advises against [self-hosted runners on public repositories](https://docs.github.com/en/actions/reference/security/secure-use#hardening-for-self-hosted-runners) for this reason. Register the runner only for the one job with `--ephemeral`, as above, and set the repository to require approval before workflows from outside contributors run. A runner that stays registered belongs in an organization runner group that is limited to this workflow.

At investigation time the repository runner inventory was empty. Organization
runner-pool availability remains unknown: the organization inventory endpoints
returned HTTP 403 and requested organization-runner permissions. An organization
administrator can identify and share an appropriate managed Mac with this repo.

## Completed one-job installed acceptance

With the owner's explicit authorization, the existing physical qualification
Mac ran installed acceptance as workflow run 41788804225
on 2026-11-04, using immutable tag `v0.1.0-alpha.5`
(`7172c4ffe25ce48abde8ce7545e70ca502e24be2`). The official arm64 runner 2.338.2
was checksum-verified and configured at repository scope with `--ephemeral`
and `--disableupdate`, without installing a service.

The job downloaded and attested the published bundle, verified the installed
artifacts and running gateway, qualified macOS 26.7.1 (25G241), and passed two
lifecycle repetitions plus network/toolchain/sampled-budget parity. All test
accounts and processes were removed, and the existing sandbox was preserved.
The [receipt](https://github.com/ai-openshell/driver-macos-appsandbox/releases/download/v0.1.0-alpha.5/installed-ci-acceptance-v0.1.0-alpha.5.json) is attached to the Alpha5 release. The workflow run, its logs and its uploaded artifact were deleted before this repository became public, so the run page no longer resolves.

After that single job succeeded, the runner removed its registration and
credential configuration and exited. The repository API returned zero runners;
no listener or worker remained. The schedule stays disabled. This CI result
uses the same physical Mac as local acceptance and retains that host scope.
