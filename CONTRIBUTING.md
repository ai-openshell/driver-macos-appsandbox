<!-- rumdl-disable MD013 -->

# Contributing to the OpenShell App Sandbox driver

This repository builds an out-of-tree OpenShell compute driver for macOS. It depends on the OpenShell commit pinned in `UPSTREAM_REVISION`, kept as a verified pristine snapshot. Native-only supervisor additions are tracked in `patches/OpenShell` and applied reproducibly to a separate dependency tree. See the [parity matrix](docs/parity.md) for remaining upstream contract gaps.

## Project governance

This repository follows the governance of the [OpenShell](https://github.com/ai-openshell/openshell) project:

- [GOVERNANCE.md](https://github.com/ai-openshell/openshell/blob/main/GOVERNANCE.md) describes the contributor roles and how the project makes decisions. [MAINTAINERS.md](https://github.com/ai-openshell/openshell/blob/main/MAINTAINERS.md) lists the maintainers.
- Everyone who takes part follows the [CNCF Code of Conduct](https://github.com/cncf/foundation/blob/main/code-of-conduct.md). OpenShell's [CODE_OF_CONDUCT.md](https://github.com/ai-openshell/openshell/blob/main/CODE_OF_CONDUCT.md) says where to report a violation.
- OpenShell's [AI usage rules](https://github.com/ai-openshell/openshell/blob/main/CONTRIBUTING.md#ai-usage) apply. You can use an agent to write code, but you must understand every change you submit and be able to explain it without the agent.
- [CODEOWNERS](https://github.com/ai-openshell/driver-macos-appsandbox/blob/v1alpha1/.github/CODEOWNERS) names the teams that review changes here.

Ask questions in [OpenShell Discussions](https://github.com/ai-openshell/openshell/discussions) or in `#openshell-dev` on [CNCF Slack](https://slack.cncf.io/).

## Before you open a change

- Report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in issues or pull requests.
- Open an issue first for a large change, a new dependency, a change to the pinned macOS build, or a change to the sandbox profile and entitlements.
- Report a gateway, CLI or policy problem that also happens with another compute driver in [ai-openshell/openshell](https://github.com/ai-openshell/openshell/issues).

## Build and test

Follow the build steps in the [README](README.md). Run the tests that need no root, installed helper or network access with:

```bash
./scripts/test.sh --local-repo /path/to/OpenShell
```

Before you push, also run:

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
```

CI runs the same checks on a macOS arm64 runner. Installer, LaunchDaemon and live sandbox checks need root and a qualified macOS build, so describe how you ran them in the pull request.

## License headers

Start every new source file with an SPDX license identifier in a comment:

```text
# SPDX-License-Identifier: Apache-2.0
```

Don't add an `SPDX-FileCopyrightText` line to a new file, and don't remove one from an existing file. CI checks both rules for Rust, C, Objective-C, shell, Python, TOML and YAML files.

## Pull requests

- Create a branch from `v1alpha1` named `<type>/<issue-id>-<short-description>/<github-username>`, for example `fix/12-helper-timeout/octocat`. Leave out the issue ID when the change has no issue.
- Every change goes through a pull request and needs an approval from a code owner who did not push last.
- Fill in the pull request template. Say which checks you ran, and keep packaging checks, unit tests and a live installed lifecycle run apart.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/): `<type>(<scope>): <description>`, with the types `feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `ci` and `perf`.

### DCO

Every commit must include a `Signed-off-by` line. It certifies that you have the right to submit the work under the project license. The project uses version 1.1 of the [Developer Certificate of Origin](https://developercertificate.org/):

```text
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

Add the line with `git commit -s`:

```bash
git commit -s -m "fix(helper): name the rejected field"
```

DCO sign-off is separate from cryptographic commit signing.
