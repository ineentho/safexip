# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.5](https://github.com/ineentho/safexip/compare/v0.2.4...v0.2.5) - 2026-12-28

### Other

- Add OpenShip git deploy config that builds safexip from the Dockerfile ([#43](https://github.com/ineentho/safexip/pull/43))

### Added

- Add a root `openship.json` so OpenShip can build the distroless image from git and keep the existing DNS port mappings and `safexip.henrikdev.com` route.

## [0.2.4](https://github.com/ineentho/safexip/compare/v0.2.3...v0.2.4) - 2026-12-28

### Other

- Clear HIGH/CRITICAL container vulnerabilities with a distroless runtime ([#41](https://github.com/ineentho/safexip/pull/41))

### Security

- Rebuild the published container image from a static musl binary on distroless so the runtime no longer includes Debian OS packages with fixable HIGH/CRITICAL vulnerabilities.
- Bump the production Compose Traefik image from v3.7.8 to v3.7.23.
- Update `hickory-proto`, `serde_json`, and `url` to patched releases that clear the current `cargo audit` advisories.

## [0.2.3](https://github.com/ineentho/safexip/compare/v0.2.2...v0.2.3) - 2026-07-19

### Added

- *(deploy)* default production Compose to latest image

### Other

- *(deps)* bump the cargo-dependencies group across 1 directory with 3 updates ([#22](https://github.com/ineentho/safexip/pull/22))
- *(deps)* bump rust from 1.96.0-bookworm to 1.97.0-bookworm ([#24](https://github.com/ineentho/safexip/pull/24))
- *(deps)* bump the github-actions group across 1 directory with 4 updates ([#23](https://github.com/ineentho/safexip/pull/23))

## [0.2.2](https://github.com/ineentho/safexip/compare/v0.2.1...v0.2.2) - 2026-07-19

### Fixed

- harden TCP responses and release automation

### Security

- Bound TCP DNS response writes so slow clients cannot retain a connection indefinitely.

### Other

- Add vulnerability-reporting, issue, and repository-readiness guidance.
- Pin GitHub Actions, container bases, and the nFPM installer checksum, and configure weekly dependency updates.
- Prevent release automation from running twice and duplicating generated notes.

## [0.2.1](https://github.com/ineentho/safexip/compare/v0.2.0...v0.2.1) - 2026-07-19

### Added

- *(api)* enforce defense-in-depth HTTP request limits ([#17](https://github.com/ineentho/safexip/pull/17))
- *(deploy)* add non-destructive production setup ([#14](https://github.com/ineentho/safexip/pull/14))

### Fixed

- *(packaging)* fix Debian and Arch package smoke environments
- *(dns)* correct authoritative SOA and NS responses ([#16](https://github.com/ineentho/safexip/pull/16))
- *(dns)* enforce ACME TXT wire capacity ([#15](https://github.com/ineentho/safexip/pull/15))
- *(dns)* enforce query semantics and apex-only authority ([#13](https://github.com/ineentho/safexip/pull/13))
- *(packaging)* support static Alpine packages with OpenRC ([#12](https://github.com/ineentho/safexip/pull/12))

### Other

- *(release)* automate release PRs and Docker artifacts ([#18](https://github.com/ineentho/safexip/pull/18))
- *(license)* offer MIT or Apache-2.0 licensing ([#11](https://github.com/ineentho/safexip/pull/11))
- Document production deployment and ZeroSSL workflow
