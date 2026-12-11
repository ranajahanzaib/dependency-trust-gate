# SlopGuard

**Never install a hallucinated dependency.** SlopGuard checks package references against public PyPI and npm metadata and applies package-age policy. It reads project files as data and never installs or executes inspected packages.

The Rust CLI supports static dependency extraction, registry checks, package-age decisions, TOML policy, staged-file scans, JSON and terminal reports, and offline review. The dashboard is a demonstration with synthetic records; it does not display scan results or connect to the local API.

![SlopGuard dashboard overview](docs/screenshots/overview.png)
_Static demonstration dashboard (`apps/dashboard`) showing dependency admission KPIs, 7-day trend chart, and findings table._

## Showcase

### CLI scan & JSON output

![SlopGuard CLI terminal session](docs/screenshots/cli-demo.png)
_Running `slopguard policy validate`, `slopguard scan --path fixtures --offline`, and `slopguard scan --stdin --offline --format json` locally._

### Dashboard findings filter

![SlopGuard dashboard filtered findings](docs/screenshots/dashboard-filter.png)
_Filtering the demonstration findings table by package or repository (`reqeusts` flagged as `Blocked`)._

## Quick start

Requirements: Rust 1.85 or newer. The dashboard requires Node.js 22 and pnpm 12.3.4.

```sh
cargo build --release
cargo install --path crates/slopguard --locked
./target/release/slopguard scan --path .
./target/release/slopguard scan --staged --format json
./target/release/slopguard check pypi:scikit-learn
./target/release/slopguard check npm:react
```

Exit codes are `0` for an allow verdict, `1` for a block, `2` for an operational error, and `3` for review when `--strict` is set or policy requires failing on the available evidence. Registry timeouts and malformed responses produce `REVIEW`, never proof of nonexistence. `--offline` leaves registry evidence unknown. Package age uses the earliest observable PyPI release artifact or npm creation timestamp; deleted historical releases may not be visible.

## Policy

SlopGuard loads [slopguard.toml](slopguard.toml) by default. The supported fields set minimum and review ages, handle unregistered packages and registry failures, and define exact denylisted and internal package references. Internal dependencies are approved without public registry lookup. Validate a file with `slopguard policy validate`; `slopguard init` creates a starter file without overwriting an existing one. See the [policy reference](docs/policy-reference.md) for supported fields and defaults.

## Pre-commit

Add a local hook to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: local
    hooks:
      - id: slopguard
        name: SlopGuard dependency admission
        entry: slopguard scan --staged --strict
        language: system
        pass_filenames: false
```

SlopGuard reads staged filenames and content from the Git index, skips symlinks, and does not execute project files. Local hooks can be bypassed; use a required CI check when enforcement is needed.

## GitHub Action

After publishing a release, a workflow can use the Action:

```yaml
- uses: ranajahanzaib/dependency-trust-gate@v0.1.0
  with:
    version: v0.1.0
    strict: "true"
```

The Action scans the checked-out tree and checks the downloaded archive against the SHA-256 checksum published with that release. For pull requests it loads `slopguard.toml` from the trusted base commit, ignoring the PR's version of the policy. The `policy` input applies to non-PR runs. The Action does not provide diff-only analysis, annotations, SARIF upload, or signed release attestations. A checksum published beside an archive verifies file integrity against that checksum; it does not independently authenticate the release publisher.

## Dashboard

```sh
pnpm install
pnpm --dir apps/dashboard dev
```

The dashboard is a static demonstration with synthetic sample findings and metrics. It does not run scans, check registries, or connect to the local API. See [docs/limitations.md](docs/limitations.md) for current coverage.

## Local API

Start the loopback-only API with `slopguard serve`. It exposes `GET /api/v1/health` and `POST /api/v1/scans`; scan requests submit source content rather than server filesystem paths. Requests are capped at 2 MB and scans at 256 extracted references. See the [API guide](docs/api.md) for request limits and behavior. The API has no remote authentication or authorization and refuses non-loopback binds.

## Security and limitations

- Registry requests contain extracted public package names, not source code. The local API analyzes content submitted in the request body.
- Redirects are disabled for registry requests, requests have a timeout, and files larger than 2 MB are skipped.
- Extraction is static and incomplete. It covers common imports and commands, Python requirements and project metadata, and `package.json`; it does not resolve dynamic dependencies, all multiline syntax, nested requirements, lockfiles, popularity, typosquatting, expiring exceptions, or research matching. See [extraction support](docs/extraction.md).
- Import names do not always match distribution names. A small set of Python aliases is recognized; unresolved imports require review and are not queried publicly. `cv2` maps to `opencv-python` as a heuristic.
- Configure `internal_dependencies` for private package names in manifests or install commands. Matching references are approved locally and skipped by public registry lookup.
- A registry match or age check does not prove that a package is safe. SlopGuard does not replace malware analysis, vulnerability scanning, lockfile integrity verification, or runtime isolation.

## Development

```sh
cargo fmt --all --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
pnpm install --frozen-lockfile
pnpm --dir apps/dashboard typecheck
pnpm --dir apps/dashboard build
```

For contribution guidelines, see [CONTRIBUTING.md](CONTRIBUTING.md). Security issues can be reported using the process in [SECURITY.md](.github/SECURITY.md).

## Research

- [Spracklen et al., USENIX Security 2025](https://www.usenix.org/conference/usenixsecurity25/presentation/spracklen)
- [Churilov, The Range Shrinks, the Threat Remains](https://arxiv.org/abs/2605.17062)
- [Replication artifacts](https://github.com/churik5/slopsquatting-replication-2026)

No restricted research package-name dataset is included or exposed by this repository.

## License & Custom Work

[![Hire me](https://img.shields.io/badge/Open%20to%20work-work%40withrana.com-brightgreen)](mailto:work@withrana.com) [![LinkedIn](https://img.shields.io/badge/LinkedIn-workwithrana-0A66C2?style=flat&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/workwithrana)
[![Upwork](https://img.shields.io/badge/Upwork-Hire%20Me-14A800?style=flat&logo=upwork&logoColor=white)](https://www.upwork.com/freelancers/~01bbcf6edb91a8df5f)
[![Contra](https://img.shields.io/badge/Contra-Hire%20Me-000000?style=flat)](https://contra.com/ranajahanzaib/)

**License:** MIT, see [LICENSE](LICENSE). Free for personal, academic, and commercial use.

**Author:** Rana Jahanzaib

**Need this built for your stack?** Email me what you're working on: work@withrana.com
