# Policy reference

SlopGuard loads `[policy]` from `slopguard.toml` by default. `--policy PATH` selects another trusted TOML file. `slopguard policy validate --path PATH` checks age-window consistency and package references without scanning.

Supported fields:

- `minimum_package_age_days` (default `7`): younger registered packages are blocked.
- `review_package_age_days` (default `30`): packages younger than this age, but at least the minimum age, require review.
- `block_unregistered` (default `true`): explicit public registry 404s block; setting false changes them to review.
- `fail_on_registry_unavailable` (default `true`): registry failures, offline/unknown evidence, and malformed responses produce exit code `3` when the verdict needs review.
- `fail_on_unresolved_identity` (default `false`): unresolved Python import identities produce exit code `3` when enabled.
- `denylist`: exact ecosystem-qualified package references such as `"pypi:bad-name"`; deny rules take precedence over internal approvals.
- `internal_dependencies`: exact ecosystem-qualified names approved as internal. These are allowed without a public registry request.

Example:

```toml
[policy]
minimum_package_age_days = 7
review_package_age_days = 30
block_unregistered = true
fail_on_registry_unavailable = true
fail_on_unresolved_identity = false
denylist = ["npm:unapproved-tool"]
internal_dependencies = ["npm:@acme/build-tools", "pypi:acme-internal"]
```

Only the listed policy fields are supported. Other TOML sections are ignored; this file does not configure caching, registry concurrency, scan selection, expiring approvals, ownership, or audit history. Configure exact internal names before scanning manifests that contain private package identifiers.
