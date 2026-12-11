## Contributing

Bug reports, documentation improvements, and code contributions are welcome. For larger changes, open an issue first to discuss scope and implementation.

### Development setup

```sh
git clone https://github.com/ranajahanzaib/dependency-trust-gate.git
cd dependency-trust-gate
cargo build --workspace --locked
pnpm install --frozen-lockfile
```

Create a topic branch, make the change, and open a pull request against `main`:

```sh
git switch -c describe-your-change
```

### Checks

Run the checks relevant to your change before opening a pull request:

```sh
cargo fmt --all --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
pnpm --dir apps/dashboard typecheck
pnpm --dir apps/dashboard build
```

Include tests for behavior changes. Describe user-visible changes, security considerations, and any checks that could not be run in the pull request description.

### Reporting issues

Use the GitHub issue forms for reproducible bugs and feature requests. Do not post credentials or sensitive vulnerability details in a public issue; follow [SECURITY.md](.github/SECURITY.md) for security reports.
