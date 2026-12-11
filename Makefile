.PHONY: setup dev test lint build demo
setup:
	cargo fetch --locked
	pnpm install --frozen-lockfile

dev:
	cd apps/dashboard && pnpm dev

test:
	cargo test --workspace --locked

lint:
	cargo fmt --all --check
	cargo clippy --workspace --all-targets --locked -- -D warnings

build:
	cargo build --workspace --release --locked
	pnpm --dir apps/dashboard build

demo:
	cargo run -p slopguard -- scan --path fixtures --offline
