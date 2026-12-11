# One entry point for local checks. CI runs the same targets.
.PHONY: check lint test core-lint core-test backend-lint backend-test

check: lint test

lint: core-lint backend-lint
test: core-test backend-test

core-lint:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings

core-test:
	cargo test --workspace

backend-lint:
	cd backend && npm run lint

backend-test:
	cd backend && npm test
