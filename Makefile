# One entry point for local checks. CI runs the same targets.
.PHONY: check lint test core-lint core-test backend-lint backend-test tokens tokens-check android extension

check: lint test

lint: core-lint backend-lint tokens-check
test: core-test backend-test

core-lint:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings

core-test:
	cargo test --workspace --locked

backend-lint:
	cd backend && npm run lint

backend-test:
	cd backend && npm test

# Client theme files are generated from design/tokens.json.
tokens:
	node design/tokens.mjs

tokens-check:
	node design/tokens.mjs --check

# Needs ANDROID_HOME, the NDK and `cargo install cargo-ndk`; see android/README.md.
android:
	cd android && ./gradlew --no-daemon assembleDebug testDebugUnitTest lintDebug

# Needs wasm32-unknown-unknown and wasm-bindgen-cli 0.2.130.
extension:
	cd extension && npm run build && npm run lint && npm test
