# Decisions

Choices made without explicit sign-off. Each entry: what, why, how to reverse.

## D1. Monorepo layout
`core/` (Rust workspace member), `backend/` (Worker, TypeScript), `android/`, `desktop/`, `extension/`, `docs/`.
A root `Makefile` is the single entry point for lint and test; CI calls the same targets.

## D2. Repository and license
The repo is private. `license = "UNLICENSED"` in Cargo metadata until a license is chosen.
