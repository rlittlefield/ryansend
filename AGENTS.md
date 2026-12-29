# ryansend

A single Rust binary that securely shares files over HTTP with expiring, PASETO-signed URLs.
It runs in three modes: `ryansend share FILENAME` and `ryansend send FILENAME` create links,
and `ryansend start` runs the server. There is no database. The target path and share options
live inside the signed token, so links work without server-side state.

## Commands

Run from the repository root. The toolchain is pinned in `rust-toolchain.toml`
(Rust 1.100.1, with clippy and rustfmt) and kept in sync with the Dockerfile and CI.

```bash
cargo build                                # debug build
cargo run -- <args>                       # run locally, e.g. cargo run -- init
cargo test                                # unit tests
cargo fmt --all -- --check                # formatting check (CI)
cargo fmt                                   # apply formatting
cargo clippy --all-targets --all-features -- -D warnings
cargo clippy --all-targets --all-features -- -D clippy::undocumented_unsafe_blocks -D clippy::multiple_unsafe_ops_per_block
cargo build --release                    # release build
cargo audit                              # security audit (CI)
cargo deny check                         # license/advisory/source checks (CI)
```

Before finishing a change, run `cargo fmt --all -- --check`, both clippy commands, and
`cargo test`. CI treats every clippy warning as an error.

## Conventions and gotchas

- Do not use unsafe code. The crate has `#![forbid(unsafe_code)]` in `src/main.rs`.
- `config.yaml` contains the signing secret, admin password hash, and tunnel secrets. It is
  gitignored and may exist locally. Never read, print, log, or commit its secret values,
  and do not delete or overwrite it.
- `/data`, `/target`, and `licenses.html` are generated or local-only and gitignored.
- Tests are inline `#[cfg(test)]` modules at the bottom of each source file. They use
  `tempfile` for filesystem fixtures and `serial_test` when tests touch shared state.
- User-facing HTML lives in `templates/` and is compiled with Askama at build time. Pages
  must work without JavaScript.
- Keep the pinned Rust version in `rust-toolchain.toml` in sync with the Dockerfile and
  `.circleci/config.yml` when changing it.
- Version bumps follow the existing `Bump version to X.Y.Z` commits and change `Cargo.toml`.
- The README documents user-facing behavior. Update it when changing CLI flags, config
  keys, environment variables, Docker behavior, or TLS flows.
- Contributing conventions (MIT-licensed contributions, focused PRs) are in `CONTRIBUTING.md`.
