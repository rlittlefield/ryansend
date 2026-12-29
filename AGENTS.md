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

## Code layout

- `src/main.rs`: CLI entry point (`clap`), subcommands `init`, `start`, `share`, `send`,
  `set-password`. The crate has `#![forbid(unsafe_code)]`. Do not add unsafe code.
  `ReloadSignal` is broadcast to reload server state.
- `src/config.rs`: `Config` struct, `config.yaml` load/init/save, environment variable
  fallbacks (`load_config_or_env`), admin settings, tunnel secret hashing/verification,
  Argon2 password hashing.
- `src/auth.rs`: PASETO v4 token generation and verification for share, admin, and tunnel
  tokens, expiry handling, URL generation, password verification.
- `src/server.rs`: main Axum server and `AppState`, download and `--view` handlers, folder
  listing, preview selection, streaming ZIP downloads (with ZIP64), HTTP range requests,
  tunnel endpoints, ACME challenge handling.
- `src/admin.rs`: admin panel (Axum handlers plus Askama templates), login/session handling,
  file browser and search, file downloads, setup flow, tunnel secret management, default
  share expiration.
- `src/tls.rs`: rustls crypto provider setup, certificate parsing/storage, self-signed
  fallback certs, Let's Encrypt/ACME issuance, renewal task.
- `src/tunnel.rs`: `TunnelManager` and `TunnelClient` used by `ryansend send` to stream
  files through the server without port forwarding.
- `src/rate_limit.rs`: `governor`-based rate limiting for admin login.
- `src/error.rs`: `AppError` plus HTML error responses (`error_401`, `error_404`, `error_500`),
  with separate responses for admin routes.
- `src/logging_middleware.rs`: request logging middleware.
- `templates/`: Askama HTML templates and the admin CSS themes (`light-theme.css`,
  `dark-theme.css`).

## Conventions and gotchas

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
