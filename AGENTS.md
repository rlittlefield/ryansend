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

## Running in an Amp orb

In an Amp orb, `.agents/setup` has already installed the pinned toolchain and prebuilt the tests
and clippy artifacts, so run the commands above directly instead of using VMPal.
`cargo-audit` and `cargo-deny` are not installed; CI runs them. `amp orb services ensure` starts
the server from `.amp/services.yaml`: files on port 3000 and the admin panel behind the "Admin
panel" portal. It keeps its throwaway config in gitignored `data/config.yaml`, never the root
`config.yaml`. The admin password is the project secret `RYANSEND_DEV_ADMIN_PASSWORD`, which
`.amp/start-ryansend` hashes into that config on every start. Without the secret, ryansend's
generated password is in `amp orb service logs ryansend`.

## Running and testing locally with VMPal

VMPal is the preferred way to run ryansend during development. It gives an isolated Linux VM
to build and run the real server, reachable from this Mac on localhost through forwarded
ports. Never share the repo root into the VM, because it exposes gitignored secrets.

### VM setup

- Reuse the `ryansend-dev` VM (Agent OS, image `rust:1.99`, 6 CPUs, 8 GB RAM, 64 GB disk).
  Check it with `vmpal_list_vms` and `vmpal_get_vm`. It has forwarded ports 18443 to 8443
  (HTTPS) and 13000 to 3000 (HTTP).
- Or create one:
  `vmpal_create_vm({ system: "download:agentOS", image: "rust:1.99", name: "ryansend-dev", cpuCount: 6, memoryGB: 8 })`.
  Agent OS disks cannot grow yet, so choose `diskLimitGB` at creation.
- Agent OS reaches the internet only, never this Mac or its LAN. This Mac reaches it only
  through `forwardedPorts` on localhost, so the server must bind `0.0.0.0`. Forwarded ports
  apply immediately. `internet` and `sharedFolders` apply at the VM's next start.
- Start the VM with `vmpal_start_vm`. Toggle internet with
  `vmpal_update_vm({ vm: "ryansend-dev", internet: true })`, then start it or run
  `vmpal_restart_vm({ vm: "ryansend-dev", mode: "applySettings" })` if it is already
  running. Internet must be on for cargo and crates.io. Turn it off when testing the
  self-signed fallback so ACME cannot reach Let's Encrypt staging. Files and `target/`
  survive the restart.
- Snapshot the VM after the first full build (with the VM shut down) so later runs skip
  the roughly 3 minute cold build.

### Copy source without secrets

The repo root holds gitignored `config.yaml` with `secret_key`, the admin password hash and
the Let's Encrypt private key, plus `data/` with ACME account credentials. VMPal cannot
exclude single files from a shared folder, so copy only tracked and untracked-not-ignored
files into a scratch directory:

```sh
SCRATCH="$(mktemp -d)"
git ls-files -z --cached --others --exclude-standard \
  | rsync -a --from0 --files-from=- ./ "$SCRATCH/ryansend-src/"
```

Send that directory with
`vmpal_send_files({ vm: "ryansend-dev", paths: ["$SCRATCH/ryansend-src"] })`. In Agent OS it
lands in `/root/ryansend-src`. The send runs asynchronously, so verify the directory exists
with `vmpal_exec` before building. Remove the previous copy first
(`rm -rf /root/ryansend-src`) because `vmpal_send_files` does not overwrite an existing
directory, it creates `ryansend-src 2`. Re-send fresh source before each build because the
copy in the VM can be stale.

Never `cat` `config.yaml`, even "redacted". On macOS, BSD `sed` has no `\|`, so redaction
snippets like `sed 's/\(a\|b\)/'` silently do nothing.

### Build and test in the VM

- `vmpal_exec` runs as root in `/root`. `cargo` is not on the PATH of `sh -lc`, so export it
  explicitly:

```sh
/bin/sh -c 'export PATH=/usr/local/cargo/bin:$PATH && cd /root/ryansend-src && cargo test'
```

- The image ships Rust 1.99 while `rust-toolchain.toml` pins 1.100.1. rustup installs the
  pinned toolchain on the first `cargo` call.
- For long commands pass `waitSeconds: 30` and a generous `timeoutSeconds` (for example
  900), because `vmpal_exec` stops a command after its timeout (default 30 seconds). It
  returns a `jobId`, then poll `vmpal_exec_result` with `stdoutOffset` and `stderrOffset`.
  A clean first `cargo test` took about 3 minutes with 6 CPUs.
- Never run `pkill -f 'ryansend start'` inside a shell command that contains that string,
  because it kills the shell running the job. Capture the PID and `kill $P` instead.

### Run the server and test it

Use a throwaway `config.yaml` in `/root/run` with domain `ryansend-test.local` instead of
the real config. The server reads `config.yaml` from its working directory, or from
`RYANSEND_CONFIG_FILE` if set.

```yaml
base_url: https://ryansend-test.local:8443
port: 3000
secret_key: k4.local.<unpadded base64url of 32 random bytes>
tls_port: 8443
use_letsencrypt_cert: true
lets_encrypt:
  cert: <base64 -w0 of a PEM cert>
  key: <base64 -w0 of a PKCS8 key>
```

- `secret_key` must be `k4.local.` plus unpadded base64url of 32 random bytes:
  `k4.local.$(openssl rand 32 | base64 | tr '+/' '-_' | tr -d '=\n')`
- Generate the test cert and key with
  `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout key.pem -out cert.pem -days 1 -subj "/CN=ryansend-test.local"`.
  Put `base64 -w0 cert.pem` and `base64 -w0 key.pem` into the YAML. No `admin:` block is
  needed for these tests.
- After the server saves config, it writes the cert and key as YAML folded scalars
  (`key: >-` followed by indented lines), so simple `sed` extraction misses them. This
  extractor works:

```sh
awk -v k="  key:" '$0 ~ "^"k {f=1; next} f && /^    / {gsub(/ /,""); printf "%s",$0; next} {f=0}' config.yaml | base64 -d
```

Build and start the server from `/root/run` for a bounded time, then probe it from this Mac:

```sh
/bin/sh -c 'export PATH=/usr/local/cargo/bin:$PATH && cd /root/ryansend-src && cargo build && cd /root/run && exec timeout 25 /root/ryansend-src/target/debug/ryansend start > run.log 2>&1'
```

Use `waitSeconds: 0` so the command stays running. Probe `http://localhost:13000` and
`https://localhost:18443` from the Mac. A 404 on `/` is normal for ryansend.

The renewal task runs immediately on `start`. For `.local` domains it uses Let's Encrypt
staging, which creates a real staging account. To exercise renewal and the self-signed
fallback without that, turn internet off, restart with `mode: "applySettings"`, and run the
server. ACME fails at account creation and the code falls back to a self-signed cert. Turn
internet back on the same way before anything that needs crates.io or outbound network.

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
