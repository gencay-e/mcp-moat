# Contributing

Issues and pull requests are welcome. For a larger change, open an issue first so we can agree on the approach.

## Build and test

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Tests against real MCP servers need Node.js, Python and `mcp-server-git`:

```bash
cargo build --release -p mcp-moat
python scripts/real_server_check.py
```

Fuzzing needs nightly Rust and `cargo install cargo-fuzz`. The targets are in `fuzz/fuzz_targets`;
CI runs each of them nightly (`.github/workflows/fuzz.yml`):

```bash
cd fuzz
cargo +nightly fuzz run path_normalize -- -max_total_time=60
```

Mutation testing of `mcp-moat-core` runs weekly (`.github/workflows/mutants.yml`). Locally:

```bash
cargo install --locked cargo-mutants
MOAT_PROPTEST_CASES=128 cargo mutants -p mcp-moat-core -f crates/mcp-moat-core/src/audit.rs
```

Two PowerShell scripts drive the release binary against the built-in mock server (`cargo build --release --bin moat --example mock_server` first):

* `scripts/redteam_simulation.ps1`: 33 attack cases (UNC and NT paths, shell injection, traversal, read-only mode, audit log).
* `scripts/dry_run_simulation.ps1`: monitor mode and the `--strict` audit gate.

They default to the Windows paths under `target\release`. On Linux and macOS pass `-MoatPath`/`-MockServerPath` (redteam) or `-MoatBin`/`-MockBin` (dry run).

## Crates

| Crate | Content |
|---|---|
| `mcp-moat-core` | policy engine, path checks, secret masking, audit chain |
| `mcp-moat-proxy` | stdio proxy, mock server for tests |
| `mcp-moat-tty` | terminal prompts, diffs, approval cache |
| `mcp-moat` | the `moat` binary |

## Rules

* Keep a change small and focused. Add a test that fails without it.
* Do not weaken a check to make a test pass. If a rule blocks something legitimate, say so in the issue.
* Do not commit secrets, `.env` files or real tokens. Test secrets must be fake.
* Security problems: see [SECURITY.md](SECURITY.md), do not open a public issue.

## Release

1. Raise `version` in `Cargo.toml` and the `version` of the path dependencies in `crates/*/Cargo.toml`, add a `CHANGELOG.md` entry, run `cargo test --workspace --all-features` and `python scripts/real_server_check.py`.
2. Tag `v<version>` on GitHub. The CI builds the release archives and `SHA256SUMS`.
3. Publish the crates in dependency order, each after the previous one is visible on crates.io:
   ```bash
   cargo publish -p mcp-moat-core
   cargo publish -p mcp-moat-tty
   cargo publish -p mcp-moat-proxy
   cargo publish -p mcp-moat
   ```
