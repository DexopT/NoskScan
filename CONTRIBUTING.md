# Contributing to NoskScan

Thanks for helping improve NoskScan. This document covers the development
workflow, code standards, and the quality gates every change must pass.

## Code of conduct

Be respectful and constructive. Harassment, discrimination, and hostile
behaviour are not tolerated. This project follows the spirit of the
[Contributor Covenant](https://www.contributor-covenant.org/version/2/1/code_of_conduct/).

## Before you start

- For significant features or architectural changes, open an issue first so the
  approach can be discussed.
- Check [`docs/roadmap.md`](docs/roadmap.md) for known gaps — some "missing"
  features are deliberate and documented rather than oversights.
- Security vulnerabilities must be reported privately per [`SECURITY.md`](SECURITY.md),
  never as a public issue.

## Development setup

```sh
git clone https://github.com/DexopT/NoskScan.git
cd NoskScan
cargo build
cargo test --workspace
```

Requirements: Rust stable (workspace MSRV 1.78) with `rustfmt` and `clippy`.
No external services, databases, or privileged network access are needed for the
test suite.

## Quality gates

Every pull request must pass the same gates used by CI:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --locked
cargo build --release --locked --no-default-features --features async,raw
cargo run -p xtask -- packs
./target/release/nosk packs verify
```

If you touch transport or engine code, also cross-check the Linux targets:

```sh
rustup target add x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu
cargo check --workspace --all-targets --target x86_64-unknown-linux-gnu
cargo check --workspace --all-targets --target aarch64-unknown-linux-gnu
```

## Code standards

- **Edition 2021, MSRV 1.78.** Avoid newer standard-library APIs unless they are
  gated or unnecessary.
- **No `unwrap()`/`expect()` outside tests and startup validation.** Return
  `Result` at crate boundaries.
- **Public items need doc comments.** Most crates use `#![deny(missing_docs)]`.
- **`unsafe` only where unavoidable** (raw socket and packet-building modules).
  Every `unsafe` block must carry a `// SAFETY:` comment explaining the
  invariant.
- **Logging uses `tracing`**, not `println!`. `eprintln!` is only for fatal
  startup errors in `main`.
- **Async uses tokio** throughout. Do not add blocking calls to async paths.
- **Tests:** add unit tests for new state machines, parsers, and packet builders;
  add loopback integration tests for user-visible scan behaviour. Tests must not
  require root, Linux-specific interfaces, or external network access.
- **No new third-party dependencies without justification.** The project
  intentionally stays close to the standard library plus a small, audited set of
  crates.

## Architecture rules (do not break these)

1. `Transport` is capability-aware — every backend declares what it can do and
   missing capabilities degrade explicitly, never silently.
2. `CorrelationStore` has interchangeable stateful and stateless
   implementations behind one trait.
3. External fingerprint, seed, and policy data live in **signed packs**, not in
   source code.
4. WASM is the single extension ABI at its seams.

See [`docs/architecture.md`](docs/architecture.md) for the full design.

## Commit and pull request workflow

- Use conventional commit subjects where practical (`feat:`, `fix:`, `docs:`,
  `test:`, `refactor:`, `chore:`).
- Keep pull requests focused; separate refactors from behaviour changes.
- Describe what changed, why, and how it was tested. Link related issues.
- Update documentation and the README/roadmap when behaviour or claims change.
- Do not commit generated build output (`target/`, `dist/`) or the development
  pack signing seed (`packs/signing-seed`).

## Licensing

By submitting a contribution you agree that it is licensed under the
[Apache License 2.0](LICENSE), matching the rest of the project.
