# Contributing to Abalone Gate

For a possible vulnerability, follow [SECURITY.md](SECURITY.md). For a bug, include the version, platform, expected result and a minimal example with invented hosts and users. For a feature, explain the deployment problem and check the [scope](docs/adr/0001-scope-and-responsibilities.md) before writing code.

## Licensing contributions

Only submit work you have the right to license. Contributions use the [license of the component](README.md#license). Retain third-party notices and identify imported material and its origin. Contributors retain their copyright.

Fog&Frog may offer separate commercial terms for the gateway. Before merging outside contributions to AGPL-covered material, maintainers must obtain a separate written grant from the rights holder permitting commercial relicensing. Opening a pull request or signing a commit does not grant those additional rights. Discuss this with the maintainers before starting work. Apache-licensed verifier contributions use Apache-2.0.

## Development

Install the [pinned Rust toolchain](rust-toolchain.toml) with rustfmt and Clippy. Use an isolated development environment. The workspace includes tests that open loopback sockets and create disposable keys. Never supply production credentials.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
```

Redis integration tests require a dedicated disposable instance. Set `ABALONE_TEST_REDIS_URL` to its local URL to exercise them. Tests requiring a replicated TLS setup, a browser or timing measurements have separate prerequisites in the test sources.

Keep patches focused. Add a regression test, update the matching [contract](docs/contracts/README.md) and document changes to trust boundaries. When changing dependencies, follow the [dependency review](docs/dependencies.md) and regenerate the notices. Describe what you tested and any checks you skipped in the pull request.
