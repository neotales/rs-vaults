# neotales-vaults

Read and write vault secrets, certificates, and keys through one synchronous Rust API.

By [x0craft](https://github.com/x0craft).

[![Neotales](https://github.com/neotales/brand/raw/main/assets/logo.png)](https://github.com/neotales/rs-vaults)

<!-- badges: crates.io, docs.rs, CI. Add after the first release. -->

## Install

`neotales-vaults` enables no drivers by default. Pick only the features your crate uses:

```sh
cargo add neotales-vaults --features vault,age-json
```

## What you can do 🔐

**Parse a reference.** `VaultUri` validates `nv://` resource references without touching a backend.

```rust
use neotales_vaults::{ResourceKind, VaultUri};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let reference: VaultUri = "nv://work/secrets/api-key/v2?region=west".parse()?;
    assert_eq!(reference.kind, ResourceKind::Secret);
    assert_eq!(reference.version.as_deref(), Some("v2"));
    Ok(())
}
```

**Select opt-in providers.** `default = []` compiles only `Client`, `Driver`, `Registry`, `VaultUri`, and core types. Enable individual modules (`os`, `keepass`, `age-json`, `age-sqlite`, `local-crypto`, `local-json`, `crypto`, `vault`, `infisical`, `vaultwarden`, `azure`, `azure-cli`, `aws`, `aws-cli`, `gcp`) or bundles (`local`, `http`, `cloud`, `all`). AWS uses direct HTTP with SigV4, and Azure uses direct HTTP OAuth2/IMDS/Workload Identity, so neither pulls `tokio`. Only `gcp` enables `tokio` and `tonic`.

**Retry reads safely.** `Client::new` applies per-call, per-client, or global `RetryPolicy` rules synchronously via `neotales-resilience` on `ErrorKind::Transient` failures. Direct writes and removals are never retried automatically. Metrics and `tracing` emit operation names and outcomes without resource names or secret bytes.

See [`docs/README.md`](docs/README.md) for configuration, credentials, and feature flags, [`PROVIDERS.md`](PROVIDERS.md) for listing and deletion behavior, and [`TESTING.md`](TESTING.md) for container and keyring test commands.

## Licence

[MIT](LICENSE.md)
