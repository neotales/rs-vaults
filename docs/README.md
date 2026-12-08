# neotales-vaults documentation

`neotales-vaults` provides a synchronous Rust API, a multi-vault registry, and opt-in secret, certificate, and key drivers behind Cargo features with `default = []`.

## Architecture

| Component | Module / Re-export | Responsibility |
| --- | --- | --- |
| Core traits & types | `neotales_vaults::*` (`core`) | `Driver`, `Client`, `Capability`, `SecretValue`, `Metadata`, `Error`, `ErrorKind`, `RetryPolicy`, `EnsureSecret`, `GenerationOptions` |
| Multi-vault registry | `neotales_vaults::Registry`, `VaultUri` | Named vault registration and `nv://<vault>/<kind>/<name>[/<version>][?query]` resolution |
| Local providers | `os`, `keepass`, `age_json`, `age_sqlite`, `local_json`, `local_crypto`, `crypto` | OS keyrings, KDBX files, age stores, local AES-256-GCM encryption, Ed25519/P-256 key & certificate generation |
| Remote self-hosted | `vault`, `infisical`, `vaultwarden` | HashiCorp Vault / OpenBao KV v2, Infisical v4 API, Bitwarden / Vaultwarden CLI via `neotales-exec` |
| Cloud secret managers | `azure`, `aws`, `gcp` | Azure Key Vault (HTTP), AWS Secrets Manager (direct HTTP + SigV4), Google Cloud Secret Manager (gRPC) |

All drivers implement `Send + Sync` over `Driver`. Cloud HTTP providers (`azure`, `aws`), HashiCorp Vault (`vault`), and Infisical (`infisical`) use synchronous `ureq` HTTP calls without a Tokio runtime. Only `gcp` enables `tokio` + `tonic` for gRPC.

## Feature matrix

By default, no provider dependencies are compiled (`default = []`). Enable only the features your binary uses:

| Feature | Enables module | Notable extra dependencies | Guide |
| --- | --- | --- | --- |
| *(default empty)* | Core (`Driver`, `Client`, `Registry`, `VaultUri`) | `neotales-retry`, `neotales-resilience`, `metrics`, `tracing`, `zeroize`, `getrandom`, `percent-encoding` | [Configuration](configuration.md) |
| `os` | `neotales_vaults::os` | `keyring`, `sha2` | [Local providers](providers/local.md#os-credential-store-os) |
| `keepass` | `neotales_vaults::keepass` | `neotales-keepass`, `keyring`, `fs2`, `sha2`, `tempfile`, `serde`, `serde_json`, `base64` | [Local providers](providers/local.md#keepass-keepass) |
| `age-json` | `neotales_vaults::age_json` | `neotales-age`, `serde`, `serde_json`, `base64`, `uuid`, `fs2`, `tempfile`, `time` | [Local providers](providers/local.md#age-json-age-json) |
| `age-sqlite` | `neotales_vaults::age_sqlite` | `neotales-age`, `rusqlite` (bundled), `serde`, `serde_json`, `uuid`, `tempfile`, `time` | [Local providers](providers/local.md#age-sqlite-age-sqlite) |
| `local-crypto` | `neotales_vaults::local_crypto` | `aes-gcm`, `aes`, `base64`, `serde`, `serde_json`, `tempfile` | [Local providers](providers/local.md#local-crypto-local-crypto) |
| `local-json` | `neotales_vaults::local_json` | Enables `local-crypto` + `fs2`, `time`, `uuid` | [Local providers](providers/local.md#local-json-local-json) |
| `crypto` | `neotales_vaults::crypto` | `neotales-x509`, `rcgen`, `time`, `x509-parser` | [Local providers](providers/local.md#key-and-certificate-generation-crypto) |
| `vault` | `neotales_vaults::vault` | `ureq`, `url`, `serde`, `serde_json` | [Remote providers](providers/remote.md#hashicorp-vault--openbao-vault) |
| `infisical` | `neotales_vaults::infisical` | `ureq`, `url`, `serde`, `serde_json` | [Remote providers](providers/remote.md#infisical-infisical) |
| `vaultwarden` | `neotales_vaults::vaultwarden` | `neotales-exec`, `url`, `uuid`, `base64`, `fs2`, `serde`, `serde_json` | [Remote providers](providers/remote.md#vaultwarden--bitwarden-cli-vaultwarden) |
| `azure` | `neotales_vaults::azure` | `ureq`, `url`, `serde`, `serde_json` | [Cloud providers](providers/cloud.md#azure-key-vault-azure) |
| `azure-cli` | `AzureCredential::AzureCli` | Enables `azure` + `neotales-exec` | [Cloud providers](providers/cloud.md#azure-cli-azure-cli) |
| `aws` | `neotales_vaults::aws` | `ureq`, `url`, `hmac`, `sha2`, `base64`, `time`, `serde`, `serde_json` | [Cloud providers](providers/cloud.md#aws-secrets-manager-aws) |
| `aws-cli` | `AwsCredential::AwsCli` | Enables `aws` + `neotales-exec` | [Cloud providers](providers/cloud.md#aws-cli-aws-cli) |
| `gcp` | `neotales_vaults::gcp` | `tonic`, `tonic-prost`, `prost`, `tokio`, `url`, `crc32c` | [Cloud providers](providers/cloud.md#google-cloud-secret-manager-gcp) |

Convenience bundle features:
- `local`: `os`, `keepass`, `age-json`, `age-sqlite`, `local-crypto`, `local-json`
- `http`: `vault`, `infisical`, `azure`, `aws`
- `cloud`: `aws`, `azure`, `gcp`
- `all`: enables every provider and CLI credential helper

## Quick start for callers and AI agents

1. Add `neotales-vaults` with only the needed features:

```sh
cargo add neotales-vaults --features "vault,age-json"
```

2. Check `Client::supports(Capability)` before calling optional operations such as `ListSecrets`, `SetCertificate`, or `RemoveSecret`.
3. Never hardcode credentials or disable TLS validation outside loopback test fixtures (`allow_http_loopback = true` only accepts literal `127.0.0.1` or `::1` IPs, never `localhost`).
4. Read [`../PROVIDERS.md`](../PROVIDERS.md) before implementing delete/purge workflows, because recovery windows, tombstones, and delayed destruction differ significantly across providers.

## Topic guides

- [Configuration, Registry, URIs, and Retries](configuration.md)
- [Local storage and crypto utilities](providers/local.md)
- [Remote self-hosted providers](providers/remote.md)
- [Cloud secret managers](providers/cloud.md)
- [Provider listing and removal matrix](../PROVIDERS.md)
- [Testing and container fixtures](../TESTING.md)
