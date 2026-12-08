# Remote self-hosted providers

## HashiCorp Vault & OpenBao (`vault`)

Feature: `vault` | Module: `neotales_vaults::vault`

Synchronous KV v2 client over `ureq` supporting HashiCorp Vault and OpenBao (including Vault Enterprise namespaces).

```rust
use neotales_vaults::{Client, SecretValue};
use neotales_vaults::vault::{Config, VaultDriver};

let driver = VaultDriver::new(Config {
    vault: "prod".into(),
    address: "https://vault.example.com".into(),
    mount: "secret".into(),
    token: SecretValue::new(b"hvs.example".to_vec()),
    namespace: None,
    allow_http_loopback: false,
})?;
let client = Client::new(driver);
```

- **Capabilities**: `GetSecret`, `SetSecret`, `EnsureSecret`, `ListSecrets`, `RemoveSecret`.
- **Storage layout**: Reads and writes UTF-8 payloads inside KV v2 `data.value`. Binary non-UTF-8 secret values are rejected with `ErrorKind::InvalidInput`.
- **Versioning & CAS**:
  - Versions are positive integers represented as strings (`"1"`, `"2"`, ...).
  - `ensure_secret` uses KV v2 `cas: 0` create-only semantics so concurrent writers do not overwrite an existing entry.
- **Listing & Removal**:
  - `list_secrets` traverses KV v2 folders recursively under `mount` and collects relative secret paths.
  - `remove_secret` soft-deletes the specified version or latest version (`/v1/{mount}/delete/...`).
  - `purge = true` destroys a specified version (`/destroy/...`) or deletes metadata + all versions (`/metadata/...`) when `version` is `None`.

---

## Infisical (`infisical`)

Feature: `infisical` | Module: `neotales_vaults::infisical`

Synchronous v4 HTTP API driver for Infisical shared secrets.

```rust
use neotales_vaults::{Client, SecretValue};
use neotales_vaults::infisical::{Config, InfisicalDriver};

let driver = InfisicalDriver::new(Config {
    vault: "app".into(),
    address: "https://app.infisical.com".into(),
    project_id: "project-uuid".into(),
    environment: "prod".into(),
    secret_path: "/api".into(),
    token: SecretValue::new(b"bearer-token".to_vec()),
    allow_http_loopback: false,
})?;
let client = Client::new(driver);
```

- **Capabilities**: `GetSecret`, `SetSecret`, `ListSecrets`, `RemoveSecret`.
- **Caveats**:
  - Values must be UTF-8 (`SecretValue` non-UTF-8 bytes return `InvalidInput`).
  - `version` selection and `purge` are `Unsupported` by the v4 endpoint wrapper.
  - `list_secrets` returns shared secret names in `secret_path`, excluding imported folders.
  - If an Infisical secret change/deletion policy produces an approval workflow instead of immediate deletion, `remove_secret` does **not** report success (`ErrorKind::Provider`).

---

## Vaultwarden / Bitwarden CLI (`vaultwarden`)

Feature: `vaultwarden` | Module: `neotales_vaults::vaultwarden`

Reads and optionally updates Bitwarden / Vaultwarden login-password items by running the official `bw` CLI via `neotales-exec`.

```rust
use neotales_vaults::{Client, SecretValue};
use neotales_vaults::vaultwarden::{Config, VaultwardenDriver};

let driver = VaultwardenDriver::new(Config {
    vault: "bw".into(),
    command: "/usr/local/bin/bw".into(),
    server: "https://vault.example.com".into(),
    account_id: "00000000-0000-0000-0000-000000000000".into(),
    session: SecretValue::new(b"unlocked-bw-session".to_vec()),
})?;
```

- **Design boundaries**:
  - The caller manages login, unlock, sync, and obtaining `BW_SESSION`. Every `bw` invocation clears ambient `BW_SESSION`, `BW_CLIENTID`, and `BW_CLIENTSECRET` from the child process and supplies only the explicit `config.session`.
  - Expects `server` to be HTTPS (non-loopback) and verifies active CLI server + `account_id` match before returning secrets.
  - Secret names must be Bitwarden item UUIDs (never ambiguous item names).
  - Writes (`set_secret`, `remove_secret`) require opt-in lock file serialization via `driver.with_write_lock(lock_path)`.
  - `remove_secret` moves the login item to trash; `purge = true` deletes permanently (`bw delete item --permanent`). Versions are unsupported.
