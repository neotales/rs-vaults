# Local storage and crypto utilities

## OS Credential Store (`os`)

Feature: `os` | Module: `neotales_vaults::os`

Stores secrets in the operating system keyring via `keyring` (Linux Secret Service with pure-Rust `crypto-rust`, macOS Keychain, Windows Credential Manager).

```rust
use neotales_vaults::{Client, SecretValue};
use neotales_vaults::os::{Config, OsDriver};

let driver = OsDriver::new(Config {
    service: "my-app".into(),
})?;
let client = Client::new(driver);
client.set_secret("default", "api-token", &SecretValue::new(b"secret".to_vec()))?;
```

- **Capabilities**: `GetSecret`, `SetSecret`, `RemoveSecret`.
- **Caveats**:
  - Account identifiers are SHA-256 hashes of `(vault, name)`, so `ListSecrets` is intentionally `Unsupported`.
  - No historical versioning: requesting `version` on get/remove fails cleanly.
  - Certificates and keys are unsupported.

---

## KeePass (`keepass`)

Feature: `keepass` | Module: `neotales_vaults::keepass`

Reads (and optionally rewrites) KeePass KDBX databases via `neotales-keepass`.

### Opening and credential discovery

`KeepassDriver::discover(vault, path)` locates credentials automatically in order:
1. OS keyring entry with `service = "neotales-vaults-keepass"` and `account = canonical KDBX path`.
2. `KEEPASS_SECRET` environment variable (database password).
3. Optional `KEEPASS_KEYFILE` path to a keyfile (`with_keyfile`).

Or configure explicitly:

```rust
use neotales_vaults::keepass::{Config, KeepassDriver};
use neotales_vaults::SecretValue;

let driver = KeepassDriver::new(Config {
    vault: "team".into(),
    path: "secrets.kdbx".into(),
    password: SecretValue::new(b"db-password".to_vec()),
})?;
```

### Writes and layout

- Writes are **disabled by default** to prevent unintended KDBX re-encryption or history churn. Enable writes explicitly via `driver.with_write_options(KdbxWriteOptions::default())`. Writes use an adjacent `.lock` file (`fs2`), temporary file + atomic rename, and write KDBX 4.1.
- Secrets live in the KDBX root group by entry title. Duplicate entry titles fail with `ErrorKind::Provider`.
- Certificates and keys are stored in marked groups (`neotales-vaults-certificates-v1` and `neotales-vaults-keys-v1`).
- **Removal**: `remove_*` moves an entry to the database recycle bin when enabled, or deletes it and records a tombstone; `purge = true` deletes active or uniquely matching recycled entries permanently. Versions are unsupported.

---

## age JSON (`age-json`)

Feature: `age-json` | Module: `neotales_vaults::age_json`

Stores versioned secrets, certificates, and keys in a local JSON file where every value is encrypted individually using native `age` recipients and identities (`neotales-age`).

Uses `neotales-age` (post-quantum ML-KEM-768 + X25519 keys `age1pq1...` / `AGE-SECRET-KEY-PQ-1...` by default, while also supporting legacy X25519 keys for decryption):

```rust
use neotales_vaults::age_json::{AgeJsonDriver, Config};
use neotales_vaults::SecretValue;

let driver = AgeJsonDriver::new(Config {
    vault: "local".into(),
    path: "/var/lib/app/vault.age.json".into(),
    recipients: vec!["age1pq1...".into()],
    identities: vec![SecretValue::new(b"AGE-SECRET-KEY-PQ-1...".to_vec())],
})?;
```

- **Capabilities**: Secrets, certificates, keys (get, set, ensure, list, remove), plus `UpdateSecretMetadata` (`set_secret_with`, `update_secret_metadata`).
- **Versioning**: Assigns monotonic UUIDv7 version strings; `GetOptions::version` reads any retained version.
- **Caveats**:
  - Parent directory of `path` must already exist.
  - Cooperating processes synchronize via an adjacent `.lock` file; do not let unrelated tools rewrite the file unlocked.
  - Resource names, versions, and deleted flags are visible JSON keys; individual payloads are `age`-encrypted (up to 1 MiB value / 16 MiB total file). No anti-rollback MAC over whole file history.

---

## age SQLite (`age-sqlite`)

Feature: `age-sqlite` | Module: `neotales_vaults::age_sqlite`

Stores versioned secrets, certificates, and keys in a bundled `rusqlite` SQLite database using `neotales-age` (post-quantum ML-KEM-768 + X25519 keys by default, with legacy X25519 decryption compatibility; mixing PQ and classic recipients in the same config is rejected).

```rust
use neotales_vaults::age_sqlite::{AgeSqliteDriver, Config};
use neotales_vaults::SecretValue;

let driver = AgeSqliteDriver::new(Config {
    vault: "local".into(),
    path: "/var/lib/app/vault.sqlite".into(),
    recipients: vec!["age1pq1...".into()],
    identities: vec![SecretValue::new(b"AGE-SECRET-KEY-PQ-1...".to_vec())],
})?;
```

- **Capabilities**: Secrets, certificates, keys (get, set, ensure, list, remove), plus `UpdateSecretMetadata`.
- **Transactions**: Each write commits pointer updates and ciphertext atomically inside a SQLite transaction, with value + metadata encrypted together and bound via ciphertext context to `(vault, kind, name, version)`.
- **Caveats**: Resource names and UUIDv7 versions are visible in SQLite columns; SQLite journal/WAL files may exist on disk.

---

## Local Crypto (`local-crypto`)

Feature: `local-crypto` | Module: `neotales_vaults::local_crypto`

Envelope encryption utility (not a `Driver`) that binds AES-256-GCM ciphertexts to a versioned 32-byte base64 key fetched from another `Client`.

```rust
use neotales_vaults::Client;
use neotales_vaults::local_crypto::{self, Config, LocalCrypto};

// Generate and store a 32-byte base64 key in another vault client:
let key = local_crypto::generate_key()?;
let key_version = key_client.set_secret("kms", "envelope-key", &key)?.version.unwrap();

let crypto = LocalCrypto::new(key_client, Config {
    vault: "kms".into(),
    key_name: "envelope-key".into(),
    key_version,
})?;
let ciphertext = crypto.encrypt(&plaintext, b"tenant-record-context")?;
let recovered = crypto.decrypt(&ciphertext, b"tenant-record-context")?;
```

- Authenticated Associated Data (AAD) binds `(vault, key_name, key_version, context)`.
- Also provides `encrypt_json_file` and `decrypt_json_file` for atomic encrypted local config files.
- Keep historical `key_version` values intact in the backing vault so older data remains readable.

---

## Local JSON (`local-json`)

Feature: `local-json` | Module: `neotales_vaults::local_json`

Versioned local JSON vault driver whose **entire JSON document** (names, versions, and values) is encrypted using `LocalCrypto` and protected by a sidecar `.lock` file.

```rust
use neotales_vaults::Client;
use neotales_vaults::local_json::{Config, LocalJsonDriver};

let driver = LocalJsonDriver::new(Config {
    vault: "local".into(),
    path: "/var/lib/app/secrets.enc.json".into(),
}, crypto)?;
let client = Client::new(driver);
```

- **Capabilities**: Secrets, certificates, and keys (get, set, ensure, list, remove). Maximum value size: 1 MiB.
- Unlike `age-json`, secret names and versions are not exposed in plaintext on disk because the full document is encrypted under the backing vault's `key_version`.

---

## Key and Certificate Generation (`crypto`)

Feature: `crypto` | Module: `neotales_vaults::crypto`

Pure-Rust cryptographic key and X.509 self-signed certificate generation backed by `rcgen`, `neotales-x509`, `x509-parser`, and `time`. Not a vault `Driver`; outputs core `Key` and `Certificate` types ready to store in `age-json`, `age-sqlite`, `keepass`, or `local-json`.

- `generate_key(id, Algorithm::{Ed25519, EcdsaP256}) -> Result<Key>`
- `generate_self_signed(&CertificateRequest) -> Result<GeneratedIdentity>`
- `certificate_der_to_pem` / `certificate_pem_to_der`
- `private_key_der_to_pem` / `private_key_pem_to_der`
