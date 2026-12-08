# Configuration, Registry, URIs, and Retries

## Security and error model

`neotales-vaults` sets `#![forbid(unsafe_code)]`. Sensitive byte buffers are wrapped in `SecretValue` (redacted `Debug` implementation and `ZeroizeOnDrop`). Errors use `Error { pub kind: ErrorKind, pub message: String }`, and drivers must never include secret values, access keys, bearer tokens, or private keys in error messages or logs.

| `ErrorKind` | Meaning | Retried automatically? |
| --- | --- | --- |
| `InvalidInput` | Malformed URI, illegal name/version, insecure HTTP URL, invalid key length | No |
| `NotFound` | Vault name is not registered or secret/version does not exist | No |
| `Authentication` | Missing, rejected, or expired credential that could not be refreshed | No |
| `PermissionDenied` | Authenticated caller lacks permission (HTTP 403 / RBAC / purge protection) | No |
| `Unsupported` | Driver does not implement the requested `Capability` or `RemoveOptions` flag | No |
| `Transient` | Network failure, timeout, HTTP 408/429/5xx, or throttling | Read / `EnsureSecret` only |
| `Provider` | Protocol violation, unexpected ID/version mismatch, or unrecoverable provider failure | No |

## Registering vaults and resolving `nv://` URIs

`Registry` maps logical vault names to configured `Client` instances without contacting any backend at registration time.

```rust
use neotales_vaults::{Client, Driver, Registry};

fn setup(vault_name: &str, client: Client) -> neotales_vaults::Result<Registry> {
    let mut registry = Registry::new();
    registry.register(vault_name, client)?;
    assert!(registry.contains(vault_name));
    Ok(registry)
}
```

Helpful `Registry` methods:
- `register(name, client)`: validates `name` against `VaultUri` host rules and rejects duplicates.
- `register_driver(name, Arc<dyn Driver>)`: wraps an `Arc` driver with default `Client` retry settings.
- `client(name)`: returns `&Client` for direct typed calls (`get`, `set_secret`, `list_secrets`, `remove_secret`, etc.).
- `vault_names()`: returns sorted `&str` names of registered vaults.
- `get_uri(uri)` / `get_many_uris(uris)`: resolves one or multiple `nv://` strings in one call.

### URI grammar

```text
nv://<vault>/<kind>/<name>[/<version>][?key=value&...]
```

- `<kind>`: `secrets`, `certificates`, or `keys` (mapped to `ResourceKind::{Secret, Certificate, Key}`).
- `<name>`: percent-decoded non-empty segment; must not contain path traversal (`..`).
- `<version>`: optional version segment.
- Query parameters: passed into `GetOptions` (provider-specific parameters must be rejected with `ErrorKind::Unsupported` if a driver does not accept query options). Unknown or malformed schemes are rejected with `ErrorKind::InvalidInput`.

## Retry policies and write safety

`Client` integrates `neotales-retry` and `neotales-resilience`. Retry policy precedence from highest to lowest:

1. Per-call `GetOptions { version, retry: Some(policy) }`
2. Per-client `Client::new(driver).with_retry_policy(Some(policy))`
3. Process-wide `neotales_vaults::set_global_retry_policy(Some(policy))`

Important guarantees:
- **Only `ErrorKind::Transient` errors are retried.** Non-transient errors (`NotFound`, `Authentication`, `PermissionDenied`, `InvalidInput`, `Provider`, `Unsupported`) return immediately.
- **Direct writes (`set_secret`, `set_certificate`, `set_key`, `update_secret_metadata`) and removals (`remove_*`) are never automatically retried**, avoiding duplicate mutations when an outcome is unknown.
- **`EnsureSecret::ensure_secret` / `EnsureSecret::ensure_value`** check for an existing secret first; when missing, they call `Driver::ensure_secret` (which providers like AWS Secrets Manager and Vault KV v2 override with conditional-create CAS/CreateSecret semantics) and re-check on ambiguous transient write errors before surfacing failure.
- Retries use synchronous sleeps (`std::thread::sleep`), with no async runtime dependency.

## Telemetry: `metrics` and `tracing`

`Client` records operation telemetry via the `metrics` facade and `tracing`:
- Counters: `neotales_vaults_operations_total` (`operation`, `outcome`) and retry attempt counters.
- Histograms: `neotales_vaults_operation_duration_seconds` (`operation`, `outcome`).
- Only operation kind and success/failure outcome are attached as labels; resource names, vault paths, keys, and secret bytes are never emitted.
- Both `metrics` and `tracing` are zero-overhead no-ops unless your application installs a recorder or subscriber.

## External CLI execution

Features that spawn subprocesses (`vaultwarden`, `azure-cli`, `aws-cli`) execute binaries exclusively via `neotales-exec` (`neotales_exec::Command`) with explicit timeouts (30s–45s), isolated environment clearing where required (for example clearing ambient `BW_SESSION`/`BW_CLIENTID`/`BW_CLIENTSECRET` before running `bw`), and capped output buffers.

## HTTP transport invariants

All HTTP drivers (`vault`, `infisical`, `azure`, `aws`) share the same transport rules:
- Redirects are disabled (`max_redirects(0)`) so bearer tokens or SigV4 headers are never forwarded across redirect targets.
- HTTPS is required for all non-loopback hosts, and `url` credentials (`user:pass@...`), queries, and fragments in base endpoint URLs are rejected.
- `allow_http_loopback = true` permits plain `http://` **only** when the parsed host is a literal loopback IP (`127.0.0.1` or `::1`), rejecting hostnames such as `http://localhost` to prevent DNS rebinding or proxy mistakes.
- Standard link-local cloud metadata endpoints (`169.254.169.254` for Azure/AWS IMDS and `169.254.170.2` for AWS ECS container credentials) are permitted over HTTP according to cloud platform specifications without disabling loopback checks on data-plane endpoints.
