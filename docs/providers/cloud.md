# Cloud secret managers

Cloud providers implement secret operations only (`GetSecret`, `SetSecret`, `ListSecrets`, `RemoveSecret`, and `EnsureSecret` where noted). Key and certificate methods return `ErrorKind::Unsupported`.

---

## Azure Key Vault (`azure`, `azure-cli`)

Features: `azure` (HTTP driver), `azure-cli` (adds `az` subprocess credential source via `neotales-exec`) | Module: `neotales_vaults::azure`

Pure synchronous Key Vault data-plane client (`api-version=7.4`) over `ureq` with in-memory bearer token caching (refreshed 120s before expiry) and automatic single retry on HTTP `401 Unauthorized` for refreshable credential sources.

### Credential sources (`AzureCredential`)

| Variant / Constructor | Flow | Environment variables / inputs |
| --- | --- | --- |
| `StaticToken(SecretValue)` | Pre-obtained bearer token; never refreshed on 401 | Passed explicitly (`Config::with_token`) |
| `ClientSecret { tenant_id, client_id, client_secret, authority }` | Entra ID `client_credentials` grant for `https://vault.azure.net/.default` | `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, optional `AZURE_AUTHORITY_HOST` via `from_env_client_secret()` |
| `WorkloadIdentity { tenant_id, client_id, token_file, authority }` | AKS federated OIDC token exchange (`jwt-bearer`) | `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_FEDERATED_TOKEN_FILE`, optional `AZURE_AUTHORITY_HOST` via `from_env_workload_identity()` |
| `ManagedIdentity(ManagedIdentityConfig)` | App Service / Container Apps (`IDENTITY_ENDPOINT` + `IDENTITY_HEADER`), or VM / AKS IMDS (`169.254.169.254`, `Metadata: true`) | Optional `AZURE_CLIENT_ID`, `client_id` / `resource_id` / `object_id`, `IDENTITY_ENDPOINT` + `IDENTITY_HEADER` |
| `AzureCli` (`azure-cli` feature) | Runs `az account get-access-token --resource https://vault.azure.net --output json` via `neotales-exec` | Optional `AZURE_TENANT_ID`, `tenant_id`, `subscription` |
| `Chain(Vec<AzureCredential>)` | Tries credentials in order and uses first success | `AzureCredential::default_chain()`: WorkloadIdentity -> ClientSecret -> ManagedIdentity -> AzureCli (if enabled) |

### Examples

```rust
use neotales_vaults::{Client, SecretValue};
use neotales_vaults::azure::{AzureDriver, Config, ManagedIdentityConfig};

// Production: default environment / IMDS / Workload Identity chain
let client = Client::new(AzureDriver::new(Config::default_chain(
    "prod",
    "https://my-vault.vault.azure.net",
))?);

// Explicit service principal
let sp_client = Client::new(AzureDriver::new(Config::client_secret(
    "prod",
    "https://my-vault.vault.azure.net",
    "tenant-uuid",
    "client-uuid",
    SecretValue::new(b"client-secret".to_vec()),
))?);

// Explicit user-assigned managed identity
let mi_client = Client::new(AzureDriver::new(Config::managed_identity(
    "prod",
    "https://my-vault.vault.azure.net",
    ManagedIdentityConfig {
        client_id: Some("uami-client-id".into()),
        ..ManagedIdentityConfig::default()
    },
))?);
```

### Caveats
- Maximum secret payload: 25 KiB UTF-8 text.
- Secret names and versions may contain ASCII alphanumeric characters and `-` (up to 127 chars).
- Pagination links (`nextLink`) must share the exact vault origin and path; cross-origin links are rejected before credentials are sent.
- `remove_secret` soft-deletes the whole secret; `purge = true` calls `DELETE /deletedsecrets/{name}` on an **already soft-deleted** secret (subject to purge protection). `version` removal is unsupported.

---

## AWS Secrets Manager (`aws`, `aws-cli`)

Features: `aws` (direct HTTP + SigV4), `aws-cli` (adds `aws` CLI subprocess credential source via `neotales-exec`) | Module: `neotales_vaults::aws`

Pure synchronous direct HTTP Secrets Manager client (`x-amz-json-1.1`) using `ureq`, `hmac`, and `sha2` SigV4 signing — no `aws-sdk-*` and no `tokio` runtime. Resolves, caches (120s refresh skew), and re-signs once on `ExpiredTokenException` / `ExpiredToken` for refreshable credential sources.

### Credential sources (`AwsCredential`)

| Variant / Constructor | Flow | Environment variables / inputs |
| --- | --- | --- |
| `Static { access_key_id, secret_access_key, session_token }` | Fixed IAM / STS credentials | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN` via `from_env()` |
| `WebIdentity { role_arn, role_session_name, token_file, sts_endpoint }` | STS `AssumeRoleWithWebIdentity` HTTPS POST with OIDC token | `AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ROLE_SESSION_NAME` via `from_env_web_identity()` |
| `Container(ContainerCredentialsConfig)` | ECS / EKS Pod Identity HTTP endpoint | `AWS_CONTAINER_CREDENTIALS_FULL_URI` or `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` (`169.254.170.2`), `AWS_CONTAINER_AUTHORIZATION_TOKEN[_FILE]` via `from_env_container()` |
| `AwsCli` (`aws-cli` feature) | Runs `aws configure export-credentials --format process` via `neotales-exec` | Optional `AWS_PROFILE` |
| `Imds(ImdsConfig)` | EC2 IMDSv2 (`PUT /latest/api/token` + role credential fetch from `169.254.169.254`) | Optional custom `endpoint` and `role` |
| `Chain(Vec<AwsCredential>)` | Tries credentials in order | `AwsCredential::default_chain()`: Env -> WebIdentity -> Container -> AwsCli (if enabled) -> IMDSv2 |

### Examples

```rust
use neotales_vaults::{Client, SecretValue};
use neotales_vaults::aws::{AwsDriver, Config, removal_with_recovery_days};

// Default credential chain for AWS Secrets Manager in us-east-1
let client = Client::new(AwsDriver::new(Config::default_chain("prod", "us-east-1"))?);

// Static credentials
let static_client = Client::new(AwsDriver::new(Config::with_static_credentials(
    "prod",
    "us-east-1",
    "AKIA...",
    SecretValue::new(b"secret-access-key".to_vec()),
    None,
))?);

// Schedule deletion with a 14-day recovery window
client.remove_secret("prod", "old-secret", &removal_with_recovery_days(14)?)?;
```

### Capabilities and caveats
- Supports `GetSecret`, `SetSecret` (`PutSecretValue`), `EnsureSecret` (`CreateSecret` with `ResourceExistsException` fallback), `ListSecrets` (paginated), `RemoveSecret` (`DeleteSecret`).
- Maximum payload: 65,536 bytes (`SecretBinary` writes base64-encoded bytes; `GetSecretValue` reads either `SecretString` or `SecretBinary`).
- `EnsureSecret` creates a new secret if missing; `SetSecret` (`PutSecretValue`) requires the secret to exist or uses `ensure_value` / `CreateSecret`.
- `remove_secret` with `purge = true` sets `ForceDeleteWithoutRecovery = true`; custom recovery window requires `removal_with_recovery_days(7..=30)` and cannot be combined with `purge`. Individual versions cannot be deleted.

---

## Google Cloud Secret Manager (`gcp`)

Feature: `gcp` | Module: `neotales_vaults::gcp`

gRPC client over `tonic`, `prost`, and `tokio` targeting `https://secretmanager.googleapis.com` with CRC32C payload integrity checks and explicit OAuth bearer token configuration.

```rust
use neotales_vaults::{Client, SecretValue};
use neotales_vaults::gcp::{Config, GcpDriver, removal_with_etag};

let driver = GcpDriver::new(Config {
    vault: "prod".into(),
    project: "my-gcp-project".into(),
    endpoint: "https://secretmanager.googleapis.com".into(),
    token: SecretValue::new(b"ya29.oauth-access-token".to_vec()),
    allow_http_loopback: false,
})?;
let client = Client::new(driver);

// Optional optimistic concurrency etag precondition on removal:
client.remove_secret("prod", "old-secret", &removal_with_etag("W/\"etag\"")?)?;
```

- **Capabilities**: `GetSecret`, `SetSecret`, `ListSecrets`, `RemoveSecret`.
- **Caveats**:
  - `Config::token` accepts a caller-managed OAuth access token.
  - `set_secret` adds a new secret version to an existing Secret Manager secret (`AddSecretVersion`).
  - `remove_secret` without `version` deletes the whole secret resource (`DeleteSecret` — irreversible). With `version`, `remove_secret` disables that version (`DisableSecretVersion`), or destroys it (`DestroySecretVersion`) when `purge = true`.
