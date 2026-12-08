//! Azure Key Vault secret data-plane provider and credential sources.

use crate::{
    Capability, Driver, Error, ErrorKind, GetOptions, Metadata, RemoveOptions, Response, Result,
    SecretValue,
};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

const DEFAULT_AUTHORITY: &str = "https://login.microsoftonline.com";
const DEFAULT_IMDS_ENDPOINT: &str = "http://169.254.169.254/metadata/identity/oauth2/token";
const KEY_VAULT_SCOPE: &str = "https://vault.azure.net/.default";
const KEY_VAULT_RESOURCE: &str = "https://vault.azure.net";
const TOKEN_REFRESH_SKEW: Duration = Duration::from_secs(120);
const IMDS_LINK_LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));

/// Configuration for Azure Managed Identity authentication.
#[derive(Clone, Debug, Default)]
pub struct ManagedIdentityConfig {
    /// Optional user-assigned managed identity client ID.
    pub client_id: Option<String>,
    /// Optional user-assigned managed identity ARM resource ID.
    pub resource_id: Option<String>,
    /// Optional user-assigned managed identity object (principal) ID.
    pub object_id: Option<String>,
    /// Optional IMDS token endpoint override. Defaults to
    /// `http://169.254.169.254/metadata/identity/oauth2/token` when App Service
    /// environment variables are absent.
    pub imds_endpoint: Option<String>,
    /// Optional App Service / Container Apps identity endpoint override.
    /// Defaults to `IDENTITY_ENDPOINT` when `IDENTITY_HEADER` is set.
    pub identity_endpoint: Option<String>,
    /// Optional App Service / Container Apps identity secret header value.
    /// Defaults to `IDENTITY_HEADER` when set in the process environment.
    pub identity_header: Option<SecretValue>,
}

/// Credential sources supported by [`AzureDriver`].
#[derive(Clone, Debug)]
pub enum AzureCredential {
    /// Pre-obtained Azure Key Vault bearer token. Never refreshed automatically.
    StaticToken(SecretValue),
    /// Microsoft Entra ID service principal (`client_credentials` grant).
    ClientSecret {
        /// Entra ID tenant UUID or verified domain.
        tenant_id: String,
        /// Application (client) ID.
        client_id: String,
        /// Client secret.
        client_secret: SecretValue,
        /// Optional Entra authority URL override (defaults to `https://login.microsoftonline.com`).
        authority: Option<String>,
    },
    /// Azure Managed Identity (App Service `IDENTITY_ENDPOINT` or VM/AKS IMDS).
    ManagedIdentity(ManagedIdentityConfig),
    /// Azure Kubernetes Workload Identity federated token exchange (`AZURE_FEDERATED_TOKEN_FILE`).
    WorkloadIdentity {
        /// Entra ID tenant UUID or verified domain.
        tenant_id: String,
        /// Application (client) ID.
        client_id: String,
        /// Path to the projected federated OIDC token file.
        token_file: PathBuf,
        /// Optional Entra authority URL override (defaults to `https://login.microsoftonline.com`).
        authority: Option<String>,
    },
    /// Azure CLI (`az account get-access-token`) invoked via `neotales-exec`.
    #[cfg(feature = "azure-cli")]
    AzureCli {
        /// CLI binary name or path (typically `"az"`).
        program: PathBuf,
        /// Optional Entra tenant ID (`--tenant`).
        tenant_id: Option<String>,
        /// Optional subscription ID or name (`--subscription`).
        subscription: Option<String>,
    },
    /// Ordered credential chain: uses the first source that produces a token.
    Chain(Vec<AzureCredential>),
}

impl AzureCredential {
    /// Build a credential from a pre-obtained Key Vault access token.
    pub fn static_token(token: SecretValue) -> Self {
        Self::StaticToken(token)
    }

    /// Build a service principal credential from `AZURE_TENANT_ID`,
    /// `AZURE_CLIENT_ID`, and `AZURE_CLIENT_SECRET` (plus optional
    /// `AZURE_AUTHORITY_HOST`), returning `None` if any required variable is
    /// missing or empty.
    pub fn from_env_client_secret() -> Option<Self> {
        let tenant_id = non_empty_env("AZURE_TENANT_ID")?;
        let client_id = non_empty_env("AZURE_CLIENT_ID")?;
        let secret = std::env::var_os("AZURE_CLIENT_SECRET").filter(|v| !v.is_empty())?;
        let client_secret = SecretValue::new(secret.into_encoded_bytes());
        Some(Self::ClientSecret {
            tenant_id,
            client_id,
            client_secret,
            authority: non_empty_env("AZURE_AUTHORITY_HOST"),
        })
    }

    /// Build a workload identity credential from `AZURE_TENANT_ID`,
    /// `AZURE_CLIENT_ID`, and `AZURE_FEDERATED_TOKEN_FILE` (plus optional
    /// `AZURE_AUTHORITY_HOST`), returning `None` if any required variable is
    /// missing or empty.
    pub fn from_env_workload_identity() -> Option<Self> {
        let tenant_id = non_empty_env("AZURE_TENANT_ID")?;
        let client_id = non_empty_env("AZURE_CLIENT_ID")?;
        let token_file = PathBuf::from(non_empty_env("AZURE_FEDERATED_TOKEN_FILE")?);
        Some(Self::WorkloadIdentity {
            tenant_id,
            client_id,
            token_file,
            authority: non_empty_env("AZURE_AUTHORITY_HOST"),
        })
    }

    /// Build a Managed Identity credential, reading optional `AZURE_CLIENT_ID`,
    /// `IDENTITY_ENDPOINT`, and `IDENTITY_HEADER` from the environment.
    pub fn from_env_managed_identity() -> Self {
        let identity_endpoint = non_empty_env("IDENTITY_ENDPOINT");
        let identity_header = std::env::var_os("IDENTITY_HEADER")
            .filter(|v| !v.is_empty())
            .map(|v| SecretValue::new(v.into_encoded_bytes()));
        Self::ManagedIdentity(ManagedIdentityConfig {
            client_id: non_empty_env("AZURE_CLIENT_ID"),
            identity_endpoint,
            identity_header,
            ..ManagedIdentityConfig::default()
        })
    }

    /// Build an Azure CLI credential running `az`.
    #[cfg(feature = "azure-cli")]
    pub fn azure_cli() -> Self {
        Self::AzureCli {
            program: PathBuf::from("az"),
            tenant_id: non_empty_env("AZURE_TENANT_ID"),
            subscription: None,
        }
    }

    /// Default Azure credential resolution chain:
    /// 1. Workload Identity (`AZURE_FEDERATED_TOKEN_FILE` when set)
    /// 2. Service Principal (`AZURE_TENANT_ID`/`AZURE_CLIENT_ID`/`AZURE_CLIENT_SECRET` when set)
    /// 3. Managed Identity (App Service `IDENTITY_ENDPOINT` or IMDS)
    /// 4. Azure CLI (`az`, when the `azure-cli` feature is enabled)
    pub fn default_chain() -> Self {
        let mut chain = Vec::new();
        if let Some(workload) = Self::from_env_workload_identity() {
            chain.push(workload);
        }
        if let Some(secret) = Self::from_env_client_secret() {
            chain.push(secret);
        }
        chain.push(Self::from_env_managed_identity());
        #[cfg(feature = "azure-cli")]
        chain.push(Self::azure_cli());
        Self::Chain(chain)
    }

    fn is_static(&self) -> bool {
        matches!(self, Self::StaticToken(_))
    }
}

/// Configuration for a single Azure Key Vault and credential source.
#[derive(Clone, Debug)]
pub struct Config {
    /// Registry vault name.
    pub vault: String,
    /// Vault HTTPS endpoint, optionally including an emulator path.
    pub address: String,
    /// Credential source used to obtain Key Vault bearer tokens.
    pub credential: AzureCredential,
    /// Permit HTTP only for a literal loopback IP (also applies to local test
    /// Entra/IMDS/App Service endpoints; standard IMDS `169.254.169.254` is
    /// always permitted over HTTP).
    pub allow_http_loopback: bool,
}

impl Config {
    /// Configure an Azure Key Vault using a static Key Vault bearer token.
    pub fn with_token(
        vault: impl Into<String>,
        address: impl Into<String>,
        token: SecretValue,
        allow_http_loopback: bool,
    ) -> Self {
        Self {
            vault: vault.into(),
            address: address.into(),
            credential: AzureCredential::StaticToken(token),
            allow_http_loopback,
        }
    }

    /// Configure an Azure Key Vault using an Entra ID service principal secret.
    pub fn client_secret(
        vault: impl Into<String>,
        address: impl Into<String>,
        tenant_id: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: SecretValue,
    ) -> Self {
        Self {
            vault: vault.into(),
            address: address.into(),
            credential: AzureCredential::ClientSecret {
                tenant_id: tenant_id.into(),
                client_id: client_id.into(),
                client_secret,
                authority: None,
            },
            allow_http_loopback: false,
        }
    }

    /// Configure an Azure Key Vault using Azure Managed Identity.
    pub fn managed_identity(
        vault: impl Into<String>,
        address: impl Into<String>,
        managed: ManagedIdentityConfig,
    ) -> Self {
        Self {
            vault: vault.into(),
            address: address.into(),
            credential: AzureCredential::ManagedIdentity(managed),
            allow_http_loopback: false,
        }
    }

    /// Configure an Azure Key Vault using Azure Workload Identity.
    pub fn workload_identity(
        vault: impl Into<String>,
        address: impl Into<String>,
        tenant_id: impl Into<String>,
        client_id: impl Into<String>,
        token_file: impl Into<PathBuf>,
    ) -> Self {
        Self {
            vault: vault.into(),
            address: address.into(),
            credential: AzureCredential::WorkloadIdentity {
                tenant_id: tenant_id.into(),
                client_id: client_id.into(),
                token_file: token_file.into(),
                authority: None,
            },
            allow_http_loopback: false,
        }
    }

    /// Configure an Azure Key Vault using [`AzureCredential::default_chain`].
    pub fn default_chain(vault: impl Into<String>, address: impl Into<String>) -> Self {
        Self {
            vault: vault.into(),
            address: address.into(),
            credential: AzureCredential::default_chain(),
            allow_http_loopback: false,
        }
    }

    /// Configure an Azure Key Vault using the Azure CLI (`az`).
    #[cfg(feature = "azure-cli")]
    pub fn azure_cli(vault: impl Into<String>, address: impl Into<String>) -> Self {
        Self {
            vault: vault.into(),
            address: address.into(),
            credential: AzureCredential::azure_cli(),
            allow_http_loopback: false,
        }
    }
}

struct CachedToken {
    token: SecretValue,
    expires_at: Option<Instant>,
}

/// Azure Key Vault secret provider.
pub struct AzureDriver {
    config: Config,
    base: Url,
    agent: ureq::Agent,
    cache: Mutex<Option<CachedToken>>,
}

#[derive(Deserialize, Zeroize)]
#[zeroize(drop)]
struct SecretResponse {
    value: String,
    id: String,
}
#[derive(Serialize)]
struct WriteBody<'a> {
    value: &'a str,
}
#[derive(Deserialize)]
struct ListResponse {
    value: Vec<ListEntry>,
    #[serde(rename = "nextLink")]
    next_link: Option<String>,
}
#[derive(Deserialize)]
struct ListEntry {
    id: String,
}

#[derive(Deserialize, Zeroize)]
#[zeroize(drop)]
struct TokenResponse {
    #[serde(default)]
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    expires_on: Option<ExpiresOn>,
}

#[derive(Deserialize, Zeroize)]
#[serde(untagged)]
enum ExpiresOn {
    String(String),
    Number(u64),
}

#[derive(Deserialize)]
struct TokenErrorResponse {
    #[serde(default)]
    error: Option<String>,
}

#[cfg(feature = "azure-cli")]
#[derive(Deserialize, Zeroize)]
#[zeroize(drop)]
struct CliTokenResponse {
    #[serde(rename = "accessToken")]
    access_token: String,
    #[serde(default)]
    expires_on: Option<u64>,
    #[serde(default, rename = "expiresOn")]
    expires_on_str: Option<String>,
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn error(kind: ErrorKind, message: &'static str) -> Error {
    Error::new(kind, message)
}

fn segment(s: &str) -> bool {
    !s.is_empty() && s.len() <= 127 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn valid_token_bytes(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn valid_tenant_segment(s: &str) -> bool {
    !s.is_empty() && !s.contains(['/', '\\', '?', '#', '&']) && !s.chars().any(char::is_whitespace)
}

fn validate_endpoint_url(
    raw: &str,
    allow_http_loopback: bool,
    allow_imds_link_local: bool,
) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| error(ErrorKind::InvalidInput, "invalid Azure URL"))?;
    let ip = url
        .host_str()
        .and_then(|s| s.trim_matches(['[', ']']).parse::<IpAddr>().ok());
    let loopback = ip.is_some_and(|addr| addr.is_loopback());
    let imds = allow_imds_link_local && ip == Some(IMDS_LINK_LOCAL);
    let scheme_ok = url.scheme() == "https"
        || (url.scheme() == "http" && ((allow_http_loopback && loopback) || imds));
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !scheme_ok
    {
        return Err(error(
            ErrorKind::InvalidInput,
            "invalid or insecure Azure URL",
        ));
    }
    Ok(url)
}

fn validate_credential(credential: &AzureCredential, allow_http_loopback: bool) -> Result<()> {
    match credential {
        AzureCredential::StaticToken(token) => {
            let text = std::str::from_utf8(token.expose())
                .map_err(|_| error(ErrorKind::InvalidInput, "invalid Azure token"))?;
            if !valid_token_bytes(text) {
                return Err(error(
                    ErrorKind::InvalidInput,
                    "invalid or empty Azure bearer token",
                ));
            }
        }
        AzureCredential::ClientSecret {
            tenant_id,
            client_id,
            client_secret,
            authority,
        } => {
            if !valid_tenant_segment(tenant_id)
                || client_id.is_empty()
                || client_secret.expose().is_empty()
            {
                return Err(error(
                    ErrorKind::InvalidInput,
                    "invalid Azure client_secret credential",
                ));
            }
            let auth_url = authority.as_deref().unwrap_or(DEFAULT_AUTHORITY);
            validate_endpoint_url(auth_url, allow_http_loopback, false)?;
        }
        AzureCredential::ManagedIdentity(managed) => {
            let selectors = [
                managed.client_id.as_ref(),
                managed.resource_id.as_ref(),
                managed.object_id.as_ref(),
            ]
            .into_iter()
            .filter(|v| v.is_some())
            .count();
            if selectors > 1 {
                return Err(error(
                    ErrorKind::InvalidInput,
                    "specify at most one managed identity selector",
                ));
            }
            if let Some(endpoint) = &managed.imds_endpoint {
                validate_endpoint_url(endpoint, allow_http_loopback, true)?;
            }
            if let Some(endpoint) = &managed.identity_endpoint {
                validate_endpoint_url(endpoint, allow_http_loopback, false)?;
                if managed
                    .identity_header
                    .as_ref()
                    .is_none_or(|h| h.expose().is_empty())
                {
                    return Err(error(
                        ErrorKind::InvalidInput,
                        "managed identity_endpoint requires identity_header",
                    ));
                }
            }
        }
        AzureCredential::WorkloadIdentity {
            tenant_id,
            client_id,
            token_file,
            authority,
        } => {
            if !valid_tenant_segment(tenant_id)
                || client_id.is_empty()
                || token_file.as_os_str().is_empty()
            {
                return Err(error(
                    ErrorKind::InvalidInput,
                    "invalid Azure workload identity credential",
                ));
            }
            let auth_url = authority.as_deref().unwrap_or(DEFAULT_AUTHORITY);
            validate_endpoint_url(auth_url, allow_http_loopback, false)?;
        }
        #[cfg(feature = "azure-cli")]
        AzureCredential::AzureCli { program, .. } => {
            if program.as_os_str().is_empty() {
                return Err(error(
                    ErrorKind::InvalidInput,
                    "invalid Azure CLI program path",
                ));
            }
        }
        AzureCredential::Chain(chain) => {
            if chain.is_empty() {
                return Err(error(
                    ErrorKind::InvalidInput,
                    "Azure credential chain must not be empty",
                ));
            }
            for entry in chain {
                validate_credential(entry, allow_http_loopback)?;
            }
        }
    }
    Ok(())
}

fn token_expiry_instant(
    now: Instant,
    expires_in: Option<u64>,
    expires_on: Option<&ExpiresOn>,
) -> Option<Instant> {
    if let Some(secs) = expires_in {
        return now.checked_add(Duration::from_secs(secs));
    }
    let unix_secs = match expires_on {
        Some(ExpiresOn::Number(n)) => Some(*n),
        Some(ExpiresOn::String(s)) => s.trim().parse::<u64>().ok(),
        None => None,
    }?;
    let current_unix = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let remaining = unix_secs.saturating_sub(current_unix);
    now.checked_add(Duration::from_secs(remaining))
}

fn form_encode(pairs: &[(&str, &str)]) -> Zeroizing<String> {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for &(k, v) in pairs {
        serializer.append_pair(k, v);
    }
    Zeroizing::new(serializer.finish())
}

impl AzureDriver {
    /// Validate the endpoint and credentials without network access.
    pub fn new(config: Config) -> Result<Self> {
        let base = validate_endpoint_url(&config.address, config.allow_http_loopback, false)
            .map_err(|_| {
                error(
                    ErrorKind::InvalidInput,
                    "invalid or insecure Azure configuration",
                )
            })?;
        if config.vault.is_empty() {
            return Err(error(
                ErrorKind::InvalidInput,
                "invalid or insecure Azure configuration",
            ));
        }
        validate_credential(&config.credential, config.allow_http_loopback)?;
        let settings = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(20)))
            .build();
        Ok(Self {
            config,
            base,
            agent: ureq::Agent::new_with_config(settings),
            cache: Mutex::new(None),
        })
    }

    fn endpoint(&self, vault: &str, name: &str, version: Option<&str>) -> Result<Url> {
        if vault != self.config.vault {
            return Err(error(ErrorKind::NotFound, "vault is not configured"));
        }
        if !segment(name) || version.is_some_and(|v| !segment(v)) {
            return Err(error(
                ErrorKind::InvalidInput,
                "invalid Azure secret name or version",
            ));
        }
        let mut url = self.base.clone();
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|_| error(ErrorKind::InvalidInput, "invalid Azure endpoint"))?;
            path.pop_if_empty().push("secrets").push(name);
            if let Some(version) = version {
                path.push(version);
            }
        }
        url.query_pairs_mut().append_pair("api-version", "7.4");
        Ok(url)
    }

    fn bearer_header(&self, force_refresh: bool) -> Result<Zeroizing<String>> {
        if let AzureCredential::StaticToken(token) = &self.config.credential {
            let text = std::str::from_utf8(token.expose())
                .map_err(|_| error(ErrorKind::InvalidInput, "invalid Azure token"))?;
            return Ok(Zeroizing::new(format!("Bearer {text}")));
        }

        let mut guard = self
            .cache
            .lock()
            .map_err(|_| error(ErrorKind::Provider, "Azure token cache poisoned"))?;
        let now = Instant::now();
        if !force_refresh
            && let Some(cached) = guard.as_ref()
            && cached
                .expires_at
                .is_none_or(|exp| now.checked_add(TOKEN_REFRESH_SKEW).is_some_and(|t| t < exp))
        {
            let text = std::str::from_utf8(cached.token.expose())
                .map_err(|_| error(ErrorKind::Authentication, "invalid cached Azure token"))?;
            return Ok(Zeroizing::new(format!("Bearer {text}")));
        }

        let fresh = self.acquire_token(&self.config.credential)?;
        let header = {
            let text = std::str::from_utf8(fresh.token.expose())
                .map_err(|_| error(ErrorKind::Authentication, "invalid Azure token"))?;
            Zeroizing::new(format!("Bearer {text}"))
        };
        *guard = Some(fresh);
        Ok(header)
    }

    fn acquire_token(&self, credential: &AzureCredential) -> Result<CachedToken> {
        match credential {
            AzureCredential::StaticToken(token) => Ok(CachedToken {
                token: token.clone(),
                expires_at: None,
            }),
            AzureCredential::ClientSecret {
                tenant_id,
                client_id,
                client_secret,
                authority,
            } => {
                let secret = std::str::from_utf8(client_secret.expose())
                    .map_err(|_| error(ErrorKind::InvalidInput, "invalid Azure client secret"))?;
                let body = form_encode(&[
                    ("grant_type", "client_credentials"),
                    ("client_id", client_id),
                    ("client_secret", secret),
                    ("scope", KEY_VAULT_SCOPE),
                ]);
                self.post_entra_token(authority.as_deref(), tenant_id, body.as_bytes())
            }
            AzureCredential::WorkloadIdentity {
                tenant_id,
                client_id,
                token_file,
                authority,
            } => {
                let raw = Zeroizing::new(std::fs::read_to_string(token_file).map_err(|_| {
                    error(
                        ErrorKind::Authentication,
                        "could not read Azure federated token file",
                    )
                })?);
                let assertion = raw.trim();
                if assertion.is_empty() {
                    return Err(error(
                        ErrorKind::Authentication,
                        "Azure federated token file is empty",
                    ));
                }
                let body = form_encode(&[
                    ("grant_type", "client_credentials"),
                    ("client_id", client_id),
                    (
                        "client_assertion_type",
                        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                    ),
                    ("client_assertion", assertion),
                    ("scope", KEY_VAULT_SCOPE),
                ]);
                self.post_entra_token(authority.as_deref(), tenant_id, body.as_bytes())
            }
            AzureCredential::ManagedIdentity(managed) => self.acquire_managed_identity(managed),
            #[cfg(feature = "azure-cli")]
            AzureCredential::AzureCli {
                program,
                tenant_id,
                subscription,
            } => self.acquire_cli_token(program, tenant_id.as_deref(), subscription.as_deref()),
            AzureCredential::Chain(chain) => {
                let mut last_error = error(
                    ErrorKind::Authentication,
                    "no Azure credential succeeded in chain",
                );
                for entry in chain {
                    match self.acquire_token(entry) {
                        Ok(token) => return Ok(token),
                        Err(err) => last_error = err,
                    }
                }
                Err(last_error)
            }
        }
    }

    fn post_entra_token(
        &self,
        authority: Option<&str>,
        tenant_id: &str,
        form_body: &[u8],
    ) -> Result<CachedToken> {
        let mut url = validate_endpoint_url(
            authority.unwrap_or(DEFAULT_AUTHORITY),
            self.config.allow_http_loopback,
            false,
        )?;
        url.path_segments_mut()
            .map_err(|_| error(ErrorKind::InvalidInput, "invalid Azure authority URL"))?
            .pop_if_empty()
            .push(tenant_id)
            .push("oauth2")
            .push("v2.0")
            .push("token");

        let response = self
            .agent
            .post(url.as_str())
            .header("Content-Type", "application/x-www-form-urlencoded")
            .send(form_body)
            .map_err(|_| error(ErrorKind::Transient, "Azure token request failed"))?;
        Self::parse_token_response(response)
    }

    fn acquire_managed_identity(&self, managed: &ManagedIdentityConfig) -> Result<CachedToken> {
        let app_service_endpoint = managed
            .identity_endpoint
            .as_deref()
            .map(str::to_owned)
            .or_else(|| non_empty_env("IDENTITY_ENDPOINT"));
        let app_service_header = managed.identity_header.clone().or_else(|| {
            std::env::var_os("IDENTITY_HEADER")
                .filter(|v| !v.is_empty())
                .map(|v| SecretValue::new(v.into_encoded_bytes()))
        });

        let response = if let (Some(endpoint), Some(secret)) =
            (app_service_endpoint, app_service_header)
        {
            let mut url = validate_endpoint_url(&endpoint, self.config.allow_http_loopback, false)?;
            {
                let mut query = url.query_pairs_mut();
                query.append_pair("api-version", "2019-08-01");
                query.append_pair("resource", KEY_VAULT_RESOURCE);
                if let Some((key, val)) = identity_selector_pair(managed, "mi_res_id") {
                    query.append_pair(key, val);
                }
            }
            let secret_header = std::str::from_utf8(secret.expose())
                .map_err(|_| error(ErrorKind::InvalidInput, "invalid Azure identity header"))?;
            self.agent
                .get(url.as_str())
                .header("X-IDENTITY-HEADER", secret_header)
                .call()
                .map_err(|_| {
                    error(
                        ErrorKind::Transient,
                        "Azure App Service token request failed",
                    )
                })?
        } else {
            let endpoint = managed
                .imds_endpoint
                .as_deref()
                .unwrap_or(DEFAULT_IMDS_ENDPOINT);
            let mut url = validate_endpoint_url(endpoint, self.config.allow_http_loopback, true)?;
            {
                let mut query = url.query_pairs_mut();
                query.append_pair("api-version", "2018-02-01");
                query.append_pair("resource", KEY_VAULT_RESOURCE);
                if let Some((key, val)) = identity_selector_pair(managed, "msi_res_id") {
                    query.append_pair(key, val);
                }
            }
            self.agent
                .get(url.as_str())
                .header("Metadata", "true")
                .call()
                .map_err(|_| error(ErrorKind::Transient, "Azure IMDS token request failed"))?
        };
        Self::parse_token_response(response)
    }

    #[cfg(feature = "azure-cli")]
    fn acquire_cli_token(
        &self,
        program: &std::path::Path,
        tenant_id: Option<&str>,
        subscription: Option<&str>,
    ) -> Result<CachedToken> {
        let mut cmd = neotales_exec::Command::new(program)
            .args([
                "account",
                "get-access-token",
                "--resource",
                KEY_VAULT_RESOURCE,
                "--output",
                "json",
            ])
            .timeout(Duration::from_secs(30));
        if let Some(tenant) = tenant_id {
            cmd = cmd.args(["--tenant", tenant]);
        }
        if let Some(sub) = subscription {
            cmd = cmd.args(["--subscription", sub]);
        }
        let output = cmd.output().map_err(|err| match err {
            neotales_exec::Error::TimedOut { .. } => {
                error(ErrorKind::Transient, "Azure CLI token request timed out")
            }
            _ => error(ErrorKind::Authentication, "failed to invoke Azure CLI"),
        })?;
        if !output.status.success() {
            return Err(error(
                ErrorKind::Authentication,
                "Azure CLI could not obtain access token",
            ));
        }
        let stdout = Zeroizing::new(output.stdout);
        let parsed: CliTokenResponse = serde_json::from_slice(&stdout).map_err(|_| {
            error(
                ErrorKind::Provider,
                "Azure CLI returned invalid JSON token output",
            )
        })?;
        if !valid_token_bytes(&parsed.access_token) {
            return Err(error(
                ErrorKind::Authentication,
                "Azure CLI returned an empty or malformed token",
            ));
        }
        let expires_at = parsed
            .expires_on
            .and_then(|ts| token_expiry_instant(Instant::now(), None, Some(&ExpiresOn::Number(ts))))
            .or_else(|| {
                parsed
                    .expires_on_str
                    .as_deref()
                    .and_then(|s| s.parse::<u64>().ok())
                    .and_then(|ts| {
                        token_expiry_instant(Instant::now(), None, Some(&ExpiresOn::Number(ts)))
                    })
            });
        Ok(CachedToken {
            token: SecretValue::new(parsed.access_token.as_bytes().to_vec()),
            expires_at,
        })
    }

    fn parse_token_response(mut response: ureq::http::Response<ureq::Body>) -> Result<CachedToken> {
        let status = response.status().as_u16();
        let bytes = Zeroizing::new(
            response
                .body_mut()
                .with_config()
                .limit(1024 * 1024)
                .read_to_vec()
                .map_err(|_| error(ErrorKind::Provider, "invalid Azure token response"))?,
        );
        if !(200..=299).contains(&status) {
            let err_code = serde_json::from_slice::<TokenErrorResponse>(&bytes)
                .ok()
                .and_then(|e| e.error);
            return Err(match (status, err_code.as_deref()) {
                (400, Some("invalid_client" | "unauthorized_client" | "invalid_grant"))
                | (401, _) => error(
                    ErrorKind::Authentication,
                    "Azure token authentication failed",
                ),
                (403, _) => error(ErrorKind::PermissionDenied, "Azure token access denied"),
                (408 | 429 | 500..=599, _) => error(
                    ErrorKind::Transient,
                    "Azure token endpoint temporarily unavailable",
                ),
                _ => error(ErrorKind::Authentication, "Azure token acquisition failed"),
            });
        }
        let parsed: TokenResponse = serde_json::from_slice(&bytes)
            .map_err(|_| error(ErrorKind::Provider, "invalid Azure token JSON response"))?;
        if !valid_token_bytes(&parsed.access_token) {
            return Err(error(
                ErrorKind::Authentication,
                "Azure token endpoint returned an invalid access token",
            ));
        }
        let expires_at = token_expiry_instant(
            Instant::now(),
            parsed.expires_in,
            parsed.expires_on.as_ref(),
        );
        Ok(CachedToken {
            token: SecretValue::new(parsed.access_token.as_bytes().to_vec()),
            expires_at,
        })
    }

    fn send_with_auth_retry(
        &self,
        mut send: impl FnMut(&str) -> Result<ureq::http::Response<ureq::Body>>,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        let auth = self.bearer_header(false)?;
        let response = send(auth.as_str())?;
        if response.status().as_u16() == 401 && !self.config.credential.is_static() {
            let refreshed = self.bearer_header(true)?;
            return send(refreshed.as_str());
        }
        Ok(response)
    }

    fn status(status: u16) -> Result<()> {
        match status {
            200..=299 => Ok(()),
            401 => Err(error(
                ErrorKind::Authentication,
                "Azure authentication failed",
            )),
            403 => Err(error(ErrorKind::PermissionDenied, "Azure access denied")),
            404 => Err(error(ErrorKind::NotFound, "Azure secret not found")),
            408 | 429 | 500..=599 => Err(error(
                ErrorKind::Transient,
                "Azure service temporarily unavailable",
            )),
            _ => Err(error(ErrorKind::Provider, "Azure request failed")),
        }
    }

    fn parse(
        mut response: ureq::http::Response<ureq::Body>,
        expected_name: &str,
        expected_version: Option<&str>,
    ) -> Result<Response<SecretValue>> {
        Self::status(response.status().as_u16())?;
        let bytes = Zeroizing::new(
            response
                .body_mut()
                .with_config()
                .limit(4 * 1024 * 1024)
                .read_to_vec()
                .map_err(|_| error(ErrorKind::Provider, "invalid Azure response"))?,
        );
        let mut data: SecretResponse = serde_json::from_slice(&bytes)
            .map_err(|_| error(ErrorKind::Provider, "invalid Azure response"))?;
        let id = Url::parse(&data.id)
            .map_err(|_| error(ErrorKind::Provider, "invalid Azure secret ID"))?;
        let mut segments = id
            .path_segments()
            .ok_or_else(|| error(ErrorKind::Provider, "invalid Azure secret ID"))?;
        let version = segments
            .next_back()
            .filter(|v| segment(v))
            .ok_or_else(|| error(ErrorKind::Provider, "invalid Azure secret version"))?
            .to_owned();
        if id.query().is_some()
            || id.fragment().is_some()
            || segments.next_back() != Some(expected_name)
            || segments.next_back() != Some("secrets")
            || expected_version.is_some_and(|expected| expected != version)
        {
            return Err(error(
                ErrorKind::Provider,
                "Azure returned a different secret or version",
            ));
        }
        Ok(Response {
            value: SecretValue::new(std::mem::take(&mut data.value).into_bytes()),
            metadata: Metadata {
                version: Some(version),
                ..Metadata::default()
            },
        })
    }
}

fn identity_selector_pair<'a>(
    managed: &'a ManagedIdentityConfig,
    resource_param: &'a str,
) -> Option<(&'a str, &'a str)> {
    if let Some(client_id) = &managed.client_id {
        Some(("client_id", client_id.as_str()))
    } else if let Some(resource_id) = &managed.resource_id {
        Some((resource_param, resource_id.as_str()))
    } else {
        managed
            .object_id
            .as_deref()
            .map(|object_id| ("object_id", object_id))
    }
}

impl Driver for AzureDriver {
    fn supports(&self, c: Capability) -> bool {
        matches!(
            c,
            Capability::GetSecret
                | Capability::SetSecret
                | Capability::ListSecrets
                | Capability::RemoveSecret
        )
    }

    fn list_secrets(&self, vault: &str) -> Result<Vec<String>> {
        if vault != self.config.vault {
            return Err(error(ErrorKind::NotFound, "vault is not configured"));
        }
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| error(ErrorKind::InvalidInput, "invalid Azure endpoint"))?
            .pop_if_empty()
            .push("secrets");
        url.query_pairs_mut().append_pair("api-version", "7.4");
        let list_path = url.path().to_owned();
        let mut seen = std::collections::HashSet::new();
        let mut names = Vec::new();
        loop {
            if !seen.insert(url.to_string()) {
                return Err(error(ErrorKind::Provider, "Azure listing pagination loop"));
            }
            let page_url = url.as_str().to_owned();
            let mut response = self.send_with_auth_retry(|auth| {
                self.agent
                    .get(&page_url)
                    .header("Authorization", auth)
                    .call()
                    .map_err(|_| error(ErrorKind::Transient, "Azure listing request failed"))
            })?;
            Self::status(response.status().as_u16())?;
            let bytes = response
                .body_mut()
                .with_config()
                .limit(4 * 1024 * 1024)
                .read_to_vec()
                .map_err(|_| error(ErrorKind::Provider, "invalid Azure listing"))?;
            let page: ListResponse = serde_json::from_slice(&bytes)
                .map_err(|_| error(ErrorKind::Provider, "invalid Azure listing"))?;
            for entry in page.value {
                let id = Url::parse(&entry.id)
                    .map_err(|_| error(ErrorKind::Provider, "invalid Azure secret ID"))?;
                let prefix = format!("{list_path}/");
                // Floci's loopback emulator emits canonical Azure IDs instead
                // of its loopback URL. Never follow these IDs or relax the
                // same-origin restriction for pagination URLs.
                let emulator_host = self
                    .base
                    .host_str()
                    .and_then(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().ok())
                    .filter(|ip| ip.is_loopback() && self.config.allow_http_loopback)
                    .and_then(|_| self.base.path_segments()?.rfind(|s| !s.is_empty()))
                    .and_then(|s| s.strip_suffix("-keyvault"))
                    .filter(|s| segment(s))
                    .map(|name| format!("{name}.vault.azure.net"));
                let emulated_id = emulator_host.as_deref().is_some_and(|host| {
                    id.scheme() == "https" && id.host_str() == Some(host) && id.port().is_none()
                });
                let path_prefix = if emulated_id {
                    "/secrets/"
                } else {
                    prefix.as_str()
                };
                let name = id
                    .path()
                    .strip_prefix(path_prefix)
                    .filter(|name| segment(name))
                    .ok_or_else(|| error(ErrorKind::Provider, "invalid Azure secret ID"))?;
                if (!emulated_id && id.origin() != self.base.origin())
                    || id.query().is_some()
                    || id.fragment().is_some()
                    || !id.username().is_empty()
                    || id.password().is_some()
                {
                    return Err(error(ErrorKind::Provider, "invalid Azure secret ID"));
                }
                names.push(name.to_owned());
            }
            match page.next_link {
                None => break,
                Some(next) => {
                    let next = Url::parse(&next)
                        .map_err(|_| error(ErrorKind::Provider, "invalid Azure pagination URL"))?;
                    if next.origin() != self.base.origin()
                        || next.path() != list_path
                        || !next.username().is_empty()
                        || next.password().is_some()
                        || next.fragment().is_some()
                    {
                        return Err(error(ErrorKind::Provider, "invalid Azure pagination URL"));
                    }
                    url = next;
                }
            }
        }
        Ok(names)
    }

    fn remove_secret(&self, vault: &str, name: &str, options: &RemoveOptions) -> Result<()> {
        if options.version.is_some() || !options.query.is_empty() {
            return Err(error(
                ErrorKind::Unsupported,
                "unsupported Azure removal option",
            ));
        }
        let mut url = self.endpoint(vault, name, None)?;
        if options.purge {
            url.path_segments_mut()
                .map_err(|_| error(ErrorKind::Provider, "invalid Azure endpoint"))?
                .pop()
                .pop()
                .push("deletedsecrets")
                .push(name);
        }
        let response = self.send_with_auth_retry(|auth| {
            self.agent
                .delete(url.as_str())
                .header("Authorization", auth)
                .call()
                .map_err(|_| {
                    error(
                        ErrorKind::Provider,
                        "Azure removal failed; outcome may be unknown",
                    )
                })
        })?;
        Self::status(response.status().as_u16())
    }

    fn get_secret(
        &self,
        vault: &str,
        name: &str,
        options: &GetOptions,
    ) -> Result<Response<SecretValue>> {
        let url = self.endpoint(vault, name, options.version.as_deref())?;
        let response = self.send_with_auth_retry(|auth| {
            self.agent
                .get(url.as_str())
                .header("Authorization", auth)
                .call()
                .map_err(|_| error(ErrorKind::Transient, "Azure request failed"))
        })?;
        Self::parse(response, name, options.version.as_deref())
    }

    fn set_secret(&self, vault: &str, name: &str, value: &SecretValue) -> Result<Metadata> {
        if value.expose().len() > 25 * 1024 {
            return Err(error(
                ErrorKind::InvalidInput,
                "Azure secret exceeds size limit",
            ));
        }
        let text = std::str::from_utf8(value.expose())
            .map_err(|_| error(ErrorKind::InvalidInput, "Azure secret must be UTF-8"))?;
        let url = self.endpoint(vault, name, None)?;
        let body = Zeroizing::new(
            serde_json::to_vec(&WriteBody { value: text })
                .map_err(|_| error(ErrorKind::Provider, "Azure request could not be encoded"))?,
        );
        let response = self.send_with_auth_retry(|auth| {
            self.agent
                .put(url.as_str())
                .header("Authorization", auth)
                .header("Content-Type", "application/json")
                .send(body.as_slice())
                .map_err(|_| {
                    error(
                        ErrorKind::Transient,
                        "Azure write failed; outcome may be unknown",
                    )
                })
        })?;
        Ok(Self::parse(response, name, None)?.metadata)
    }
}
