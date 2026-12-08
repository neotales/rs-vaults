//! AWS Secrets Manager data-plane provider using direct HTTPS requests and SigV4.

use crate::{
    Capability, Driver, Error, ErrorKind, GetOptions, Metadata, RemoveOptions, Response, Result,
    SecretValue,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

const DEFAULT_IMDS_ENDPOINT: &str = "http://169.254.169.254";
const IMDS_LINK_LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
const ECS_LINK_LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 170, 2));
const CREDENTIAL_REFRESH_SKEW: Duration = Duration::from_secs(120);
const SECRET_MAX_BYTES: usize = 65536;

/// Builds AWS removal options with a seven-to-thirty-day recovery window.
pub fn removal_with_recovery_days(days: u8) -> Result<RemoveOptions> {
    if !(7..=30).contains(&days) {
        return Err(err(
            ErrorKind::InvalidInput,
            "AWS recovery window must be 7 to 30 days",
        ));
    }
    let mut options = RemoveOptions::default();
    options
        .query
        .insert("recovery_window_days".into(), days.to_string());
    Ok(options)
}

/// Configuration for EC2/IMDSv2 instance profile credentials.
#[derive(Clone, Debug, Default)]
pub struct ImdsConfig {
    /// Optional IMDS base endpoint override. Defaults to `http://169.254.169.254`.
    pub endpoint: Option<String>,
    /// Optional IAM role name override; auto-discovered from IMDS when `None`.
    pub role: Option<String>,
}

/// Configuration for ECS / EKS Pod Identity container credentials.
#[derive(Clone, Debug)]
pub struct ContainerCredentialsConfig {
    /// Full credentials URI (`AWS_CONTAINER_CREDENTIALS_FULL_URI` or ECS relative URI).
    pub full_uri: String,
    /// Optional `Authorization` header token value.
    pub authorization_token: Option<SecretValue>,
    /// Optional path to a file containing the `Authorization` header token.
    pub authorization_token_file: Option<PathBuf>,
}

/// Credential sources supported by [`AwsDriver`].
#[derive(Clone, Debug)]
pub enum AwsCredential {
    /// Static IAM access key pair with optional session token.
    Static {
        /// AWS access key ID (`AKIA...` or `ASIA...`).
        access_key_id: String,
        /// AWS secret access key.
        secret_access_key: SecretValue,
        /// Optional temporary STS session token.
        session_token: Option<SecretValue>,
    },
    /// EC2 Instance Metadata Service v2 (IMDSv2).
    Imds(ImdsConfig),
    /// ECS Task IAM role or EKS Pod Identity container credentials endpoint.
    Container(ContainerCredentialsConfig),
    /// OIDC Web Identity federation via AWS STS `AssumeRoleWithWebIdentity`.
    WebIdentity {
        /// IAM role ARN to assume (`AWS_ROLE_ARN`).
        role_arn: String,
        /// Role session name (`AWS_ROLE_SESSION_NAME`).
        role_session_name: String,
        /// Path to the OIDC JWT web identity token file (`AWS_WEB_IDENTITY_TOKEN_FILE`).
        token_file: PathBuf,
        /// Optional STS endpoint override (defaults to `https://sts.{region}.amazonaws.com`).
        sts_endpoint: Option<String>,
    },
    /// AWS CLI credential process (`aws configure export-credentials --format process`) via `neotales-exec`.
    #[cfg(feature = "aws-cli")]
    AwsCli {
        /// CLI binary name or path (typically `"aws"`).
        program: PathBuf,
        /// Optional named profile (`--profile`).
        profile: Option<String>,
    },
    /// Ordered credential chain: uses the first source that returns credentials.
    Chain(Vec<AwsCredential>),
}

impl AwsCredential {
    /// Build a static AWS credential set.
    pub fn static_credentials(
        access_key_id: impl Into<String>,
        secret_access_key: SecretValue,
        session_token: Option<SecretValue>,
    ) -> Self {
        Self::Static {
            access_key_id: access_key_id.into(),
            secret_access_key,
            session_token,
        }
    }

    /// Build static credentials from `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
    /// and optional `AWS_SESSION_TOKEN`, returning `None` if keys are missing or empty.
    pub fn from_env() -> Option<Self> {
        let access_key_id = non_empty_env("AWS_ACCESS_KEY_ID")?;
        let secret = std::env::var_os("AWS_SECRET_ACCESS_KEY").filter(|v| !v.is_empty())?;
        let session = std::env::var_os("AWS_SESSION_TOKEN")
            .filter(|v| !v.is_empty())
            .map(|v| SecretValue::new(v.into_encoded_bytes()));
        Some(Self::Static {
            access_key_id,
            secret_access_key: SecretValue::new(secret.into_encoded_bytes()),
            session_token: session,
        })
    }

    /// Build a container credential source from ECS/Pod Identity environment variables
    /// (`AWS_CONTAINER_CREDENTIALS_FULL_URI` or `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`).
    pub fn from_env_container() -> Option<Self> {
        let full_uri = non_empty_env("AWS_CONTAINER_CREDENTIALS_FULL_URI").or_else(|| {
            let rel = non_empty_env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI")?;
            let path = rel.trim_start_matches('/');
            Some(format!("http://169.254.170.2/{path}"))
        })?;
        let authorization_token = std::env::var_os("AWS_CONTAINER_AUTHORIZATION_TOKEN")
            .filter(|v| !v.is_empty())
            .map(|v| SecretValue::new(v.into_encoded_bytes()));
        let authorization_token_file =
            non_empty_env("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE").map(PathBuf::from);
        Some(Self::Container(ContainerCredentialsConfig {
            full_uri,
            authorization_token,
            authorization_token_file,
        }))
    }

    /// Build a Web Identity STS credential source from `AWS_ROLE_ARN`,
    /// `AWS_WEB_IDENTITY_TOKEN_FILE`, and optional `AWS_ROLE_SESSION_NAME`.
    pub fn from_env_web_identity() -> Option<Self> {
        let role_arn = non_empty_env("AWS_ROLE_ARN")?;
        let token_file = PathBuf::from(non_empty_env("AWS_WEB_IDENTITY_TOKEN_FILE")?);
        let role_session_name =
            non_empty_env("AWS_ROLE_SESSION_NAME").unwrap_or_else(|| "neotales-vaults".to_owned());
        Some(Self::WebIdentity {
            role_arn,
            role_session_name,
            token_file,
            sts_endpoint: None,
        })
    }

    /// Build a default EC2 IMDSv2 credential source.
    pub fn imds() -> Self {
        Self::Imds(ImdsConfig::default())
    }

    /// Build an AWS CLI credential source running `aws configure export-credentials --format process`.
    #[cfg(feature = "aws-cli")]
    pub fn aws_cli(profile: Option<String>) -> Self {
        Self::AwsCli {
            program: PathBuf::from("aws"),
            profile,
        }
    }

    /// Default AWS credential resolution chain:
    /// 1. Environment variables (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`) when present
    /// 2. Web Identity token file (`AWS_ROLE_ARN` / `AWS_WEB_IDENTITY_TOKEN_FILE`) when present
    /// 3. Container credentials (`AWS_CONTAINER_CREDENTIALS_*`) when present
    /// 4. AWS CLI (`aws`, optionally with `AWS_PROFILE`) when the `aws-cli` feature is enabled
    /// 5. EC2 IMDSv2
    pub fn default_chain() -> Self {
        let mut chain = Vec::new();
        if let Some(env_creds) = Self::from_env() {
            chain.push(env_creds);
        }
        if let Some(web) = Self::from_env_web_identity() {
            chain.push(web);
        }
        if let Some(container) = Self::from_env_container() {
            chain.push(container);
        }
        #[cfg(feature = "aws-cli")]
        chain.push(Self::aws_cli(non_empty_env("AWS_PROFILE")));
        chain.push(Self::imds());
        Self::Chain(chain)
    }

    fn is_static(&self) -> bool {
        matches!(self, Self::Static { .. })
    }
}

/// Configuration for one registered AWS Secrets Manager vault.
#[derive(Clone, Debug)]
pub struct Config {
    /// Name by which the vault is registered.
    pub vault: String,
    /// AWS region identifier (e.g. `us-east-1`).
    pub region: String,
    /// Optional Secrets Manager endpoint override (`https://secretsmanager.{region}.amazonaws.com` when `None`).
    pub endpoint: Option<String>,
    /// AWS credential source used to sign requests with SigV4.
    pub credential: AwsCredential,
    /// Permit HTTP only for a literal loopback IP (also applies to local test
    /// STS/IMDS/container endpoints; standard AWS link-local `169.254.169.254`
    /// and `169.254.170.2` are permitted over HTTP).
    pub allow_http_loopback: bool,
}

impl Config {
    /// Configure an AWS Secrets Manager vault with static credentials.
    pub fn with_static_credentials(
        vault: impl Into<String>,
        region: impl Into<String>,
        access_key_id: impl Into<String>,
        secret_access_key: SecretValue,
        session_token: Option<SecretValue>,
    ) -> Self {
        Self {
            vault: vault.into(),
            region: region.into(),
            endpoint: None,
            credential: AwsCredential::static_credentials(
                access_key_id,
                secret_access_key,
                session_token,
            ),
            allow_http_loopback: false,
        }
    }

    /// Configure an AWS Secrets Manager vault using [`AwsCredential::default_chain`].
    pub fn default_chain(vault: impl Into<String>, region: impl Into<String>) -> Self {
        Self {
            vault: vault.into(),
            region: region.into(),
            endpoint: None,
            credential: AwsCredential::default_chain(),
            allow_http_loopback: false,
        }
    }

    /// Configure an AWS Secrets Manager vault using EC2 IMDSv2.
    pub fn imds(vault: impl Into<String>, region: impl Into<String>, imds: ImdsConfig) -> Self {
        Self {
            vault: vault.into(),
            region: region.into(),
            endpoint: None,
            credential: AwsCredential::Imds(imds),
            allow_http_loopback: false,
        }
    }

    /// Configure an AWS Secrets Manager vault using ECS/Pod Identity container credentials.
    pub fn container(
        vault: impl Into<String>,
        region: impl Into<String>,
        container: ContainerCredentialsConfig,
    ) -> Self {
        Self {
            vault: vault.into(),
            region: region.into(),
            endpoint: None,
            credential: AwsCredential::Container(container),
            allow_http_loopback: false,
        }
    }

    /// Configure an AWS Secrets Manager vault using Web Identity federation.
    pub fn web_identity(
        vault: impl Into<String>,
        region: impl Into<String>,
        role_arn: impl Into<String>,
        role_session_name: impl Into<String>,
        token_file: impl Into<PathBuf>,
    ) -> Self {
        Self {
            vault: vault.into(),
            region: region.into(),
            endpoint: None,
            credential: AwsCredential::WebIdentity {
                role_arn: role_arn.into(),
                role_session_name: role_session_name.into(),
                token_file: token_file.into(),
                sts_endpoint: None,
            },
            allow_http_loopback: false,
        }
    }

    /// Configure an AWS Secrets Manager vault using the AWS CLI (`aws`).
    #[cfg(feature = "aws-cli")]
    pub fn aws_cli(
        vault: impl Into<String>,
        region: impl Into<String>,
        profile: Option<String>,
    ) -> Self {
        Self {
            vault: vault.into(),
            region: region.into(),
            endpoint: None,
            credential: AwsCredential::aws_cli(profile),
            allow_http_loopback: false,
        }
    }
}

#[derive(Clone)]
struct ResolvedCredentials {
    access_key_id: String,
    secret_access_key: SecretValue,
    session_token: Option<SecretValue>,
    expires_at: Option<Instant>,
}

/// AWS Secrets Manager driver over direct synchronous HTTPS and SigV4.
pub struct AwsDriver {
    config: Config,
    endpoint: Url,
    host_header: String,
    canonical_uri: String,
    agent: ureq::Agent,
    cache: Mutex<Option<ResolvedCredentials>>,
}

#[derive(Serialize)]
struct CreateSecretBody<'a> {
    #[serde(rename = "Name")]
    name: &'a str,
    #[serde(rename = "SecretBinary")]
    secret_binary: &'a str,
}

#[derive(Serialize)]
struct PutSecretValueBody<'a> {
    #[serde(rename = "SecretId")]
    secret_id: &'a str,
    #[serde(rename = "SecretBinary")]
    secret_binary: &'a str,
}

#[derive(Serialize)]
struct GetSecretValueBody<'a> {
    #[serde(rename = "SecretId")]
    secret_id: &'a str,
    #[serde(rename = "VersionId", skip_serializing_if = "Option::is_none")]
    version_id: Option<&'a str>,
}

#[derive(Serialize)]
struct ListSecretsBody<'a> {
    #[serde(rename = "NextToken", skip_serializing_if = "Option::is_none")]
    next_token: Option<&'a str>,
}

#[derive(Serialize)]
struct DeleteSecretBody<'a> {
    #[serde(rename = "SecretId")]
    secret_id: &'a str,
    #[serde(
        rename = "RecoveryWindowInDays",
        skip_serializing_if = "Option::is_none"
    )]
    recovery_window_in_days: Option<i64>,
    #[serde(
        rename = "ForceDeleteWithoutRecovery",
        skip_serializing_if = "Option::is_none"
    )]
    force_delete_without_recovery: Option<bool>,
}

#[derive(Deserialize)]
struct VersionResponse {
    #[serde(rename = "VersionId")]
    version_id: Option<String>,
}

#[derive(Deserialize, Zeroize)]
#[zeroize(drop)]
struct GetSecretValueResponse {
    #[serde(default, rename = "VersionId")]
    version_id: Option<String>,
    #[serde(default, rename = "SecretString")]
    secret_string: Option<String>,
    #[serde(default, rename = "SecretBinary")]
    secret_binary: Option<String>,
}

#[derive(Deserialize)]
struct ListSecretsResponse {
    #[serde(default, rename = "SecretList")]
    secret_list: Vec<SecretListEntry>,
    #[serde(default, rename = "NextToken")]
    next_token: Option<String>,
}

#[derive(Deserialize)]
struct SecretListEntry {
    #[serde(default, rename = "Name")]
    name: Option<String>,
}

#[derive(Deserialize)]
struct AwsJsonErrorBody {
    #[serde(default, rename = "__type")]
    kind: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

#[derive(Deserialize, Zeroize)]
#[zeroize(drop)]
struct JsonCredentialsResponse {
    #[serde(default, rename = "AccessKeyId")]
    access_key_id: String,
    #[serde(default, rename = "SecretAccessKey")]
    secret_access_key: String,
    #[serde(default, rename = "Token")]
    token: Option<String>,
    #[serde(default, rename = "SessionToken")]
    session_token: Option<String>,
    #[serde(default, rename = "Expiration")]
    expiration: Option<String>,
    #[serde(default, rename = "Code")]
    code: Option<String>,
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn err(kind: ErrorKind, message: &'static str) -> Error {
    Error::new(kind, message)
}

fn valid(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_+=.@-".contains(&b))
}

fn valid_region(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_header_token(s: &str) -> bool {
    !s.is_empty() && !s.bytes().any(|b| b == b'\r' || b == b'\n' || b == b'\0')
}

fn validate_url(
    raw: &str,
    allow_http_loopback: bool,
    allowed_link_local: Option<IpAddr>,
    allow_query: bool,
) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| err(ErrorKind::InvalidInput, "invalid AWS endpoint"))?;
    let ip = url
        .host_str()
        .and_then(|s| s.trim_matches(['[', ']']).parse::<IpAddr>().ok());
    let loopback = ip.is_some_and(|addr| addr.is_loopback());
    let link_local = allowed_link_local.is_some_and(|allowed| ip == Some(allowed));
    let scheme_ok = url.scheme() == "https"
        || (url.scheme() == "http" && ((allow_http_loopback && loopback) || link_local));
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || (!allow_query && url.query().is_some())
        || url.fragment().is_some()
        || !scheme_ok
    {
        return Err(err(
            ErrorKind::InvalidInput,
            "invalid or insecure AWS endpoint",
        ));
    }
    Ok(url)
}

fn validate_credential(credential: &AwsCredential, allow_http_loopback: bool) -> Result<()> {
    match credential {
        AwsCredential::Static {
            access_key_id,
            secret_access_key,
            session_token,
        } => {
            let secret = std::str::from_utf8(secret_access_key.expose())
                .map_err(|_| err(ErrorKind::InvalidInput, "invalid AWS secret access key"))?;
            let token_ok = session_token
                .as_ref()
                .is_none_or(|t| std::str::from_utf8(t.expose()).is_ok_and(valid_header_token));
            if !valid_header_token(access_key_id) || secret.is_empty() || !token_ok {
                return Err(err(
                    ErrorKind::InvalidInput,
                    "invalid static AWS credentials",
                ));
            }
        }
        AwsCredential::Imds(imds) => {
            if let Some(endpoint) = &imds.endpoint {
                validate_url(endpoint, allow_http_loopback, Some(IMDS_LINK_LOCAL), false)?;
            }
            if let Some(role) = &imds.role
                && (role.is_empty() || role.contains(['/', '\\', '?', '#']))
            {
                return Err(err(ErrorKind::InvalidInput, "invalid AWS IMDS role name"));
            }
        }
        AwsCredential::Container(container) => {
            validate_url(
                &container.full_uri,
                allow_http_loopback,
                Some(ECS_LINK_LOCAL),
                true,
            )?;
            if let Some(tok) = &container.authorization_token {
                let s = std::str::from_utf8(tok.expose()).map_err(|_| {
                    err(ErrorKind::InvalidInput, "invalid AWS container auth token")
                })?;
                if !valid_header_token(s) {
                    return Err(err(
                        ErrorKind::InvalidInput,
                        "invalid AWS container auth token",
                    ));
                }
            }
            if let Some(path) = &container.authorization_token_file
                && path.as_os_str().is_empty()
            {
                return Err(err(
                    ErrorKind::InvalidInput,
                    "invalid AWS container auth token file path",
                ));
            }
        }
        AwsCredential::WebIdentity {
            role_arn,
            role_session_name,
            token_file,
            sts_endpoint,
        } => {
            if role_arn.is_empty()
                || role_session_name.is_empty()
                || token_file.as_os_str().is_empty()
            {
                return Err(err(
                    ErrorKind::InvalidInput,
                    "invalid AWS web identity configuration",
                ));
            }
            if let Some(endpoint) = sts_endpoint {
                validate_url(endpoint, allow_http_loopback, None, false)?;
            }
        }
        #[cfg(feature = "aws-cli")]
        AwsCredential::AwsCli { program, .. } => {
            if program.as_os_str().is_empty() {
                return Err(err(ErrorKind::InvalidInput, "invalid AWS CLI program path"));
            }
        }
        AwsCredential::Chain(chain) => {
            if chain.is_empty() {
                return Err(err(
                    ErrorKind::InvalidInput,
                    "AWS credential chain must not be empty",
                ));
            }
            for item in chain {
                validate_credential(item, allow_http_loopback)?;
            }
        }
    }
    Ok(())
}

fn error_code_kind(code: Option<&str>, http_status: u16) -> ErrorKind {
    let normalized = code.map(|c| c.rsplit_once('#').map_or(c, |(_, name)| name));
    match normalized {
        Some("ResourceNotFoundException") => ErrorKind::NotFound,
        Some("AccessDeniedException" | "AccessDenied") => ErrorKind::PermissionDenied,
        Some(
            "UnrecognizedClientException"
            | "InvalidClientTokenId"
            | "ExpiredTokenException"
            | "ExpiredToken"
            | "InvalidSignatureException"
            | "SignatureDoesNotMatch",
        ) => ErrorKind::Authentication,
        Some("ThrottlingException" | "InternalServiceError" | "ServiceUnavailableException") => {
            ErrorKind::Transient
        }
        _ => match http_status {
            408 | 429 | 500..=599 => ErrorKind::Transient,
            401 => ErrorKind::Authentication,
            403 => ErrorKind::PermissionDenied,
            _ => ErrorKind::Provider,
        },
    }
}

fn parse_expiration(now: Instant, raw: Option<&str>) -> Option<Instant> {
    let raw = raw?.trim();
    if raw.is_empty() {
        return None;
    }
    let dt =
        time::OffsetDateTime::parse(raw, &time::format_description::well_known::Rfc3339).ok()?;
    let target = dt.unix_timestamp();
    let current = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    let remaining = u64::try_from(target.saturating_sub(current)).unwrap_or(0);
    now.checked_add(Duration::from_secs(remaining))
}

fn format_amz_timestamps(now: SystemTime) -> Result<(String, String)> {
    let secs = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| err(ErrorKind::Provider, "system clock precedes unix epoch"))?
        .as_secs();
    let (year, month, day, hour, minute, second) = unix_seconds_to_utc(secs);
    let date = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date}T{hour:02}{minute:02}{second:02}Z");
    Ok((amz_date, date))
}

fn unix_seconds_to_utc(unix_secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (unix_secs / 86_400) as i64 + 719_468;
    let rem = (unix_secs % 86_400) as u32;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let doe = (days - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = y + if month <= 2 { 1 } else { 0 };
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    (year, month, day, hour, minute, second)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts arbitrary key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

struct SignedHeaders {
    amz_date: String,
    payload_sha256: String,
    authorization: Zeroizing<String>,
}

struct Sigv4Params<'a> {
    region: &'a str,
    service: &'a str,
    host_header: &'a str,
    canonical_uri: &'a str,
    amz_target: &'a str,
    content_type: &'a str,
    body: &'a [u8],
    amz_date: &'a str,
    date_stamp: &'a str,
}

fn sign_sigv4_post(params: &Sigv4Params<'_>, creds: &ResolvedCredentials) -> Result<SignedHeaders> {
    let secret = std::str::from_utf8(creds.secret_access_key.expose())
        .map_err(|_| err(ErrorKind::InvalidInput, "invalid AWS secret access key"))?;
    let session_token = creds
        .session_token
        .as_ref()
        .map(|tok| {
            std::str::from_utf8(tok.expose())
                .map_err(|_| err(ErrorKind::Authentication, "invalid AWS session token"))
        })
        .transpose()?;

    let payload_sha256 = hex_lower(&Sha256::digest(params.body));
    let mut canonical_headers = String::new();
    let _ = writeln!(canonical_headers, "content-type:{}", params.content_type);
    let _ = writeln!(canonical_headers, "host:{}", params.host_header);
    let _ = writeln!(canonical_headers, "x-amz-content-sha256:{payload_sha256}");
    let _ = writeln!(canonical_headers, "x-amz-date:{}", params.amz_date);
    let signed_headers = if let Some(token) = session_token {
        let _ = writeln!(canonical_headers, "x-amz-security-token:{token}");
        "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-amz-target"
    } else {
        "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-target"
    };
    let _ = writeln!(canonical_headers, "x-amz-target:{}", params.amz_target);

    let canonical_request = format!(
        "POST\n{}\n\n{canonical_headers}\n{signed_headers}\n{payload_sha256}",
        params.canonical_uri
    );
    let scope = format!(
        "{}/{}/{}/aws4_request",
        params.date_stamp, params.region, params.service
    );
    let canonical_hash = hex_lower(&Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{canonical_hash}",
        params.amz_date
    );

    let mut initial_key = Zeroizing::new(Vec::with_capacity(4 + secret.len()));
    initial_key.extend_from_slice(b"AWS4");
    initial_key.extend_from_slice(secret.as_bytes());
    let k_date = Zeroizing::new(hmac_sha256(&initial_key, params.date_stamp.as_bytes()));
    let k_region = Zeroizing::new(hmac_sha256(&k_date[..], params.region.as_bytes()));
    let k_service = Zeroizing::new(hmac_sha256(&k_region[..], params.service.as_bytes()));
    let k_signing = Zeroizing::new(hmac_sha256(&k_service[..], b"aws4_request"));
    let signature = hex_lower(&hmac_sha256(&k_signing[..], string_to_sign.as_bytes()));

    let authorization = Zeroizing::new(format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        creds.access_key_id
    ));
    Ok(SignedHeaders {
        amz_date: params.amz_date.to_owned(),
        payload_sha256,
        authorization,
    })
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let (_, after_open) = xml.split_once(&open)?;
    let (inner, _) = after_open.split_once(&close)?;
    Some(inner.trim())
}

impl AwsDriver {
    /// Create the Secrets Manager client and validate configuration without network access.
    pub fn new(config: Config) -> Result<Self> {
        if config.vault.is_empty() || !valid_region(&config.region) {
            return Err(err(
                ErrorKind::InvalidInput,
                "AWS vault and valid region are required",
            ));
        }
        let default_endpoint;
        let raw_endpoint = match config.endpoint.as_deref() {
            Some(ep) => ep,
            None => {
                default_endpoint =
                    format!("https://secretsmanager.{}.amazonaws.com", config.region);
                &default_endpoint
            }
        };
        let endpoint = validate_url(raw_endpoint, config.allow_http_loopback, None, false)?;
        validate_credential(&config.credential, config.allow_http_loopback)?;

        let host = endpoint
            .host_str()
            .ok_or_else(|| err(ErrorKind::InvalidInput, "AWS endpoint missing host"))?;
        let host_header = match endpoint.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        let canonical_uri = if endpoint.path().is_empty() {
            "/".to_owned()
        } else {
            endpoint.path().to_owned()
        };

        let settings = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(20)))
            .build();
        Ok(Self {
            config,
            endpoint,
            host_header,
            canonical_uri,
            agent: ureq::Agent::new_with_config(settings),
            cache: Mutex::new(None),
        })
    }

    fn check(&self, vault: &str, name: &str) -> Result<()> {
        if vault != self.config.vault {
            return Err(err(ErrorKind::NotFound, "vault is not configured"));
        }
        if !valid(name) {
            return Err(err(ErrorKind::InvalidInput, "invalid AWS secret name"));
        }
        Ok(())
    }

    fn credentials(&self, force_refresh: bool) -> Result<ResolvedCredentials> {
        if let AwsCredential::Static {
            access_key_id,
            secret_access_key,
            session_token,
        } = &self.config.credential
        {
            return Ok(ResolvedCredentials {
                access_key_id: access_key_id.clone(),
                secret_access_key: secret_access_key.clone(),
                session_token: session_token.clone(),
                expires_at: None,
            });
        }

        let mut guard = self
            .cache
            .lock()
            .map_err(|_| err(ErrorKind::Provider, "AWS credential cache poisoned"))?;
        let now = Instant::now();
        if !force_refresh
            && let Some(cached) = guard.as_ref()
            && cached.expires_at.is_none_or(|exp| {
                now.checked_add(CREDENTIAL_REFRESH_SKEW)
                    .is_some_and(|limit| limit < exp)
            })
        {
            return Ok(cached.clone());
        }

        let fresh = self.acquire_credentials(&self.config.credential)?;
        *guard = Some(fresh.clone());
        Ok(fresh)
    }

    fn acquire_credentials(&self, credential: &AwsCredential) -> Result<ResolvedCredentials> {
        match credential {
            AwsCredential::Static {
                access_key_id,
                secret_access_key,
                session_token,
            } => Ok(ResolvedCredentials {
                access_key_id: access_key_id.clone(),
                secret_access_key: secret_access_key.clone(),
                session_token: session_token.clone(),
                expires_at: None,
            }),
            AwsCredential::Imds(imds) => self.acquire_imds(imds),
            AwsCredential::Container(container) => self.acquire_container(container),
            AwsCredential::WebIdentity {
                role_arn,
                role_session_name,
                token_file,
                sts_endpoint,
            } => self.acquire_web_identity(
                role_arn,
                role_session_name,
                token_file,
                sts_endpoint.as_deref(),
            ),
            #[cfg(feature = "aws-cli")]
            AwsCredential::AwsCli { program, profile } => {
                self.acquire_cli(program, profile.as_deref())
            }
            AwsCredential::Chain(chain) => {
                let mut last_error = err(
                    ErrorKind::Authentication,
                    "no AWS credential succeeded in chain",
                );
                for entry in chain {
                    match self.acquire_credentials(entry) {
                        Ok(creds) => return Ok(creds),
                        Err(e) => last_error = e,
                    }
                }
                Err(last_error)
            }
        }
    }

    fn acquire_imds(&self, imds: &ImdsConfig) -> Result<ResolvedCredentials> {
        let base = imds.endpoint.as_deref().unwrap_or(DEFAULT_IMDS_ENDPOINT);
        let base_url = validate_url(
            base,
            self.config.allow_http_loopback,
            Some(IMDS_LINK_LOCAL),
            false,
        )?;
        let mut token_url = base_url.clone();
        token_url
            .path_segments_mut()
            .map_err(|_| err(ErrorKind::InvalidInput, "invalid IMDS URL"))?
            .pop_if_empty()
            .extend(["latest", "api", "token"]);
        let mut token_resp = self
            .agent
            .put(token_url.as_str())
            .header("X-aws-ec2-metadata-token-ttl-seconds", "21600")
            .send_empty()
            .map_err(|_| err(ErrorKind::Transient, "AWS IMDSv2 token request failed"))?;
        let token_status = token_resp.status().as_u16();
        let imds_token = Zeroizing::new(
            token_resp
                .body_mut()
                .with_config()
                .limit(64 * 1024)
                .read_to_string()
                .map_err(|_| err(ErrorKind::Authentication, "invalid AWS IMDSv2 token body"))?,
        );
        let imds_token_str = imds_token.trim();
        if !(200..=299).contains(&token_status) || !valid_header_token(imds_token_str) {
            return Err(err(
                ErrorKind::Authentication,
                "AWS IMDSv2 metadata token unavailable",
            ));
        }

        let role = match imds.role.as_deref() {
            Some(role) => role.to_owned(),
            None => {
                let mut list_url = base_url.clone();
                list_url
                    .path_segments_mut()
                    .map_err(|_| err(ErrorKind::InvalidInput, "invalid IMDS URL"))?
                    .pop_if_empty()
                    .extend(["latest", "meta-data", "iam", "security-credentials", ""]);
                let mut list_resp = self
                    .agent
                    .get(list_url.as_str())
                    .header("X-aws-ec2-metadata-token", imds_token_str)
                    .call()
                    .map_err(|_| err(ErrorKind::Transient, "AWS IMDS role listing failed"))?;
                if !(200..=299).contains(&list_resp.status().as_u16()) {
                    return Err(err(
                        ErrorKind::Authentication,
                        "AWS IMDS IAM role unavailable",
                    ));
                }
                let body = list_resp
                    .body_mut()
                    .with_config()
                    .limit(64 * 1024)
                    .read_to_string()
                    .map_err(|_| err(ErrorKind::Provider, "invalid AWS IMDS role listing"))?;
                let first = body
                    .lines()
                    .map(str::trim)
                    .find(|line| !line.is_empty())
                    .filter(|line| !line.contains(['/', '\\', '?', '#']))
                    .ok_or_else(|| err(ErrorKind::Authentication, "AWS IMDS has no IAM role"))?;
                first.to_owned()
            }
        };

        let mut cred_url = base_url;
        cred_url
            .path_segments_mut()
            .map_err(|_| err(ErrorKind::InvalidInput, "invalid IMDS URL"))?
            .pop_if_empty()
            .extend(["latest", "meta-data", "iam", "security-credentials", &role]);
        let response = self
            .agent
            .get(cred_url.as_str())
            .header("X-aws-ec2-metadata-token", imds_token_str)
            .call()
            .map_err(|_| err(ErrorKind::Transient, "AWS IMDS credential request failed"))?;
        Self::parse_json_credentials_response(response)
    }

    fn acquire_container(
        &self,
        container: &ContainerCredentialsConfig,
    ) -> Result<ResolvedCredentials> {
        let url = validate_url(
            &container.full_uri,
            self.config.allow_http_loopback,
            Some(ECS_LINK_LOCAL),
            true,
        )?;
        let auth_header = if let Some(tok) = &container.authorization_token {
            Some(Zeroizing::new(
                std::str::from_utf8(tok.expose())
                    .map_err(|_| err(ErrorKind::InvalidInput, "invalid container auth token"))?
                    .to_owned(),
            ))
        } else if let Some(path) = &container.authorization_token_file {
            let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|_| {
                err(
                    ErrorKind::Authentication,
                    "could not read AWS container auth token file",
                )
            })?);
            let trimmed = text.trim().to_owned();
            if !valid_header_token(&trimmed) {
                return Err(err(
                    ErrorKind::Authentication,
                    "AWS container auth token file is invalid",
                ));
            }
            Some(Zeroizing::new(trimmed))
        } else {
            None
        };
        let mut req = self.agent.get(url.as_str());
        if let Some(auth) = &auth_header {
            req = req.header("Authorization", auth.as_str());
        }
        let response = req.call().map_err(|_| {
            err(
                ErrorKind::Transient,
                "AWS container credential request failed",
            )
        })?;
        Self::parse_json_credentials_response(response)
    }

    fn acquire_web_identity(
        &self,
        role_arn: &str,
        role_session_name: &str,
        token_file: &std::path::Path,
        sts_endpoint: Option<&str>,
    ) -> Result<ResolvedCredentials> {
        let token_raw = Zeroizing::new(std::fs::read_to_string(token_file).map_err(|_| {
            err(
                ErrorKind::Authentication,
                "could not read AWS web identity token file",
            )
        })?);
        let jwt = token_raw.trim();
        if jwt.is_empty() {
            return Err(err(
                ErrorKind::Authentication,
                "AWS web identity token file is empty",
            ));
        }

        let default_sts;
        let endpoint_raw = match sts_endpoint {
            Some(ep) => ep,
            None => {
                default_sts = format!("https://sts.{}.amazonaws.com/", self.config.region);
                &default_sts
            }
        };
        let endpoint = validate_url(endpoint_raw, self.config.allow_http_loopback, None, false)?;

        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        serializer.append_pair("Action", "AssumeRoleWithWebIdentity");
        serializer.append_pair("Version", "2011-06-15");
        serializer.append_pair("RoleArn", role_arn);
        serializer.append_pair("RoleSessionName", role_session_name);
        serializer.append_pair("WebIdentityToken", jwt);
        let form = Zeroizing::new(serializer.finish());

        let mut response = self
            .agent
            .post(endpoint.as_str())
            .header("Content-Type", "application/x-www-form-urlencoded")
            .send(form.as_bytes())
            .map_err(|_| err(ErrorKind::Transient, "AWS STS request failed"))?;
        let status = response.status().as_u16();
        let body = Zeroizing::new(
            response
                .body_mut()
                .with_config()
                .limit(1024 * 1024)
                .read_to_string()
                .map_err(|_| err(ErrorKind::Provider, "invalid AWS STS response"))?,
        );
        if !(200..=299).contains(&status) {
            let code = extract_xml_tag(&body, "Code");
            return Err(err(
                error_code_kind(code, status),
                "AWS STS AssumeRoleWithWebIdentity failed",
            ));
        }
        let creds_xml = extract_xml_tag(&body, "Credentials")
            .ok_or_else(|| err(ErrorKind::Provider, "AWS STS response missing credentials"))?;
        let access_key_id = extract_xml_tag(creds_xml, "AccessKeyId")
            .filter(|v| valid_header_token(v))
            .ok_or_else(|| err(ErrorKind::Provider, "AWS STS response missing AccessKeyId"))?
            .to_owned();
        let secret_access_key = extract_xml_tag(creds_xml, "SecretAccessKey")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| err(ErrorKind::Provider, "AWS STS missing SecretAccessKey"))?;
        let session_token = extract_xml_tag(creds_xml, "SessionToken")
            .filter(|v| valid_header_token(v))
            .ok_or_else(|| err(ErrorKind::Provider, "AWS STS missing SessionToken"))?;
        let expires_at = parse_expiration(Instant::now(), extract_xml_tag(creds_xml, "Expiration"));

        Ok(ResolvedCredentials {
            access_key_id,
            secret_access_key: SecretValue::new(secret_access_key.as_bytes().to_vec()),
            session_token: Some(SecretValue::new(session_token.as_bytes().to_vec())),
            expires_at,
        })
    }

    #[cfg(feature = "aws-cli")]
    fn acquire_cli(
        &self,
        program: &std::path::Path,
        profile: Option<&str>,
    ) -> Result<ResolvedCredentials> {
        let mut cmd = neotales_exec::Command::new(program)
            .args(["configure", "export-credentials", "--format", "process"])
            .timeout(Duration::from_secs(30));
        if let Some(profile) = profile {
            cmd = cmd.args(["--profile", profile]);
        }
        let output = cmd.output().map_err(|e| match e {
            neotales_exec::Error::TimedOut { .. } => {
                err(ErrorKind::Transient, "AWS CLI credential request timed out")
            }
            _ => err(ErrorKind::Authentication, "failed to invoke AWS CLI"),
        })?;
        if !output.status.success() {
            return Err(err(
                ErrorKind::Authentication,
                "AWS CLI could not export credentials",
            ));
        }
        let stdout = Zeroizing::new(output.stdout);
        Self::parse_json_credentials_slice(&stdout, 200)
    }

    fn parse_json_credentials_response(
        mut response: ureq::http::Response<ureq::Body>,
    ) -> Result<ResolvedCredentials> {
        let status = response.status().as_u16();
        let bytes = Zeroizing::new(
            response
                .body_mut()
                .with_config()
                .limit(1024 * 1024)
                .read_to_vec()
                .map_err(|_| err(ErrorKind::Provider, "invalid AWS credential response"))?,
        );
        Self::parse_json_credentials_slice(&bytes, status)
    }

    fn parse_json_credentials_slice(bytes: &[u8], status: u16) -> Result<ResolvedCredentials> {
        if !(200..=299).contains(&status) {
            return Err(err(
                match status {
                    401 | 404 => ErrorKind::Authentication,
                    403 => ErrorKind::PermissionDenied,
                    408 | 429 | 500..=599 => ErrorKind::Transient,
                    _ => ErrorKind::Authentication,
                },
                "AWS credential endpoint rejected request",
            ));
        }
        let mut parsed: JsonCredentialsResponse = serde_json::from_slice(bytes)
            .map_err(|_| err(ErrorKind::Provider, "invalid AWS credential JSON"))?;
        if let Some(code) = parsed.code.as_deref()
            && code != "Success"
        {
            return Err(err(
                ErrorKind::Authentication,
                "AWS credential response reported failure",
            ));
        }
        let session = parsed
            .session_token
            .take()
            .or_else(|| parsed.token.take())
            .filter(|s| !s.is_empty());
        let token_valid = session.as_deref().is_none_or(valid_header_token);
        if !valid_header_token(&parsed.access_key_id)
            || parsed.secret_access_key.is_empty()
            || !token_valid
        {
            return Err(err(
                ErrorKind::Authentication,
                "AWS credential endpoint returned empty credentials",
            ));
        }
        let expires_at = parse_expiration(Instant::now(), parsed.expiration.as_deref());
        Ok(ResolvedCredentials {
            access_key_id: std::mem::take(&mut parsed.access_key_id),
            secret_access_key: SecretValue::new(
                std::mem::take(&mut parsed.secret_access_key).into_bytes(),
            ),
            session_token: session.map(|s| SecretValue::new(s.into_bytes())),
            expires_at,
        })
    }

    fn invoke(
        &self,
        action: &str,
        payload: &[u8],
        failure_message: &'static str,
    ) -> Result<Vec<u8>> {
        self.invoke_raw(action, payload, failure_message)
            .map_err(|(_, error)| error)
    }

    fn invoke_raw(
        &self,
        action: &str,
        payload: &[u8],
        failure_message: &'static str,
    ) -> std::result::Result<Vec<u8>, (Option<String>, Error)> {
        let target = format!("secretsmanager.{action}");
        for attempt in 0..2 {
            let creds = self.credentials(attempt == 1).map_err(|e| (None, e))?;
            let (amz_date, date_stamp) =
                format_amz_timestamps(SystemTime::now()).map_err(|e| (None, e))?;
            let signed = sign_sigv4_post(
                &Sigv4Params {
                    region: &self.config.region,
                    service: "secretsmanager",
                    host_header: &self.host_header,
                    canonical_uri: &self.canonical_uri,
                    amz_target: &target,
                    content_type: "application/x-amz-json-1.1",
                    body: payload,
                    amz_date: &amz_date,
                    date_stamp: &date_stamp,
                },
                &creds,
            )
            .map_err(|e| (None, e))?;

            let mut request = self
                .agent
                .post(self.endpoint.as_str())
                .header("Content-Type", "application/x-amz-json-1.1")
                .header("X-Amz-Target", &target)
                .header("X-Amz-Date", &signed.amz_date)
                .header("X-Amz-Content-Sha256", &signed.payload_sha256)
                .header("Authorization", signed.authorization.as_str());
            if let Some(session_token) = &creds.session_token {
                let tok = std::str::from_utf8(session_token.expose()).map_err(|_| {
                    (
                        None,
                        err(ErrorKind::Authentication, "invalid AWS session token"),
                    )
                })?;
                request = request.header("X-Amz-Security-Token", tok);
            }
            let mut response = request
                .send(payload)
                .map_err(|_| (None, err(ErrorKind::Transient, failure_message)))?;
            let status = response.status().as_u16();
            let body = Zeroizing::new(
                response
                    .body_mut()
                    .with_config()
                    .limit(4 * 1024 * 1024)
                    .read_to_vec()
                    .map_err(|_| {
                        (
                            None,
                            err(ErrorKind::Provider, "invalid AWS Secrets Manager response"),
                        )
                    })?,
            );
            if (200..=299).contains(&status) {
                return Ok(body.to_vec());
            }

            let parsed_err = serde_json::from_slice::<AwsJsonErrorBody>(&body).ok();
            let code = parsed_err
                .as_ref()
                .and_then(|e| e.kind.as_deref().or(e.code.as_deref()));
            let normalized = code.map(|c| c.rsplit_once('#').map_or(c, |(_, name)| name));
            if attempt == 0
                && !self.config.credential.is_static()
                && matches!(normalized, Some("ExpiredTokenException" | "ExpiredToken"))
            {
                continue;
            }
            return Err((
                normalized.map(str::to_owned),
                err(error_code_kind(code, status), failure_message),
            ));
        }
        Err((None, err(ErrorKind::Authentication, failure_message)))
    }
}

impl Driver for AwsDriver {
    fn supports(&self, capability: Capability) -> bool {
        matches!(
            capability,
            Capability::GetSecret
                | Capability::SetSecret
                | Capability::EnsureSecret
                | Capability::ListSecrets
                | Capability::RemoveSecret
        )
    }

    fn ensure_secret(
        &self,
        vault: &str,
        name: &str,
        value: &SecretValue,
    ) -> Result<Response<SecretValue>> {
        self.check(vault, name)?;
        if value.expose().len() > SECRET_MAX_BYTES {
            return Err(err(
                ErrorKind::InvalidInput,
                "AWS secret exceeds size limit",
            ));
        }
        let encoded = Zeroizing::new(STANDARD.encode(value.expose()));
        let body = Zeroizing::new(
            serde_json::to_vec(&CreateSecretBody {
                name,
                secret_binary: encoded.as_str(),
            })
            .map_err(|_| err(ErrorKind::Provider, "AWS request could not be encoded"))?,
        );
        match self.invoke_raw(
            "CreateSecret",
            &body,
            "AWS create failed; outcome may be unknown",
        ) {
            Ok(bytes) => {
                let parsed: VersionResponse = serde_json::from_slice(&bytes)
                    .map_err(|_| err(ErrorKind::Provider, "invalid AWS create response"))?;
                Ok(Response {
                    value: value.clone(),
                    metadata: Metadata {
                        version: parsed.version_id,
                        ..Default::default()
                    },
                })
            }
            Err((Some(code), _)) if code == "ResourceExistsException" => {
                self.get_secret(vault, name, &GetOptions::default())
            }
            Err((_, e)) => Err(e),
        }
    }

    fn list_secrets(&self, vault: &str) -> Result<Vec<String>> {
        if vault != self.config.vault {
            return Err(err(ErrorKind::NotFound, "vault is not configured"));
        }
        let mut names = Vec::new();
        let mut next_token: Option<String> = None;
        let mut seen = HashSet::new();
        loop {
            let body = serde_json::to_vec(&ListSecretsBody {
                next_token: next_token.as_deref(),
            })
            .map_err(|_| err(ErrorKind::Provider, "AWS request could not be encoded"))?;
            let bytes = self.invoke("ListSecrets", &body, "AWS secret listing failed")?;
            let page: ListSecretsResponse = serde_json::from_slice(&bytes)
                .map_err(|_| err(ErrorKind::Provider, "invalid AWS secret listing"))?;
            for entry in page.secret_list {
                let name = entry
                    .name
                    .ok_or_else(|| err(ErrorKind::Provider, "AWS secret name missing"))?;
                names.push(name);
            }
            match page.next_token {
                Some(next) if !next.is_empty() && seen.insert(next.clone()) => {
                    next_token = Some(next);
                }
                Some(_) => {
                    return Err(err(ErrorKind::Provider, "invalid AWS pagination token"));
                }
                None => break,
            }
        }
        Ok(names)
    }

    fn remove_secret(&self, vault: &str, name: &str, options: &RemoveOptions) -> Result<()> {
        self.check(vault, name)?;
        if options.version.is_some()
            || options
                .query
                .keys()
                .any(|key| key != "recovery_window_days")
        {
            return Err(err(
                ErrorKind::Unsupported,
                "unsupported AWS removal option",
            ));
        }
        let days = options
            .query
            .get("recovery_window_days")
            .map(|value| {
                value
                    .parse::<i64>()
                    .ok()
                    .filter(|days| (7..=30).contains(days))
                    .ok_or_else(|| {
                        err(
                            ErrorKind::InvalidInput,
                            "AWS recovery window must be 7 to 30 days",
                        )
                    })
            })
            .transpose()?;
        if options.purge && days.is_some() {
            return Err(err(
                ErrorKind::InvalidInput,
                "AWS purge cannot have a recovery window",
            ));
        }
        let body = serde_json::to_vec(&DeleteSecretBody {
            secret_id: name,
            recovery_window_in_days: days,
            force_delete_without_recovery: options.purge.then_some(true),
        })
        .map_err(|_| err(ErrorKind::Provider, "AWS request could not be encoded"))?;
        self.invoke(
            "DeleteSecret",
            &body,
            "AWS deletion failed; outcome may be unknown",
        )?;
        Ok(())
    }

    fn get_secret(
        &self,
        vault: &str,
        name: &str,
        options: &GetOptions,
    ) -> Result<Response<SecretValue>> {
        self.check(vault, name)?;
        if options.version.as_ref().is_some_and(|v| !valid(v)) {
            return Err(err(ErrorKind::InvalidInput, "invalid AWS secret version"));
        }
        let body = serde_json::to_vec(&GetSecretValueBody {
            secret_id: name,
            version_id: options.version.as_deref(),
        })
        .map_err(|_| err(ErrorKind::Provider, "AWS request could not be encoded"))?;
        let raw = Zeroizing::new(self.invoke("GetSecretValue", &body, "AWS secret read failed")?);
        let mut parsed: GetSecretValueResponse = serde_json::from_slice(&raw)
            .map_err(|_| err(ErrorKind::Provider, "invalid AWS secret response"))?;
        let version = parsed
            .version_id
            .take()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| err(ErrorKind::Provider, "AWS secret version missing"))?;
        if options.version.as_ref().is_some_and(|v| v != &version) {
            return Err(err(
                ErrorKind::Provider,
                "AWS returned a different secret version",
            ));
        }
        let bytes = match (parsed.secret_string.take(), parsed.secret_binary.take()) {
            (Some(s), None) => s.into_bytes(),
            (None, Some(b)) => STANDARD
                .decode(b.as_bytes())
                .map_err(|_| err(ErrorKind::Provider, "invalid AWS secret base64 payload"))?,
            _ => return Err(err(ErrorKind::Provider, "invalid AWS secret response")),
        };
        Ok(Response {
            value: SecretValue::new(bytes),
            metadata: Metadata {
                version: Some(version),
                ..Default::default()
            },
        })
    }

    fn set_secret(&self, vault: &str, name: &str, value: &SecretValue) -> Result<Metadata> {
        self.check(vault, name)?;
        if value.expose().len() > SECRET_MAX_BYTES {
            return Err(err(
                ErrorKind::InvalidInput,
                "AWS secret exceeds size limit",
            ));
        }
        let encoded = Zeroizing::new(STANDARD.encode(value.expose()));
        let body = Zeroizing::new(
            serde_json::to_vec(&PutSecretValueBody {
                secret_id: name,
                secret_binary: encoded.as_str(),
            })
            .map_err(|_| err(ErrorKind::Provider, "AWS request could not be encoded"))?,
        );
        let raw = self.invoke(
            "PutSecretValue",
            &body,
            "AWS write failed; outcome may be unknown",
        )?;
        let parsed: VersionResponse = serde_json::from_slice(&raw)
            .map_err(|_| err(ErrorKind::Provider, "invalid AWS write response"))?;
        let version = parsed
            .version_id
            .filter(|v| !v.is_empty())
            .ok_or_else(|| err(ErrorKind::Provider, "AWS write response missing version"))?;
        Ok(Metadata {
            version: Some(version),
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_timestamp_formatting_matches_reference_dates() {
        assert_eq!(unix_seconds_to_utc(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(
            format_amz_timestamps(UNIX_EPOCH + Duration::from_secs(1_440_928_800)).unwrap(),
            ("20150830T100000Z".to_owned(), "20150830".to_owned())
        );
        // Leap day 2024-02-29T23:59:59Z
        assert_eq!(
            unix_seconds_to_utc(1_709_251_199),
            (2024, 2, 29, 23, 59, 59)
        );
    }

    #[test]
    fn sigv4_produces_deterministic_reference_signature() {
        let creds = ResolvedCredentials {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: SecretValue::new(
                b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_vec(),
            ),
            session_token: None,
            expires_at: None,
        };
        let signed = sign_sigv4_post(
            &Sigv4Params {
                region: "us-east-1",
                service: "secretsmanager",
                host_header: "secretsmanager.us-east-1.amazonaws.com",
                canonical_uri: "/",
                amz_target: "secretsmanager.GetSecretValue",
                content_type: "application/x-amz-json-1.1",
                body: br#"{"SecretId":"example"}"#,
                amz_date: "20260101T120000Z",
                date_stamp: "20260101",
            },
            &creds,
        )
        .unwrap();
        assert_eq!(
            signed.payload_sha256,
            hex_lower(&Sha256::digest(br#"{"SecretId":"example"}"#))
        );
        assert_eq!(
            signed.authorization.as_str(),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20260101/us-east-1/secretsmanager/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-target, Signature=0a42da7afe5ae7c8aab023763aa2047d1499a4e18b68b0f18cd81a58578a4732"
        );
    }
}
