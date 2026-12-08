#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

pub mod core;
mod generate;
mod registry;
mod uri;

#[cfg(feature = "age-json")]
pub mod age_json;
#[cfg(feature = "age-sqlite")]
pub mod age_sqlite;
#[cfg(feature = "aws")]
pub mod aws;
#[cfg(feature = "azure")]
pub mod azure;
#[cfg(feature = "crypto")]
pub mod crypto;
#[cfg(feature = "gcp")]
pub mod gcp;
#[cfg(feature = "infisical")]
pub mod infisical;
#[cfg(feature = "keepass")]
pub mod keepass;
#[cfg(feature = "local-crypto")]
pub mod local_crypto;
#[cfg(feature = "local-json")]
pub mod local_json;
#[cfg(feature = "os")]
pub mod os;
#[cfg(feature = "vault")]
pub mod vault;
#[cfg(feature = "vaultwarden")]
pub mod vaultwarden;

pub use crate::core::*;
pub use crate::registry::{Registry, Resource};
