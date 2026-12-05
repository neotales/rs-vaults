//! Named vault registry and `nv://` resource resolution.
#![forbid(unsafe_code)]

use core::{
    Certificate, Client, Driver, EnsureSecret, Error, ErrorKind, GenerationOptions, GetOptions,
    Key, ResourceKind, Response, Result, SecretValue, VaultUri,
};
pub use neotales_vaults_core as core;
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

/// Registry of configured vaults. Registration does not contact a provider.
#[derive(Default)]
pub struct Registry {
    clients: HashMap<String, Client>,
}

/// A resource selected by a vault URI.
#[derive(Debug)]
pub enum Resource {
    /// A secret value.
    Secret(Response<SecretValue>),
    /// A certificate.
    Certificate(Response<Certificate>),
    /// Key metadata and any exportable key material.
    Key(Response<Key>),
}

impl Registry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a configured client under a unique name.
    ///
    /// Duplicate names are rejected without replacing the existing client.
    pub fn register(&mut self, name: &str, client: Client) -> Result<()> {
        // Validate exactly the same namespace accepted by URI parsing.
        let uri = format!("nv://{name}/secrets/check");
        let parsed: VaultUri = uri.parse()?;
        if parsed.vault != name {
            return Err(Error::new(ErrorKind::InvalidInput, "invalid registry name"));
        }
        if self.clients.contains_key(name) {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "vault is already registered",
            ));
        }
        self.clients.insert(name.to_owned(), client);
        Ok(())
    }

    /// Registers a shared driver using the default client settings.
    pub fn register_driver(&mut self, name: &str, driver: Arc<dyn Driver>) -> Result<()> {
        self.register(name, Client::from_shared(driver))
    }

    /// Gets a client for direct access to its core API.
    pub fn client(&self, name: &str) -> Result<&Client> {
        self.clients
            .get(name)
            .ok_or_else(|| Error::new(ErrorKind::NotFound, "vault is not registered"))
    }

    /// Returns whether a vault with `name` is registered.
    pub fn contains(&self, name: &str) -> bool {
        self.clients.contains_key(name)
    }

    /// Returns sorted names of all registered vaults.
    pub fn vault_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.clients.keys().map(String::as_str).collect();
        names.sort_unstable();
        names
    }

    /// Resolves multiple `nv://` URIs into a deterministic map preserving URI order.
    pub fn get_many_uris(&self, uris: &[String]) -> Result<BTreeMap<String, Resource>> {
        let mut out = BTreeMap::new();
        for uri in uris {
            out.insert(uri.clone(), self.get_uri(uri)?);
        }
        Ok(out)
    }

    /// Resolves and reads a URI, optionally ensuring a generated secret exists.
    pub fn get_uri(&self, uri: &str) -> Result<Resource> {
        let uri: VaultUri = uri.parse()?;
        let (ensure, generation) = generation_query(&uri.params)?;
        if ensure && (uri.kind != ResourceKind::Secret || uri.version.is_some()) {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "ensure requires an unversioned secret URI",
            ));
        }
        let client = self.client(&uri.vault)?;
        if ensure {
            return client
                .ensure_secret(&uri.vault, &uri.name, &generation)
                .map(Resource::Secret);
        }
        let options = GetOptions {
            version: uri.version,
            ..GetOptions::default()
        };
        match uri.kind {
            ResourceKind::Secret => client
                .get_with(&uri.vault, &uri.name, &options)
                .map(Resource::Secret),
            ResourceKind::Certificate => client
                .get_certificate(&uri.vault, &uri.name, &options)
                .map(Resource::Certificate),
            ResourceKind::Key => client
                .get_key(&uri.vault, &uri.name, &options)
                .map(Resource::Key),
        }
    }
}

fn generation_query(params: &[(String, String)]) -> Result<(bool, GenerationOptions)> {
    let invalid = || Error::new(ErrorKind::InvalidInput, "invalid secret generation query");
    let mut ensure = false;
    let mut options = GenerationOptions::default();
    let mut seen = std::collections::HashSet::new();
    for (key, value) in params {
        let key = match key.as_str() {
            "ensure" => "ensure",
            "upper" | "U" => "upper",
            "lower" | "L" => "lower",
            "digits" | "digit" | "D" => "digits",
            "symbols" | "special" | "S" => "symbols",
            "size" | "s" => "size",
            "chars" | "c" => "chars",
            _ => return Err(invalid()),
        };
        if !seen.insert(key) {
            return Err(invalid());
        }
        match key {
            "size" => options.size = value.parse().map_err(|_| invalid())?,
            "chars" => options.chars = Some(value.clone()),
            _ => {
                let flag = match value.as_str() {
                    "1" | "true" => true,
                    "0" | "false" => false,
                    _ => return Err(invalid()),
                };
                match key {
                    "ensure" => ensure = flag,
                    "upper" => options.upper = flag,
                    "lower" => options.lower = flag,
                    "digits" => options.digits = flag,
                    "symbols" => options.symbols = flag,
                    _ => unreachable!(),
                }
            }
        }
    }
    if !ensure && seen.iter().any(|key| *key != "ensure") {
        return Err(invalid());
    }
    options.validate().map_err(|_| invalid())?;
    Ok((ensure, options))
}

#[cfg(test)]
mod tests {
    use self::core::{Capability, Metadata, RemoveOptions};
    use super::*;
    use std::sync::RwLock;

    #[derive(Default)]
    struct MemDriver {
        data: RwLock<BTreeMap<String, SecretValue>>,
    }

    impl Driver for MemDriver {
        fn supports(&self, capability: Capability) -> bool {
            matches!(
                capability,
                Capability::GetSecret
                    | Capability::SetSecret
                    | Capability::ListSecrets
                    | Capability::RemoveSecret
            )
        }

        fn get_secret(
            &self,
            _vault: &str,
            name: &str,
            _options: &GetOptions,
        ) -> Result<Response<SecretValue>> {
            let guard = self.data.read().unwrap();
            let val = guard
                .get(name)
                .cloned()
                .ok_or_else(|| Error::new(ErrorKind::NotFound, "not found"))?;
            Ok(Response {
                value: val,
                metadata: Metadata::default(),
            })
        }

        fn set_secret(&self, _vault: &str, name: &str, value: &SecretValue) -> Result<Metadata> {
            self.data
                .write()
                .unwrap()
                .insert(name.to_owned(), value.clone());
            Ok(Metadata::default())
        }

        fn list_secrets(&self, _vault: &str) -> Result<Vec<String>> {
            Ok(self.data.read().unwrap().keys().cloned().collect())
        }

        fn remove_secret(&self, _vault: &str, name: &str, _options: &RemoveOptions) -> Result<()> {
            self.data.write().unwrap().remove(name);
            Ok(())
        }
    }

    #[test]
    fn vault_names_contains_and_get_many_uris_work() {
        let mut reg = Registry::new();
        reg.register_driver("zeta", Arc::new(MemDriver::default()))
            .unwrap();
        reg.register_driver("alpha", Arc::new(MemDriver::default()))
            .unwrap();

        assert!(reg.contains("alpha"));
        assert!(!reg.contains("missing"));
        assert_eq!(reg.vault_names(), vec!["alpha", "zeta"]);

        reg.client("alpha")
            .unwrap()
            .set_secret("alpha", "DB_PASS", &SecretValue::new("s3cr3t"))
            .unwrap();
        reg.client("zeta")
            .unwrap()
            .set_secret("zeta", "API_KEY", &SecretValue::new("tok99"))
            .unwrap();

        let fetched = reg
            .get_many_uris(&[
                "nv://alpha/secrets/DB_PASS".to_owned(),
                "nv://zeta/secrets/API_KEY".to_owned(),
            ])
            .unwrap();
        assert_eq!(fetched.len(), 2);
        let Resource::Secret(db) = &fetched["nv://alpha/secrets/DB_PASS"] else {
            panic!("expected secret");
        };
        assert_eq!(db.value.expose(), b"s3cr3t");
    }
}
