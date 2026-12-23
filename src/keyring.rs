// SPDX-License-Identifier: MIT
//! Provider API keys kept in the user's keyring (Secret Service).
//!
//! Settings stores each key as an item with the attributes
//! `xdg:schema = dev.enzim.AIProvider` and `provider = <name>`, and marks
//! the provider with `"credential_keyring": true`. The gateway reads the keys
//! into memory before routing, because routing itself is synchronous; a key
//! the keyring cannot give (locked, missing) is retried at most every few
//! seconds and refuses the request rather than sending it without one.

use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value as Variant};

/// The Secret Service schema Settings stores provider keys under.
pub(crate) const SCHEMA: &str = "dev.enzim.AIProvider";

const RETRY: Duration = Duration::from_secs(5);

struct Cache {
    keys: BTreeMap<String, String>,
    tried: BTreeMap<String, Instant>,
}

static CACHE: Mutex<Cache> = Mutex::new(Cache {
    keys: BTreeMap::new(),
    tried: BTreeMap::new(),
});

/// Whether a provider takes its key from the keyring. Anything but a
/// boolean is a misconfiguration, which routing refuses.
pub(crate) fn wanted(provider: &Value) -> Result<bool, String> {
    match provider.get("credential_keyring") {
        None | Some(Value::Null | Value::Bool(false)) => Ok(false),
        Some(Value::Bool(true)) => Ok(true),
        Some(_) => Err("invalid keyring credential".into()),
    }
}

/// The key read for `provider`, when the keyring gave one.
pub(crate) fn cached(provider: &str) -> Result<String, String> {
    CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .keys
        .get(provider)
        .cloned()
        .ok_or_else(|| "API key unavailable: unlock the keyring".to_owned())
}

/// The same checks a credential file gets: one printable ASCII token.
pub(crate) fn token(raw: &[u8]) -> Option<String> {
    let token = std::str::from_utf8(raw)
        .ok()
        .filter(|s| s.is_ascii())?
        .trim();
    (!token.is_empty() && token.len() <= 16384 && token.bytes().all(|c| (33..=126).contains(&c)))
        .then(|| token.to_owned())
}

pub(crate) const ACCOUNT_SCHEMA: &str = "dev.enzim.AIProvider.Account";
const SERVICE: &str = "org.freedesktop.secrets";
const ROOT: &str = "/org/freedesktop/secrets";
const UNAVAILABLE: &str = "keyring unavailable";
const LOCKED: &str = "keyring locked";

static REFRESH: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
pub(crate) async fn hold_refresh() -> tokio::sync::MutexGuard<'static, ()> {
    REFRESH.lock().await
}

pub(crate) async fn ensure(config: &Value) {
    if !matches!(crate::keys::directory(config), Ok(None)) {
        return;
    }
    let _guard = REFRESH.lock().await;
    let Some(providers) = config["providers"].as_object() else {
        return;
    };
    for (name, provider) in providers {
        let legacy = provider["credential_file"]
            .as_str()
            .filter(|p| !p.is_empty());
        let Ok(keyring) = wanted(provider) else {
            continue;
        };
        if provider["kind"] != "openai-compatible" || (keyring == legacy.is_some()) {
            continue;
        }
        {
            let mut cache = CACHE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cache.keys.contains_key(name)
                || cache.tried.get(name).is_some_and(|at| at.elapsed() < RETRY)
            {
                continue;
            }
            cache.tried.insert(name.clone(), Instant::now());
        }
        let key = async {
            let keyring = Keyring::open().await?;
            let raw = match legacy {
                Some(path) => {
                    migrate(
                        &keyring,
                        SCHEMA,
                        name,
                        std::path::Path::new(path),
                        16384,
                        token,
                    )
                    .await?
                }
                None => keyring.read(SCHEMA, name).await?,
            };
            Ok::<_, String>(raw.as_deref().and_then(token))
        };
        if let Ok(Some(key)) = bounded(key).await {
            CACHE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .keys
                .insert(name.clone(), key);
        }
    }
}

pub(crate) async fn bounded<T>(
    future: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    tokio::time::timeout(Duration::from_secs(3), future)
        .await
        .map_err(|_| UNAVAILABLE.to_owned())?
}

pub(crate) async fn migrate<T>(
    keyring: &Keyring,
    schema: &str,
    name: &str,
    path: &std::path::Path,
    limit: u64,
    validate: impl Fn(&[u8]) -> Option<T>,
) -> Result<Option<Vec<u8>>, String> {
    let stored = keyring.read(schema, name).await?;
    let Some((file, raw)) = crate::legacy_credential(path, limit)? else {
        return Ok(stored);
    };
    if validate(&raw).is_none() {
        return Err("invalid legacy credential".into());
    }
    if let Some(stored) = &stored {
        if *stored != raw {
            return Err("legacy credential differs from the keyring item".into());
        }
    } else {
        keyring.write(schema, name, &raw).await?;
        if keyring.read(schema, name).await?.as_deref() != Some(raw.as_slice()) {
            return Err("keyring credential could not be verified".into());
        }
    }
    crate::unlink_credential(path, &file)?;
    Ok(Some(raw))
}

type Secret = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

pub(crate) struct Keyring {
    connection: zbus::Connection,
    session: OwnedObjectPath,
}

impl Keyring {
    pub(crate) async fn open() -> Result<Self, String> {
        let connection = zbus::Connection::session().await.map_err(|_| UNAVAILABLE)?;
        let (_, session): (OwnedValue, OwnedObjectPath) =
            Self::proxy(&connection, ROOT, "org.freedesktop.Secret.Service")
                .await?
                .call("OpenSession", &("plain", Variant::from("")))
                .await
                .map_err(|_| UNAVAILABLE)?;
        Ok(Self {
            connection,
            session,
        })
    }

    async fn proxy<'a>(
        connection: &zbus::Connection,
        path: &'a str,
        interface: &'a str,
    ) -> Result<zbus::Proxy<'a>, String> {
        zbus::Proxy::new(
            connection,
            SERVICE,
            ObjectPath::try_from(path).map_err(|_| UNAVAILABLE)?,
            interface,
        )
        .await
        .map_err(|_| UNAVAILABLE.into())
    }

    async fn service(&self) -> Result<zbus::Proxy<'_>, String> {
        Self::proxy(&self.connection, ROOT, "org.freedesktop.Secret.Service").await
    }

    fn attributes<'a>(schema: &'a str, name: &'a str) -> HashMap<&'a str, &'a str> {
        HashMap::from([("xdg:schema", schema), ("provider", name)])
    }

    async fn items(&self, schema: &str, name: &str) -> Result<Vec<OwnedObjectPath>, String> {
        let (unlocked, locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) = self
            .service()
            .await?
            .call("SearchItems", &(Self::attributes(schema, name),))
            .await
            .map_err(|_| UNAVAILABLE)?;
        if !locked.is_empty() {
            return Err(LOCKED.into());
        }
        Ok(unlocked)
    }

    pub(crate) async fn collection(&self) -> Result<OwnedObjectPath, String> {
        let path: OwnedObjectPath = self
            .service()
            .await?
            .call("ReadAlias", &("default",))
            .await
            .map_err(|_| UNAVAILABLE)?;
        if path.as_str() == "/" {
            return Err(UNAVAILABLE.into());
        }
        let collection = Self::proxy(
            &self.connection,
            path.as_str(),
            "org.freedesktop.Secret.Collection",
        )
        .await?;
        if collection
            .get_property::<bool>("Locked")
            .await
            .map_err(|_| UNAVAILABLE)?
        {
            return Err(LOCKED.into());
        }
        Ok(path)
    }

    pub(crate) async fn read(&self, schema: &str, name: &str) -> Result<Option<Vec<u8>>, String> {
        let items = self.items(schema, name).await?;
        let Some(item) = items.first() else {
            if schema == ACCOUNT_SCHEMA {
                self.collection().await?;
            }
            return Ok(None);
        };
        let mut secrets: HashMap<OwnedObjectPath, Secret> = self
            .service()
            .await?
            .call("GetSecrets", &(vec![item.clone()], &self.session))
            .await
            .map_err(|_| UNAVAILABLE)?;
        secrets
            .remove(item)
            .map(|(_, _, raw, _)| Some(raw))
            .ok_or_else(|| LOCKED.into())
    }

    pub(crate) async fn write(&self, schema: &str, name: &str, bytes: &[u8]) -> Result<(), String> {
        let secret = (&self.session, Vec::<u8>::new(), bytes, "text/plain");
        let items = self.items(schema, name).await?;
        if let Some(item) = items.first() {
            return Self::proxy(
                &self.connection,
                item.as_str(),
                "org.freedesktop.Secret.Item",
            )
            .await?
            .call("SetSecret", &(secret,))
            .await
            .map_err(|_| UNAVAILABLE.into());
        }
        let path = self.collection().await?;
        let collection = Self::proxy(
            &self.connection,
            path.as_str(),
            "org.freedesktop.Secret.Collection",
        )
        .await?;
        let label = if schema == ACCOUNT_SCHEMA {
            "enzimOS ChatGPT account".to_owned()
        } else {
            format!("enzimOS AI provider: {name}")
        };
        let properties = HashMap::from([
            (
                "org.freedesktop.Secret.Item.Label",
                Variant::from(label.as_str()),
            ),
            (
                "org.freedesktop.Secret.Item.Attributes",
                Variant::from(Self::attributes(schema, name)),
            ),
        ]);
        let (item, prompt): (OwnedObjectPath, OwnedObjectPath) = collection
            .call("CreateItem", &(properties, secret, false))
            .await
            .map_err(|_| UNAVAILABLE)?;
        if prompt.as_str() != "/" || item.as_str() == "/" {
            return Err(LOCKED.into());
        }
        Ok(())
    }

    pub(crate) async fn delete(&self, schema: &str, name: &str) -> Result<(), String> {
        for item in self.items(schema, name).await? {
            let prompt: OwnedObjectPath = Self::proxy(
                &self.connection,
                item.as_str(),
                "org.freedesktop.Secret.Item",
            )
            .await?
            .call("Delete", &())
            .await
            .map_err(|_| UNAVAILABLE)?;
            if prompt.as_str() != "/" {
                return Err(LOCKED.into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn insert(provider: &str, key: &str) {
    CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .keys
        .insert(provider.to_owned(), key.to_owned());
}
