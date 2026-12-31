// SPDX-License-Identifier: MIT
//! Explicit provider routing; no model loading, hardware policy or implicit
//! local-to-cloud fallback. Provider credentials never leave this process.
mod chatgpt;
pub mod http;
mod keyring;
mod keys;
pub mod preferences;
mod upstream;

use preferences::Preferences;
use serde_json::{Map, Value, json};
use std::{
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UnixListener, UnixStream},
    sync::Semaphore,
};

const MAX_ACTIVE_REQUESTS: usize = 2;

pub fn credential(path: &str) -> Result<String, String> {
    let (_, raw) = legacy_credential(Path::new(path), 16384)?
        .ok_or("private owned credential file required")?;
    keyring::token(&raw).ok_or_else(|| "invalid credential".into())
}

struct LegacyFile {
    file: std::fs::File,
    identity: std::fs::Metadata,
}

impl LegacyFile {
    fn unchanged(&self, current: &std::fs::Metadata) -> bool {
        current.is_file()
            && self.identity.dev() == current.dev()
            && self.identity.ino() == current.ino()
            && self.identity.ctime() == current.ctime()
            && self.identity.ctime_nsec() == current.ctime_nsec()
            && current.nlink() == 1
            && current.mode() & 0o077 == 0
    }
}

#[allow(unsafe_code, reason = "Linux syscall ABI (getuid).")]
fn legacy_credential(path: &Path, limit: u64) -> Result<Option<(LegacyFile, Vec<u8>)>, String> {
    let refuse = || "private owned credential file required".to_owned();
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(refuse()),
    };
    let m = file.metadata().map_err(|_| refuse())?;
    if !m.is_file()
        || m.uid() != unsafe { libc::getuid() }
        || m.mode() & 0o077 != 0
        || m.nlink() != 1
        || m.len() > limit
    {
        return Err(refuse());
    }
    let mut raw = Vec::new();
    (&mut file)
        .take(limit + 1)
        .read_to_end(&mut raw)
        .map_err(|_| refuse())?;
    if raw.len() as u64 > limit {
        return Err(refuse());
    }
    let file = LegacyFile { file, identity: m };
    if !file.unchanged(&file.file.metadata().map_err(|_| refuse())?) {
        return Err(refuse());
    }
    Ok(Some((file, raw)))
}

fn unlink_credential(path: &Path, file: &LegacyFile) -> Result<(), String> {
    let error = || "old credential file could not be removed".to_owned();
    use std::os::fd::AsRawFd as _;
    let parent_path = path.parent().ok_or_else(error)?;
    let parent = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent_path)
        .map_err(|_| error())?;
    let directory = parent.metadata().map_err(|_| error())?;
    let name = path.file_name().ok_or_else(error)?;
    let entry = Path::new("/proc/self/fd")
        .join(parent.as_raw_fd().to_string())
        .join(name);
    let current = std::fs::symlink_metadata(&entry).map_err(|_| error())?;
    if !file.unchanged(&current)
        || directory.uid() != current.uid()
        || directory.mode() & 0o022 != 0
    {
        return Err(error());
    }
    std::fs::remove_file(entry).map_err(|_| error())?;
    parent.sync_all().map_err(|_| error())
}

fn provider_credential(
    config: &Value,
    provider: &Value,
    name: &str,
) -> Result<Option<String>, String> {
    let file = match provider.get("credential_file") {
        None | Some(Value::Null) => None,
        Some(Value::String(file)) => Some(file.as_str()).filter(|f| !f.is_empty()),
        Some(_) => return Err("invalid credential file".into()),
    };
    let keyring = keyring::wanted(provider)?;
    match (file, keyring) {
        (Some(_), true) => Err("invalid credential file".into()),
        (Some(file), false) => match legacy_credential(Path::new(file), 16384)? {
            Some((_, raw)) => keyring::token(&raw)
                .map(Some)
                .ok_or_else(|| "invalid credential".into()),
            None => keyring::cached(name).map(Some),
        },
        (None, true) => match keys::directory(config)? {
            Some(directory) => keys::read(directory, name)?
                .map(Some)
                .ok_or_else(|| "API key missing".into()),
            None => keyring::cached(name).map(Some),
        },
        (None, false) => Ok(None),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Target {
    Local {
        socket: String,
        path: String,
    },
    Remote {
        host: String,
        port: u16,
        tls: bool,
        path: String,
        headers: Vec<(String, String)>,
        /// A paired enzimOS Server: its CA file and this computer's device
        /// certificate with key, instead of the system roots and a key.
        device: Option<(String, String)>,
    },
    /// A ChatGPT plan, through the signed-in account.
    ChatGpt {
        provider: Value,
    },
}

struct Url {
    scheme: String,
    host: String,
    port: Option<u16>,
    path: String,
}

fn parse_url(value: &str) -> Result<Url, String> {
    let invalid = || "invalid provider URL".to_owned();
    if !value.is_ascii() || value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(invalid());
    }
    let (scheme, rest) = value.split_once("://").ok_or_else(invalid)?;
    if rest.contains(['?', '#']) {
        return Err(invalid());
    }
    let (authority, path) = rest
        .find('/')
        .map_or((rest, ""), |i| (&rest[..i], &rest[i..]));
    if authority.contains('@') {
        return Err(invalid());
    }
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let (host, after) = inner.split_once(']').ok_or_else(invalid)?;
        if host.parse::<std::net::Ipv6Addr>().is_err()
            || (!after.is_empty() && !after.starts_with(':'))
        {
            return Err(invalid());
        }
        (
            host.to_owned(),
            after
                .strip_prefix(':')
                .map(|p| p.parse::<u16>().map_err(|_| invalid()))
                .transpose()?,
        )
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_owned(), Some(p.parse::<u16>().map_err(|_| invalid())?)),
            None => (authority.to_owned(), None),
        }
    };
    if host.is_empty()
        || port == Some(0)
        || (!authority.starts_with('[')
            && (host.len() > 253
                || host.trim_end_matches('.').split('.').any(|label| {
                    label.is_empty()
                        || label.len() > 63
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || !label
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })))
    {
        return Err(invalid());
    }
    Ok(Url {
        scheme: scheme.to_ascii_lowercase(),
        host: host.to_ascii_lowercase(),
        port,
        path: path.to_owned(),
    })
}

fn local_provider(config: &Value, default: Value) -> Value {
    let is_local = |name: &str| config["providers"][name]["kind"] == "local";
    if default.as_str().is_some_and(is_local) {
        return default;
    }
    config["providers"]
        .as_object()
        .and_then(|providers| providers.keys().find(|name| is_local(name)))
        .map_or(default, |name| json!(name))
}

fn unknown_provider(name: Option<&str>) -> String {
    if name.is_some_and(|name| name.starts_with("server-")) {
        "your server's AI isn't available, choose another in Settings > AI".into()
    } else {
        "unknown provider".into()
    }
}

/// Pick the configured provider; `provider` is removed from the request body.
pub fn route(config: &Value, body: &mut Map<String, Value>, path: &str) -> Result<Target, String> {
    if ![
        "/v1/chat/completions",
        "/v1/responses",
        "/v1/models/warmup",
        "/v1/audio/transcriptions",
    ]
    .contains(&path)
    {
        return Err("unsupported endpoint".into());
    }
    let default = config
        .get("default_provider")
        .cloned()
        .unwrap_or(json!("local"));
    let name = match body.remove("provider") {
        Some(name) => name,
        // Speech has only a local adapter, so it never follows a cloud default.
        None if path == "/v1/audio/transcriptions" => local_provider(config, default),
        None => default,
    };
    let provider = name
        .as_str()
        .and_then(|n| config["providers"].get(n))
        .ok_or_else(|| unknown_provider(name.as_str()))?;
    let kind = provider["kind"].as_str().unwrap_or_default();
    if path == "/v1/models/warmup" && (name != "local" || kind != "local") {
        return Err("model warm-up requires the local provider".into());
    }
    if kind == "chatgpt-login" {
        if provider.get("enabled") != Some(&json!(true)) {
            return Err("cloud provider is disabled".into());
        }
        if path != "/v1/chat/completions" {
            return Err("provider endpoint unsupported".into());
        }
        body.remove("conversation_id");
        return Ok(Target::ChatGpt {
            provider: provider.clone(),
        });
    }
    if kind == "local" {
        if path == "/v1/responses" {
            return Err("local runtime has no Responses adapter".into());
        }
        let socket = provider["socket"]
            .as_str()
            .ok_or("local provider socket required")?;
        return Ok(Target::Local {
            socket: socket.into(),
            path: path.into(),
        });
    }
    if kind == "enzimos-server" {
        return server_target(provider, path);
    }
    body.remove("conversation_id");
    if kind != "openai-compatible" {
        return Err("unsupported provider adapter".into());
    }
    if provider.get("enabled") != Some(&json!(true)) {
        return Err("cloud provider is disabled".into());
    }
    let url = parse_url(provider["base_url"].as_str().unwrap_or_default())?;
    let loopback = ["127.0.0.1", "::1", "localhost"].contains(&url.host.as_str());
    if url.scheme != "https" && !(url.scheme == "http" && loopback) {
        return Err("remote providers require HTTPS".into());
    }
    if url.host.is_empty() {
        return Err("provider host required".into());
    }
    if path == "/v1/audio/transcriptions" {
        return Err("local PCM speech envelope is not a cloud multipart request".into());
    }
    let protocol = if path == "/v1/responses" {
        "responses"
    } else {
        "chat"
    };
    let capabilities = provider
        .get("capabilities")
        .cloned()
        .unwrap_or(json!(["chat"]));
    if !capabilities
        .as_array()
        .is_some_and(|c| c.contains(&json!(protocol)))
    {
        return Err("provider endpoint unsupported".into());
    }
    let mut headers = Vec::new();
    if let Some(key) = provider_credential(config, provider, name.as_str().unwrap_or_default())? {
        headers.push(("Authorization".to_owned(), format!("Bearer {key}")));
    }
    let tls = url.scheme == "https";
    Ok(Target::Remote {
        port: url.port.unwrap_or(if tls { 443 } else { 80 }),
        path: format!(
            "{}{}",
            url.path.trim_end_matches('/'),
            path.strip_prefix("/v1").unwrap_or(path)
        ),
        host: url.host,
        tls,
        headers,
        device: None,
    })
}

/// The name people know a provider by; its ID when the address isn't known.
fn provider_name(id: &str, provider: &Value) -> String {
    let host = provider["base_url"]
        .as_str()
        .and_then(|url| parse_url(url).ok())
        .map(|url| url.host);
    match (provider["kind"].as_str(), host.as_deref()) {
        (Some("chatgpt-login"), _) => "ChatGPT",
        (Some("enzimos-server"), _) => provider["label"].as_str().unwrap_or(id),
        (_, Some("api.anthropic.com")) => "Anthropic",
        (_, Some("api.deepseek.com")) => "DeepSeek",
        (_, Some("api.groq.com")) => "Groq",
        (_, Some("api.mistral.ai")) => "Mistral",
        (_, Some("api.openai.com")) => "OpenAI",
        (_, Some("api.x.ai")) => "xAI",
        (_, Some("generativelanguage.googleapis.com")) => "Google",
        (_, Some("openrouter.ai")) => "OpenRouter",
        _ => id,
    }
    .to_owned()
}

/// A paired enzimOS Server: HTTPS pinned to its CA, authenticated with this
/// computer's device certificate, which Server Link keeps up to date. Chat
/// and the local speech format both pass through, because the server runs
/// the same inference service.
fn server_target(provider: &Value, path: &str) -> Result<Target, String> {
    if provider.get("enabled") != Some(&json!(true)) {
        return Err("server provider is disabled".into());
    }
    if path == "/v1/responses" {
        return Err("provider endpoint unsupported".into());
    }
    let url = parse_url(provider["base_url"].as_str().unwrap_or_default())?;
    if url.scheme != "https" || url.host.is_empty() {
        return Err("server providers require HTTPS".into());
    }
    let (ca, identity) = server_files(provider)?;
    Ok(Target::Remote {
        port: url.port.unwrap_or(443),
        path: format!(
            "{}{}",
            url.path.trim_end_matches('/'),
            path.strip_prefix("/v1").unwrap_or(path)
        ),
        host: url.host,
        tls: true,
        headers: Vec::new(),
        device: Some((ca, identity)),
    })
}

fn server_files(provider: &Value) -> Result<(String, String), String> {
    let file = |key: &str| {
        provider[key]
            .as_str()
            .filter(|p| p.starts_with('/'))
            .map(str::to_owned)
            .ok_or_else(|| format!("server provider {key} required"))
    };
    Ok((file("ca_file")?, file("identity_file")?))
}

/// TLS to a paired server: only its CA is trusted, and the device
/// certificate is presented. Read on each connection, so a renewed
/// certificate is used without a restart.
pub(crate) fn server_tls(
    ca_file: &str,
    identity_file: &str,
) -> Result<Arc<tokio_rustls::rustls::ClientConfig>, Failure> {
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let ca = std::fs::read(ca_file).map_err(|_| Failure::Unavailable)?;
    let identity = std::fs::read(identity_file).map_err(|_| Failure::Unavailable)?;
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&ca) {
        roots
            .add(cert.map_err(|_| Failure::Unavailable)?)
            .map_err(|_| Failure::Unavailable)?;
    }
    let chain = CertificateDer::pem_slice_iter(&identity)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Failure::Unavailable)?;
    let key = PrivateKeyDer::from_pem_slice(&identity).map_err(|_| Failure::Unavailable)?;
    // enzimOS Server uses the first group it gets a key share for, so the
    // post-quantum one leads. Other servers ask for it when they prefer it.
    let mut provider = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .sort_by_key(|group| group.name() != tokio_rustls::rustls::NamedGroup::X25519MLKEM768);
    let config = tokio_rustls::rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|_| Failure::Unavailable)?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .map_err(|_| Failure::Unavailable)?;
    Ok(Arc::new(config))
}

/// Reads the provider configuration. Without a file, only this computer's own
/// AI is configured, so a paired server can be offered before AI is set up here.
#[must_use]
pub fn read_config(path: &Path) -> Option<Value> {
    match std::fs::read(path) {
        Ok(raw) => serde_json::from_slice(&raw).ok(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let runtime = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?);
            Some(json!({"default_provider": "local", "providers": {"local": {
                "kind": "local",
                "socket": runtime.join("enzimos-inference/service.sock"),
            }}}))
        }
        Err(_) => None,
    }
}

/// Adds the providers paired servers registered, one file each in `dir`.
/// Only `enzimos-server` providers named `server-…` are taken, so a request
/// reaches a server only when someone picked it. A name already configured is
/// never replaced, and files another user could change are ignored.
#[allow(unsafe_code, reason = "Linux syscall ABI (getuid).")]
pub fn add_server_providers(config: &mut Value, dir: &Path) {
    use std::os::unix::fs::MetadataExt;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();
    // SAFETY: getuid has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    for file in files {
        let Ok(meta) = std::fs::symlink_metadata(&file) else {
            continue;
        };
        if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o022 != 0 {
            eprintln!(
                "enzimos-ai-gateway: ignoring {}: not a private file",
                file.display()
            );
            continue;
        }
        let Ok(Ok(added)) = std::fs::read(&file).map(|raw| serde_json::from_slice::<Value>(&raw))
        else {
            continue;
        };
        let Some(providers) = added["providers"].as_object() else {
            continue;
        };
        for (name, provider) in providers {
            if provider["kind"] != "enzimos-server"
                || !name.starts_with("server-")
                || config["providers"].get(name).is_some()
            {
                continue;
            }
            if config["providers"].is_null() {
                config["providers"] = json!({});
            }
            config["providers"][name] = provider.clone();
        }
    }
}

#[derive(Debug)]
enum Failure {
    Bad(String),
    Conflict(String),
    Unavailable,
    Closed,
}

pub struct Gateway {
    config: Mutex<Value>,
    base: Value,
    preferences: Mutex<Preferences>,
    provider_slots: Semaphore,
    clients: AtomicUsize,
    uid: u32,
    /// The ChatGPT account, kept beside the preferences file.
    accounts: Option<Arc<chatgpt::Accounts>>,
}

/// Counts a client until it is dropped, also when its request crashes.
struct Connected<'a> {
    clients: &'a AtomicUsize,
    number: usize,
}

impl<'a> Connected<'a> {
    fn new(clients: &'a AtomicUsize) -> Self {
        Self {
            clients,
            number: clients.fetch_add(1, Ordering::SeqCst) + 1,
        }
    }
}

impl Drop for Connected<'_> {
    fn drop(&mut self) {
        self.clients.fetch_sub(1, Ordering::SeqCst);
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Built once: loading the system roots is blocking file I/O on the only
/// runtime thread. An empty store is reported instead of failing silently.
fn tls_config() -> Result<Arc<tokio_rustls::rustls::ClientConfig>, Failure> {
    static CONFIG: std::sync::OnceLock<Option<Arc<tokio_rustls::rustls::ClientConfig>>> =
        std::sync::OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = tokio_rustls::rustls::RootCertStore::empty();
            for certificate in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(certificate);
            }
            if roots.is_empty() {
                eprintln!("enzimos-ai-gateway: no system TLS root certificates; remote providers unavailable");
                return None;
            }
            let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
            let config = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .ok()?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Some(Arc::new(config))
        })
        .clone()
        .ok_or(Failure::Unavailable)
}

/// Resolves when the client has really gone. A half-close (`SHUT_WR`) or
/// trailing bytes after the body are not cancellation; after end of input
/// the socket is polled for a full hangup instead.
#[allow(unsafe_code, reason = "Linux syscall ABI (poll).")]
async fn client_gone(reader: &mut tokio::net::unix::OwnedReadHalf) {
    use std::os::fd::AsRawFd;
    let mut discard = [0u8; 4096];
    let mut extra = 0usize;
    loop {
        match reader.read(&mut discard).await {
            Ok(0) => break,
            Ok(n) if extra + n <= 65536 => extra += n,
            _ => return,
        }
    }
    let fd = reader.as_ref().as_raw_fd();
    loop {
        let mut poll = libc::pollfd {
            fd,
            events: 0,
            revents: 0,
        };
        if unsafe { libc::poll(&mut poll, 1, 0) } != 0
            && poll.revents & (libc::POLLHUP | libc::POLLERR) != 0
        {
            return;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Connects to the local service, waiting for it while it starts or restarts.
/// Nothing has been sent yet, so trying again cannot run a request twice.
async fn connect_local(socket: &str) -> Result<UnixStream, Failure> {
    use std::io::ErrorKind::{ConnectionRefused, NotFound};
    step(5, async {
        loop {
            match UnixStream::connect(socket).await {
                Err(error) if matches!(error.kind(), ConnectionRefused | NotFound) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                result => return result,
            }
        }
    })
    .await
}

/// Bound one network step; a dead route must not hold a job slot for the
/// whole request deadline.
async fn step<T, E>(
    seconds: u64,
    future: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, Failure> {
    match tokio::time::timeout(Duration::from_secs(seconds), future).await {
        Ok(Ok(value)) => Ok(value),
        _ => Err(Failure::Unavailable),
    }
}

impl Gateway {
    #[allow(unsafe_code, reason = "Linux syscall ABI (getuid).")]
    pub fn new(config: Value, preferences: Option<&Path>) -> Result<Arc<Self>, String> {
        keys::directory(&config)?;
        let base = config.clone();
        let accounts = preferences
            .and_then(Path::parent)
            .map(|directory| Arc::new(chatgpt::Accounts::new(directory.to_path_buf())));
        let validator_config = config.clone();
        let validate: preferences::Validate = Box::new(move |value| {
            if value.len() != 1 || !value.get("default_provider").is_some_and(Value::is_string) {
                return Err("registered provider selection required".into());
            }
            // Credential and enabled checks are deferred so a broken cloud key cannot block local startup.
            // A paired server that is gone stays the choice, so requests fail
            // instead of going to a provider nobody picked.
            let name = value["default_provider"].as_str().unwrap_or_default();
            if validator_config["providers"].get(name).is_none() && !name.starts_with("server-") {
                return Err("unknown provider".into());
            }
            Ok(value)
        });
        let defaults = json!({"default_provider": config.get("default_provider").cloned().unwrap_or(json!("local"))});
        let preferences =
            Preferences::new(defaults.as_object().unwrap().clone(), preferences, validate)
                .map_err(|e| format!("{e:?}"))?;
        let mut effective = config;
        for (k, v) in &preferences.value {
            effective[k] = v.clone();
        }
        Ok(Arc::new(Self {
            config: Mutex::new(effective),
            base,
            preferences: Mutex::new(preferences),
            provider_slots: Semaphore::new(MAX_ACTIVE_REQUESTS),
            clients: AtomicUsize::new(0),
            uid: unsafe { libc::getuid() },
            accounts,
        }))
    }

    pub async fn serve(self: Arc<Self>, listener: UnixListener) {
        let migration = self.clone();
        tokio::spawn(async move {
            keyring::ensure(&migration.base).await;
            if migration.base["providers"]
                .as_object()
                .is_some_and(|providers| {
                    providers
                        .values()
                        .any(|provider| provider["kind"] == "chatgpt-login")
                })
                && let Some(account) = &migration.accounts
            {
                account.status().await;
            }
        });
        self.accept(listener, false).await;
    }

    /// The same calls and also storing API keys, for a second socket that only
    /// the settings get, not whoever chats.
    pub async fn serve_control(self: Arc<Self>, listener: UnixListener) {
        self.accept(listener, true).await;
    }

    async fn accept(self: Arc<Self>, listener: UnixListener, control: bool) {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                // Back off on descriptor exhaustion instead of spinning.
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            };
            let gateway = self.clone();
            tokio::spawn(async move { gateway.client(stream, control).await });
        }
    }

    async fn client(&self, stream: UnixStream, control: bool) {
        let connected = Connected::new(&self.clients);
        let uid = stream.peer_cred().map(|c| c.uid()).ok();
        let (mut reader, mut writer) = stream.into_split();
        let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let result = async {
            if connected.number > 16 {
                return Ok(Some((429, json!({"error": "AI gateway busy"}))));
            }
            if uid != Some(self.uid) {
                return Ok(Some((403, json!({"error": "peer UID refused"}))));
            }
            self.handle(&mut reader, &mut writer, &started, control)
                .await
        }
        .await;
        let response = match result {
            Ok(Some(response)) => Some(response),
            Ok(None) | Err(Failure::Closed) => None,
            Err(Failure::Conflict(message)) => Some((409, json!({"error": message}))),
            Err(Failure::Bad(message)) => Some((400, json!({"error": message}))),
            Err(Failure::Unavailable) => {
                Some((503, json!({"error": "selected provider unavailable"})))
            }
        };
        if let Some((status, body)) = response.filter(|_| !started.load(Ordering::SeqCst)) {
            let _ = http::reply(&mut writer, status, &body).await;
        }
        let _ = writer.shutdown().await;
    }

    async fn handle(
        &self,
        reader: &mut tokio::net::unix::OwnedReadHalf,
        writer: &mut tokio::net::unix::OwnedWriteHalf,
        started: &Arc<std::sync::atomic::AtomicBool>,
        control: bool,
    ) -> Result<Option<(u16, Value)>, Failure> {
        let request = http::read_head(reader).await.map_err(|e| {
            if e == "connection closed" {
                Failure::Closed
            } else {
                Failure::Bad(e)
            }
        })?;
        let (path, query) = request
            .path
            .split_once('?')
            .unwrap_or((request.path.as_str(), ""));
        if request.method == "GET" {
            let config = self.config.lock().unwrap().clone();
            return match path {
                "/v1/accounts/chatgpt" => Ok(Some((200, self.accounts()?.status().await))),
                "/v1/models" => {
                    keyring::ensure(&config).await;
                    let name = upstream::query(query).remove("provider");
                    self.models(&config, name)
                        .await
                        .map(|list| Some((200, list)))
                }
                "/v1/preferences" => Ok(Some((200, self.preferences.lock().unwrap().snapshot()))),
                "/health" => Ok(Some((
                    200,
                    json!({"ready": true, "default_provider": config.get("default_provider").cloned().unwrap_or(json!("local"))}),
                ))),
                "/v1/providers" => {
                    let providers = config["providers"].as_object().map(|p| p.iter().map(|(id, p)| {
                        let local = p["kind"] == "local";
                        // Use the same implicit chat capability as the request router.
                        let capabilities = p.get("capabilities").cloned().unwrap_or_else(|| {
                            if p["kind"] == "openai-compatible" || p["kind"] == "enzimos-server" {json!(["chat"])} else {json!([])}
                        });
                        let mut row = json!({"id": id, "name": provider_name(id, p), "kind": p["kind"], "enabled": p.get("enabled").cloned().unwrap_or(json!(local)), "capabilities": capabilities});
                        if let Ok(Some(directory)) = keys::directory(&config)
                            && p["credential_keyring"] == true
                        {
                            row["has_key"] = json!(matches!(keys::read(directory, id), Ok(Some(_))));
                        }
                        row
                    }).collect::<Vec<_>>()).unwrap_or_default();
                    Ok(Some((200, json!({"providers": providers}))))
                }
                _ => Err(Failure::Bad("unsupported request".into())),
            };
        }
        if request.method != "POST" {
            return Err(Failure::Bad("unsupported request".into()));
        }
        let limit = match path {
            "/v1/preferences" => 4096,
            "/v1/models/warmup" => 32 * 1024,
            "/v1/credentials" => 20480,
            _ => 3 * 1024 * 1024,
        };
        let body = http::read_body(reader, &request, limit)
            .await
            .map_err(|e| {
                if e == "connection closed" {
                    Failure::Closed
                } else {
                    Failure::Bad(e)
                }
            })?;
        let mut body = body.as_object().cloned().unwrap_or_default();
        if let Some(action) = path.strip_prefix("/v1/accounts/chatgpt/") {
            let config = self.config.lock().unwrap().clone();
            let provider = body
                .get("provider")
                .and_then(Value::as_str)
                .and_then(|name| config["providers"].get(name))
                .filter(|p| p["kind"] == "chatgpt-login")
                .cloned()
                .ok_or_else(|| Failure::Bad("ChatGPT provider required".into()))?;
            let accounts = self.accounts()?;
            let result = match action {
                "login" => accounts.begin(&provider).await,
                "logout" => accounts.sign_out(&provider).await,
                _ => return Err(Failure::Bad("unsupported request".into())),
            };
            return result.map(|value| Some((200, value))).map_err(Failure::Bad);
        }
        if path == "/v1/credentials" {
            if !control {
                return Err(Failure::Bad("unsupported request".into()));
            }
            return self.store_key(&body).map(|v| Some((200, v)));
        }
        if path == "/v1/preferences" {
            if self.provider_slots.available_permits() < MAX_ACTIVE_REQUESTS {
                return Ok(Some((
                    409,
                    json!({"error": "provider jobs active; retry after completion"}),
                )));
            }
            if let Some(name) = body
                .get("preferences")
                .and_then(|p| p.get("default_provider"))
            {
                keyring::ensure(&self.base).await;
                let mut probe = Map::new();
                probe.insert("provider".into(), name.clone());
                route(&self.base, &mut probe, "/v1/chat/completions").map_err(Failure::Bad)?;
            }
            let mut preferences = self.preferences.lock().unwrap();
            let snapshot = preferences.commit(&body).map_err(|e| match e {
                preferences::Error::Conflict(m) => Failure::Conflict(m),
                preferences::Error::Invalid(m) => Failure::Bad(m),
            })?;
            let mut config = self.base.clone();
            for (k, v) in &preferences.value {
                config[k] = v.clone();
            }
            *self.config.lock().unwrap() = config;
            return Ok(Some((200, snapshot)));
        }
        let Ok(_slot) = self.provider_slots.try_acquire() else {
            return Ok(Some((429, json!({"error": "AI gateway busy"}))));
        };
        let config = self.config.lock().unwrap().clone();
        keyring::ensure(&config).await;
        let target = route(&config, &mut body, path).map_err(Failure::Bad)?;
        // The client disconnecting cancels the provider request.
        let body = Value::Object(body);
        let result = tokio::select! {
            result = tokio::time::timeout(Duration::from_secs(1800), self.proxy(&target, &body, writer, started)) => result.map_err(|_| Failure::Unavailable).and_then(|r| r),
            () = client_gone(reader) => Err(Failure::Closed),
        };
        result.map(|()| None)
    }

    /// `{"provider": NAME, "key": KEY}`, or `null` as the key to delete it.
    /// Only for providers the configuration already has.
    fn store_key(&self, body: &Map<String, Value>) -> Result<Value, Failure> {
        let bad = |message: &str| Failure::Bad(message.into());
        let directory = keys::directory(&self.base)
            .map_err(Failure::Bad)?
            .ok_or_else(|| bad("API keys are kept in the keyring"))?;
        let (Some(Value::String(name)), Some(key), 2) =
            (body.get("provider"), body.get("key"), body.len())
        else {
            return Err(bad("provider and key required"));
        };
        if self.base["providers"][name.as_str()]["credential_keyring"] != true {
            return Err(bad("unknown provider"));
        }
        let key = match key {
            Value::Null => None,
            Value::String(key) => Some(key.as_str()),
            _ => return Err(bad("invalid credential")),
        };
        keys::write(directory, name, key).map_err(Failure::Bad)?;
        Ok(json!({"provider": name, "has_key": key.is_some()}))
    }

    fn accounts(&self) -> Result<&Arc<chatgpt::Accounts>, Failure> {
        self.accounts.as_ref().ok_or_else(|| {
            Failure::Bad("account sign-in needs the --preferences state folder".into())
        })
    }

    /// The models one provider (default: the selected one) offers, as
    /// `/v1/models` lists them.
    async fn models(&self, config: &Value, name: Option<String>) -> Result<Value, Failure> {
        let name = name
            .or_else(|| config["default_provider"].as_str().map(str::to_owned))
            .unwrap_or_else(|| "local".into());
        let provider = config["providers"]
            .get(&name)
            .ok_or_else(|| Failure::Bad(unknown_provider(Some(&name))))?;
        let read = |(status, body): (u16, Vec<u8>)| {
            if status != 200 {
                return Err(Failure::Unavailable);
            }
            serde_json::from_slice::<Value>(&body).map_err(|_| Failure::Unavailable)
        };
        match provider["kind"].as_str().unwrap_or_default() {
            "chatgpt-login" => self.accounts()?.models(provider).await,
            "local" => {
                let socket = provider["socket"]
                    .as_str()
                    .ok_or_else(|| Failure::Bad("local provider socket required".into()))?;
                let mut stream = step(15, UnixStream::connect(socket)).await?;
                step(
                    15,
                    stream.write_all(
                        b"GET /v1/models HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    ),
                )
                .await?;
                read(upstream::read_response(&mut stream).await?)
            }
            "openai-compatible" => {
                if provider.get("enabled") != Some(&json!(true)) {
                    return Err(Failure::Bad("cloud provider is disabled".into()));
                }
                let endpoint =
                    upstream::Endpoint::parse(provider["base_url"].as_str().unwrap_or_default())
                        .map_err(Failure::Bad)?;
                let mut headers = Vec::new();
                if let Some(key) =
                    provider_credential(config, provider, &name).map_err(Failure::Bad)?
                {
                    headers.push(("Authorization".to_owned(), format!("Bearer {key}")));
                }
                let mut list = read(
                    endpoint
                        .fetch(&endpoint.request("GET", "/models", &headers, None))
                        .await?,
                )?;
                // Some services answer with a plain list, which stays as it is.
                let models = list.get_mut("data").and_then(Value::as_array_mut);
                for model in models
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_object_mut)
                {
                    if !model.contains_key("name")
                        && let Some(name) = model.get("display_name").filter(|n| n.is_string())
                    {
                        model.insert("name".into(), name.clone());
                    }
                }
                Ok(list)
            }
            "enzimos-server" => {
                if provider.get("enabled") != Some(&json!(true)) {
                    return Err(Failure::Bad("server provider is disabled".into()));
                }
                let (ca, identity) = server_files(provider).map_err(Failure::Bad)?;
                let endpoint =
                    upstream::Endpoint::parse(provider["base_url"].as_str().unwrap_or_default())
                        .map_err(Failure::Bad)?
                        .with_device(ca, identity);
                read(
                    endpoint
                        .fetch(&endpoint.request("GET", "/models", &[], None))
                        .await?,
                )
            }
            _ => Err(Failure::Bad("unsupported provider adapter".into())),
        }
    }

    async fn proxy(
        &self,
        target: &Target,
        body: &Value,
        writer: &mut tokio::net::unix::OwnedWriteHalf,
        started: &Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<(), Failure> {
        // Local model loads can take minutes before the first byte; a remote
        // provider that goes silent this long is a dead route.
        let (mut upstream, request, idle): (Box<dyn Stream>, Vec<u8>, u64) = match target {
            Target::ChatGpt { provider } => {
                return self
                    .accounts()?
                    .relay(provider, body, writer, started)
                    .await;
            }
            Target::Local { socket, path } => {
                let stream = connect_local(socket).await?;
                (
                    Box::new(stream),
                    http::post(path, "localhost", &[], body),
                    600,
                )
            }
            Target::Remote {
                host,
                port,
                tls,
                path,
                headers,
                device,
            } => {
                let tcp = step(15, TcpStream::connect((host.as_str(), *port))).await?;
                let stream: Box<dyn Stream> = if *tls {
                    let name = tokio_rustls::rustls::pki_types::ServerName::try_from(host.clone())
                        .map_err(|_| Failure::Unavailable)?;
                    let config = match device {
                        Some((ca, identity)) => server_tls(ca, identity)?,
                        None => tls_config()?,
                    };
                    Box::new(
                        step(
                            15,
                            tokio_rustls::TlsConnector::from(config).connect(name, tcp),
                        )
                        .await?,
                    )
                } else {
                    Box::new(tcp)
                };
                (
                    stream,
                    http::post(path, &http::host_header(host, *port, *tls), headers, body),
                    180,
                )
            }
        };
        step(30, async {
            upstream.write_all(&request).await?;
            upstream.flush().await
        })
        .await?;
        let mut total = 0usize;
        let mut chunk = vec![0u8; 65536];
        loop {
            let n = step(idle, upstream.read(&mut chunk)).await?;
            if n == 0 {
                return Ok(());
            }
            total += n;
            if total > 4 * 1024 * 1024 {
                return Err(Failure::Bad("provider output exceeds bound".into()));
            }
            started.store(true, Ordering::SeqCst);
            writer
                .write_all(&chunk[..n])
                .await
                .map_err(|_| Failure::Closed)?;
        }
    }
}

/// Bind a new socket inside a private owned directory.
#[allow(unsafe_code, reason = "Linux syscall ABI (getuid, umask).")]
pub fn bind(path: &Path) -> Result<UnixListener, String> {
    let parent = path.parent().ok_or("socket directory required")?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode_0700()
        .create(parent)
        .map_err(|_| "socket directory unavailable")?;
    let m = std::fs::symlink_metadata(parent).map_err(|_| "socket directory unavailable")?;
    if path.exists() || !m.is_dir() || m.uid() != unsafe { libc::getuid() } || m.mode() & 0o077 != 0
    {
        return Err("new socket in private owned directory required".into());
    }
    unsafe { libc::umask(0o077) };
    let listener = UnixListener::bind(path).map_err(|_| "socket unavailable")?;
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
        .map_err(|_| "socket unavailable")?;
    Ok(listener)
}

trait Mode0700 {
    fn mode_0700(&mut self) -> &mut Self;
}
impl Mode0700 for std::fs::DirBuilder {
    fn mode_0700(&mut self) -> &mut Self {
        std::os::unix::fs::DirBuilderExt::mode(self, 0o700)
    }
}

pub fn socket_path(value: &str) -> PathBuf {
    PathBuf::from(value)
}

#[cfg(test)]
mod tests;
