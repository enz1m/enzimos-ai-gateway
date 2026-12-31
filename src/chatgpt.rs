// SPDX-License-Identifier: MIT
//! Sign in with ChatGPT and plan inference.
//!
//! Sign-in is the documented public-client flow: dynamic registration on the
//! first sign-in (`dynamic_agent_client`), PKCE, and a loopback callback on
//! 127.0.0.1. Tokens live in the user's keyring and never leave this process.
//! The ID token only names the account. It is accepted when it is signed with
//! one of OpenAI's published keys and its claims match the sign-in.
//!
//! Plan inference is only offered through the Responses API (streamed, not
//! stored). Clients speak Chat Completions to the gateway; requests and the
//! event stream are translated here.
use crate::{
    Failure, http,
    upstream::{self, Endpoint, Response},
};
use serde_json::{Map, Value, json};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const AUTH: &str = "https://auth.openai.com";
const API: &str = "https://api.openai.com/v1";
/// The `resource` every authorization and token request names.
const RESOURCE: &str = "https://api.openai.com/v1";
const SCOPE: &str = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct";
const PLAN_SCOPE: &str = "chatgpt.tokens.use.direct";
const CALLBACK: &str = "/auth/callback";
const PORT: u16 = 1455;
/// OpenAI's published signing keys, below the issuer (`jwks_uri` in its
/// discovery document).
const KEYS: &str = "/.well-known/jwks.json";
/// How long fetched keys are trusted, so a withdrawn key stops working.
const KEYS_FRESH: Duration = Duration::from_secs(3600);
/// How soon a token with an unknown key may cause another fetch.
const KEYS_RETRY: Duration = Duration::from_secs(60);
/// The namespace this gateway's clients' function tools are offered in.
const NAMESPACE: &str = "enzimos";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    use aws_lc_rs::rand::SecureRandom;
    let mut buffer = [0; N];
    aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut buffer)
        .map_err(|_| "no system randomness".to_owned())?;
    Ok(buffer)
}

fn valid_host_id(value: &str) -> bool {
    uuid::Uuid::try_parse(value).is_ok_and(|id| {
        id.get_version() == Some(uuid::Version::Random)
            && id.get_variant() == uuid::Variant::RFC4122
            && id.urn().to_string().eq_ignore_ascii_case(value)
    })
}

fn host_id(saved: Option<&str>, account: Option<&str>) -> Result<String, String> {
    if let Some(id) = saved
        .into_iter()
        .chain(account)
        .find(|id| valid_host_id(id))
    {
        return Ok(id.to_owned());
    }
    Ok(uuid::Builder::from_random_bytes(random_bytes()?)
        .into_uuid()
        .urn()
        .to_string())
}

fn base64url(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for group in data.chunks(3) {
        let n = group
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..=group.len() {
            out.push(char::from(TABLE[(n >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

fn unbase64url(text: &str) -> Option<Vec<u8>> {
    let mut bits = 0u32;
    let mut count = 0;
    let mut out = Vec::new();
    for c in text.trim_end_matches('=').bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        bits = bits << 6 | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count & 0xff) as u8);
        }
    }
    Some(out)
}

/// The issuer's signing keys, kept between sign-ins.
#[derive(Default)]
struct Keys {
    /// The issuer they came from, when, and its key set.
    fetched: Option<(String, Instant, Value)>,
}

impl Keys {
    /// The claims of an ID token signed with one of the issuer's keys. A key
    /// that isn't known yet is looked up again, since keys rotate.
    async fn claims(&mut self, provider: &Provider, token: &str) -> Result<Value, String> {
        const REFUSED: &str = "the sign-in identity is not signed by OpenAI";
        let (signed, signature) = token.rsplit_once('.').ok_or(REFUSED)?;
        let (header, payload) = signed.split_once('.').ok_or(REFUSED)?;
        let part = |text: &str| serde_json::from_slice::<Value>(&unbase64url(text)?).ok();
        let header = part(header).ok_or(REFUSED)?;
        let kid = header["kid"].as_str().ok_or(REFUSED)?;
        // The only algorithm OpenAI signs with; never the token's own choice.
        if header["alg"] != "RS256" {
            return Err(REFUSED.into());
        }
        let signature = unbase64url(signature).ok_or(REFUSED)?;
        let age = self
            .fetched
            .as_ref()
            .filter(|(issuer, ..)| *issuer == provider.issuer)
            .map(|(_, at, _)| at.elapsed());
        let known = self.key(kid).is_some();
        if age.is_none_or(|age| age >= KEYS_FRESH || (!known && age >= KEYS_RETRY)) {
            self.fetched = None;
            let request = provider.auth.request("GET", KEYS, &[], None);
            let set = match provider.auth.fetch(&request).await {
                Ok((200, body)) => serde_json::from_slice(&body).ok(),
                _ => None,
            };
            let set = set.ok_or("OpenAI's signing keys could not be read; try again")?;
            self.fetched = Some((provider.issuer.clone(), Instant::now(), set));
        }
        let (n, e) = self.key(kid).ok_or(REFUSED)?;
        aws_lc_rs::signature::RsaPublicKeyComponents { n: &n, e: &e }
            .verify(
                &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256,
                signed.as_bytes(),
                &signature,
            )
            .map_err(|_| REFUSED)?;
        part(payload).ok_or_else(|| REFUSED.into())
    }

    /// The modulus and exponent of an RSA signing key.
    fn key(&self, kid: &str) -> Option<(Vec<u8>, Vec<u8>)> {
        let (.., set) = self.fetched.as_ref()?;
        let key = set["keys"].as_array()?.iter().find(|key| {
            key["kid"] == kid
                && key["kty"] == "RSA"
                && key.get("use").is_none_or(|u| u == "sig")
                && key.get("alg").is_none_or(|a| a == "RS256")
        })?;
        Some((
            unbase64url(key["n"].as_str()?)?,
            unbase64url(key["e"].as_str()?)?,
        ))
    }
}

/// A `chatgpt-login` provider's endpoints; `auth_url`/`api_url` exist for
/// loopback test servers and default to OpenAI's.
struct Provider {
    auth: Endpoint,
    issuer: String,
    api: Endpoint,
}

impl Provider {
    fn new(config: &Value) -> Result<Self, String> {
        let issuer = config["auth_url"]
            .as_str()
            .unwrap_or(AUTH)
            .trim_end_matches('/')
            .to_owned();
        Ok(Self {
            auth: Endpoint::parse(&issuer)?,
            api: Endpoint::parse(config["api_url"].as_str().unwrap_or(API))?,
            issuer,
        })
    }
}

#[derive(Default)]
struct SignIn {
    pending: Option<(String, tokio::task::JoinHandle<()>)>,
    error: Option<String>,
}

/// The signed-in account and the sign-in in progress.
pub(crate) struct Accounts {
    file: PathBuf,
    /// Serializes refreshes: refresh tokens rotate.
    lock: tokio::sync::Mutex<()>,
    sign_in: tokio::sync::Mutex<SignIn>,
    keys: tokio::sync::Mutex<Keys>,
    // Model requests run without the keyring lock. Reject replies that cross
    // a sign-out or a new login while the upstream request is outstanding.
    generation: AtomicU64,
}

impl Accounts {
    pub(crate) fn new(directory: PathBuf) -> Self {
        Self {
            file: directory.join("chatgpt-account.json"),
            lock: tokio::sync::Mutex::new(()),
            sign_in: tokio::sync::Mutex::default(),
            keys: tokio::sync::Mutex::default(),
            generation: AtomicU64::new(0),
        }
    }

    async fn load(&self, keyring: &crate::keyring::Keyring) -> Result<Value, String> {
        let parse = |raw: &[u8]| {
            serde_json::from_slice::<Value>(raw)
                .ok()
                .filter(Value::is_object)
        };
        let raw = crate::keyring::migrate(
            keyring,
            crate::keyring::ACCOUNT_SCHEMA,
            "chatgpt",
            &self.file,
            65536,
            parse,
        )
        .await?;
        match raw {
            Some(raw) => parse(&raw).ok_or_else(|| "invalid ChatGPT account in the keyring".into()),
            None => Ok(json!({})),
        }
    }

    async fn store(
        &self,
        keyring: &crate::keyring::Keyring,
        account: &Value,
    ) -> Result<(), String> {
        let raw = serde_json::to_vec(account).map_err(|_| "invalid account state")?;
        keyring
            .write(crate::keyring::ACCOUNT_SCHEMA, "chatgpt", &raw)
            .await
    }

    pub(crate) async fn status(&self) -> Value {
        let sign_in = self.sign_in.lock().await;
        let _guard = self.lock.lock().await;
        let result = crate::keyring::bounded(async {
            let keyring = crate::keyring::Keyring::open().await?;
            self.load(&keyring).await
        })
        .await;
        let (account, keyring_error) = match result {
            Ok(account) => (account, None),
            Err(error) => (Value::Null, Some(error)),
        };
        json!({
            "signed_in": account["refresh_token"].is_string(),
            "account_known": keyring_error.is_none(),
            "catalogue_id": account["catalogue_id"],
            "email": account["email"],
            "waiting": sign_in.pending.is_some(),
            "authorize_url": sign_in.pending.as_ref().map(|(url, _)| url),
            "error": keyring_error.as_ref().or(sign_in.error.as_ref()),
        })
    }

    /// Start a sign-in: listen on the loopback callback and return the page
    /// the user opens. The flow finishes in the background.
    pub(crate) async fn begin(self: &Arc<Self>, config: &Value) -> Result<Value, String> {
        let provider = Provider::new(config)?;
        let mut sign_in = self.sign_in.lock().await;
        if let Some((_, task)) = sign_in.pending.take() {
            // Wait for the old listener and verifier to drop before reusing the port.
            task.abort();
            let _ = task.await;
        }
        sign_in.error = None;
        let (listener, url, flow) = {
            let (account, host_id) = {
                let _guard = self.lock.lock().await;
                crate::keyring::bounded(async {
                    let keyring = crate::keyring::Keyring::open().await?;
                    let account = self.load(&keyring).await?;
                    // The installation ID must outlive cancelled attempts and account removal.
                    const HOST_SCHEMA: &str = "dev.enzim.AIProvider.Host";
                    let raw = keyring.read(HOST_SCHEMA, "chatgpt").await?;
                    let saved = raw.as_deref().and_then(|b| std::str::from_utf8(b).ok());
                    let id = host_id(saved, account["host_id"].as_str())?;
                    if saved != Some(&id) {
                        keyring.write(HOST_SCHEMA, "chatgpt", id.as_bytes()).await?;
                    }
                    Ok((account, id))
                })
                .await?
            };
            // Only the port of the registered callback may change later.
            let listener = match TcpListener::bind(("127.0.0.1", PORT)).await {
                Ok(listener) => listener,
                Err(_) => TcpListener::bind(("127.0.0.1", 0))
                    .await
                    .map_err(|_| "no loopback port for the sign-in".to_owned())?,
            };
            let port = listener
                .local_addr()
                .map_err(|_| "no loopback port".to_owned())?
                .port();
            let redirect = format!("http://127.0.0.1:{port}{CALLBACK}");
            let verifier = base64url(&random_bytes::<32>()?);
            let challenge = base64url(
                aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes()).as_ref(),
            );
            let state = base64url(&random_bytes::<16>()?);
            let nonce = base64url(&random_bytes::<16>()?);
            let registered = account["client_id"].as_str().map(str::to_owned);
            // The browser link can be copied. Keep identity hints and credentials out of it.
            let mut pairs = vec![
                (
                    "client_id",
                    registered
                        .clone()
                        .unwrap_or_else(|| "dynamic_agent_client".into()),
                ),
                ("ext_agent_host_id", host_id.clone()),
                ("response_type", "code".into()),
                ("redirect_uri", redirect.clone()),
                ("scope", SCOPE.into()),
                ("resource", RESOURCE.into()),
                ("state", state.clone()),
                ("nonce", nonce.clone()),
                ("code_challenge_method", "S256".into()),
                ("code_challenge", challenge),
            ];
            if registered.is_none() {
                pairs.push(("agent_name_hint", "enzimOS".into()));
            }
            let borrowed = pairs
                .iter()
                .map(|(k, v)| (*k, v.as_str()))
                .collect::<Vec<_>>();
            let url = format!(
                "{}/api/accounts/authorize?{}",
                provider.issuer,
                upstream::form(&borrowed)
            );
            (
                listener,
                url,
                Flow {
                    provider,
                    redirect,
                    verifier,
                    state,
                    nonce,
                    registered,
                    host_id,
                },
            )
        };
        let accounts = Arc::clone(self);
        let task = tokio::spawn(async move {
            let result = match tokio::time::timeout(
                Duration::from_secs(600),
                callback(&listener, &flow.state),
            )
            .await
            {
                Ok(Ok((code, client_id))) => accounts.exchange(&flow, &code, client_id).await,
                Ok(Err(error)) => Err(error),
                Err(_) => Err("the sign-in was not finished in time".into()),
            };
            let mut sign_in = accounts.sign_in.lock().await;
            sign_in.pending = None;
            sign_in.error = result.err();
        });
        sign_in.pending = Some((url.clone(), task));
        Ok(json!({"authorize_url": url}))
    }

    async fn exchange(
        &self,
        flow: &Flow,
        code: &str,
        client_id: Option<String>,
    ) -> Result<(), String> {
        let client_id = client_id
            .or_else(|| flow.registered.clone())
            .ok_or("the sign-in returned no client registration")?;
        let tokens = token_request(
            &flow.provider,
            &[
                ("grant_type", "authorization_code"),
                ("client_id", &client_id),
                ("code", code),
                ("code_verifier", &flow.verifier),
                ("redirect_uri", &flow.redirect),
                ("resource", RESOURCE),
            ],
        )
        .await?;
        let id = {
            let token = tokens["id_token"]
                .as_str()
                .ok_or("the sign-in returned no identity")?;
            let mut keys = self.keys.lock().await;
            keys.claims(&flow.provider, token).await?
        };
        let audience = match &id["aud"] {
            Value::Array(list) => list.contains(&json!(client_id)),
            other => other == &json!(client_id),
        };
        if id["iss"].as_str().map(|i| i.trim_end_matches('/'))
            != Some(flow.provider.issuer.as_str())
            || !audience
            || id["exp"].as_u64().is_none_or(|exp| exp <= now())
            || id["nonce"].as_str() != Some(flow.nonce.as_str())
        {
            return Err("the sign-in identity did not match this request".into());
        }
        let _guard = self.lock.lock().await;
        let mut account = json!({
            "host_id": flow.host_id,
            "catalogue_id": host_id(None, None)?,
            "client_id": client_id,
            "email": id["email"],
            "id_token": tokens["id_token"],
        });
        keep(&mut account, &tokens)?;
        crate::keyring::bounded(async {
            let keyring = crate::keyring::Keyring::open().await?;
            self.store(&keyring, &account).await
        })
        .await?;
        self.generation.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// A current access token, refreshed when it is about to expire.
    async fn access_token(&self, config: &Value) -> Result<String, Failure> {
        let _guard = self.lock.lock().await;
        let (keyring, mut account) = crate::keyring::bounded(async {
            let keyring = crate::keyring::Keyring::open().await?;
            let account = self.load(&keyring).await?;
            Ok((keyring, account))
        })
        .await
        .map_err(Failure::Bad)?;
        let signed_out = || Failure::Bad("sign in to ChatGPT in Settings first".into());
        let refresh = account["refresh_token"]
            .as_str()
            .ok_or_else(signed_out)?
            .to_owned();
        if account["expires_at"]
            .as_u64()
            .is_some_and(|at| at > now() + 120)
        {
            return account["access_token"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(signed_out);
        }
        let provider = Provider::new(config).map_err(Failure::Bad)?;
        let client_id = account["client_id"].as_str().unwrap_or_default().to_owned();
        let tokens = token_request(
            &provider,
            &[
                ("grant_type", "refresh_token"),
                ("client_id", &client_id),
                ("refresh_token", &refresh),
                ("resource", RESOURCE),
            ],
        )
        .await;
        let tokens = match tokens {
            Ok(tokens) => tokens,
            Err(error) if error == "invalid_grant" => {
                let _ = crate::keyring::bounded(
                    keyring.delete(crate::keyring::ACCOUNT_SCHEMA, "chatgpt"),
                )
                .await;
                self.generation.fetch_add(1, Ordering::Release);
                return Err(Failure::Bad(
                    "the ChatGPT sign-in has expired; sign in again in Settings".into(),
                ));
            }
            Err(_) => return Err(Failure::Unavailable),
        };
        keep(&mut account, &tokens).map_err(Failure::Bad)?;
        crate::keyring::bounded(self.store(&keyring, &account))
            .await
            .map_err(Failure::Bad)?;
        account["access_token"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(signed_out)
    }

    /// Revokes the refresh token and removes the account from the keyring.
    pub(crate) async fn sign_out(&self, config: &Value) -> Result<Value, String> {
        let provider = Provider::new(config)?;
        let _guard = self.lock.lock().await;
        let (keyring, account) = crate::keyring::bounded(async {
            let keyring = crate::keyring::Keyring::open().await?;
            let account = self.load(&keyring).await?;
            Ok((keyring, account))
        })
        .await?;
        let mut revoked = false;
        if let (Some(token), Some(client_id)) = (
            account["refresh_token"].as_str(),
            account["client_id"].as_str(),
        ) {
            revoked = revoke(&provider, token, client_id).await.is_ok();
        }
        crate::keyring::bounded(keyring.delete(crate::keyring::ACCOUNT_SCHEMA, "chatgpt")).await?;
        self.generation.fetch_add(1, Ordering::Release);
        Ok(json!({"signed_in": false, "revoked": revoked}))
    }

    /// The models the plan offers (`visibility: list`), as `/v1/models` lists them.
    pub(crate) async fn models(&self, config: &Value) -> Result<Value, Failure> {
        let generation = self.generation.load(Ordering::Acquire);
        let token = self.access_token(config).await?;
        let provider = Provider::new(config).map_err(Failure::Bad)?;
        let request = provider.api.request(
            "GET",
            "/models",
            &[("Authorization".into(), format!("Bearer {token}"))],
            None,
        );
        let (status, body) = provider.api.fetch(&request).await?;
        if status != 200 {
            return Err(Failure::Unavailable);
        }
        if generation != self.generation.load(Ordering::Acquire) {
            return Err(Failure::Unavailable);
        }
        let listed: Value = serde_json::from_slice(&body).map_err(|_| Failure::Unavailable)?;
        let models = listed["models"]
            .as_array()
            .or_else(|| listed["data"].as_array())
            .ok_or(Failure::Unavailable)?
            .iter()
            .filter(|m| m.get("visibility").is_none_or(|v| v == "list"))
            .filter_map(plan_model)
            .collect::<Vec<_>>();
        Ok(json!({"object": "list", "data": models}))
    }

    /// Answer one Chat Completions request through the plan's Responses API,
    /// streaming `chat.completion.chunk` events to `writer`.
    pub(crate) async fn relay(
        &self,
        config: &Value,
        body: &Value,
        writer: &mut tokio::net::unix::OwnedWriteHalf,
        started: &Arc<AtomicBool>,
    ) -> Result<(), Failure> {
        let request = responses_body(body).map_err(Failure::Bad)?;
        let token = self.access_token(config).await?;
        let provider = Provider::new(config).map_err(Failure::Bad)?;
        let raw = serde_json::to_vec(&request).map_err(|_| Failure::Unavailable)?;
        let message = provider.api.request(
            "POST",
            "/responses",
            &[
                ("Authorization".into(), format!("Bearer {token}")),
                ("Accept".into(), "text/event-stream".into()),
            ],
            Some(("application/json", &raw)),
        );
        let mut upstream = provider.api.connect().await?;
        crate::step(30, async {
            upstream.write_all(&message).await?;
            upstream.flush().await
        })
        .await?;
        let mut response = Response::default();
        let mut translator = Translator::default();
        let mut chunk = vec![0u8; 65536];
        let mut total = 0usize;
        loop {
            let n = crate::step(180, upstream.read(&mut chunk)).await?;
            let mut decoded = Vec::new();
            if n > 0 {
                total += n;
                if total > 8 * 1024 * 1024 {
                    return Err(Failure::Bad("provider output exceeds bound".into()));
                }
                response
                    .push(&chunk[..n], &mut decoded)
                    .map_err(Failure::Bad)?;
            }
            match response.status {
                None if n == 0 => return Err(Failure::Unavailable),
                None => continue,
                Some(200) => {}
                Some(status) => {
                    return Err(match status {
                        401 | 403 => Failure::Bad(
                            "ChatGPT refused the sign-in; sign in again in Settings".into(),
                        ),
                        429 => Failure::Bad("the ChatGPT plan's usage limit is reached".into()),
                        _ => Failure::Unavailable,
                    });
                }
            }
            if !started.swap(true, Ordering::SeqCst) {
                writer
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n")
                    .await
                    .map_err(|_| Failure::Closed)?;
            }
            let out = translator.feed(&decoded).map_err(Failure::Bad)?;
            if !out.is_empty() {
                writer.write_all(&out).await.map_err(|_| Failure::Closed)?;
            }
            if translator.done || n == 0 || response.finished() {
                // A missing `[DONE]` tells the client the provider stream ended early.
                return if translator.done {
                    Ok(())
                } else {
                    Err(Failure::Unavailable)
                };
            }
        }
    }
}

struct Flow {
    provider: Provider,
    redirect: String,
    verifier: String,
    state: String,
    nonce: String,
    registered: Option<String>,
    host_id: String,
}

fn keep(account: &mut Value, tokens: &Value) -> Result<(), String> {
    let access = tokens["access_token"]
        .as_str()
        .ok_or("the sign-in returned no access")?;
    let scope = tokens["scope"]
        .as_str()
        .or_else(|| tokens["scopes"].as_str());
    if scope.is_some_and(|s| !s.split(' ').any(|s| s == PLAN_SCOPE)) {
        return Err("this account did not allow ChatGPT plan use".into());
    }
    account["access_token"] = json!(access);
    account["expires_at"] = json!(now() + tokens["expires_in"].as_u64().unwrap_or(3600));
    if let Some(refresh) = tokens["refresh_token"].as_str() {
        account["refresh_token"] = json!(refresh);
    }
    if !account["refresh_token"].is_string() {
        return Err("the sign-in returned no lasting access".into());
    }
    Ok(())
}

/// POST a token request; an OAuth error comes back as its `error` code.
async fn token_request(provider: &Provider, pairs: &[(&str, &str)]) -> Result<Value, String> {
    let form = upstream::form(pairs);
    let request = provider.auth.request(
        "POST",
        "/api/accounts/oauth/token",
        &[("Accept".into(), "application/json".into())],
        Some(("application/x-www-form-urlencoded", form.as_bytes())),
    );
    let (status, body) = provider
        .auth
        .fetch(&request)
        .await
        .map_err(|_| "the sign-in service is unreachable".to_owned())?;
    let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    if status != 200 {
        return Err(value["error"]
            .as_str()
            .unwrap_or("the sign-in service refused")
            .to_owned());
    }
    Ok(value)
}

async fn revoke(provider: &Provider, token: &str, client_id: &str) -> Result<(), String> {
    let request = provider
        .auth
        .request("GET", "/.well-known/openid-configuration", &[], None);
    let (_, body) = provider
        .auth
        .fetch(&request)
        .await
        .map_err(|_| "unreachable".to_owned())?;
    let discovery: Value = serde_json::from_slice(&body).map_err(|_| "no discovery".to_owned())?;
    let url = discovery["revocation_endpoint"]
        .as_str()
        .ok_or("no revocation endpoint")?;
    let endpoint = Endpoint::parse(url)?;
    if endpoint.host != provider.auth.host {
        return Err("revocation endpoint on another host".into());
    }
    let form = upstream::form(&[
        ("token", token),
        ("token_type_hint", "refresh_token"),
        ("client_id", client_id),
    ]);
    let request = endpoint.request(
        "POST",
        "",
        &[],
        Some(("application/x-www-form-urlencoded", form.as_bytes())),
    );
    match endpoint.fetch(&request).await {
        Ok((200, _)) => Ok(()),
        _ => Err("not revoked".into()),
    }
}

/// Wait for the browser's return to the loopback callback; answers every
/// request with a small page and returns the code and issued client id.
async fn callback(listener: &TcpListener, state: &str) -> Result<(String, Option<String>), String> {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            continue;
        };
        let Ok(request) = http::read_head(&mut stream).await else {
            continue;
        };
        let (path, query) = request
            .path
            .split_once('?')
            .unwrap_or((request.path.as_str(), ""));
        if request.method != "GET" || path != CALLBACK {
            let _ = page(&mut stream, 404, "Not found.").await;
            continue;
        }
        let pairs = upstream::query(query);
        if pairs.get("state").map(String::as_str) != Some(state) {
            let _ = page(
                &mut stream,
                400,
                "This sign-in link is out of date. Start the sign-in again in Settings.",
            )
            .await;
            continue;
        }
        if let Some(error) = pairs.get("error") {
            let _ = page(
                &mut stream,
                200,
                "The sign-in was cancelled. You can close this window.",
            )
            .await;
            return Err(if error == "access_denied" {
                "the sign-in was declined".into()
            } else {
                format!("the sign-in failed ({error})")
            });
        }
        let code = pairs
            .get("code")
            .cloned()
            .ok_or("the sign-in returned no code")?;
        let _ = page(
            &mut stream,
            200,
            "Signed in to ChatGPT. You can close this window and return to enzimOS.",
        )
        .await;
        return Ok((code, pairs.get("client_id").cloned()));
    }
}

async fn page(stream: &mut tokio::net::TcpStream, status: u16, text: &str) -> std::io::Result<()> {
    let body = format!(
        "<!doctype html><meta charset=utf-8><title>enzimOS</title><body style=\"font:16px system-ui;margin:3em\"><p>{text}</p>"
    );
    let head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.shutdown().await
}

fn plan_model(model: &Value) -> Option<Value> {
    let id = model["slug"].as_str().or_else(|| model["id"].as_str())?;
    let mut entry = json!({"id":id, "object":"model"});
    if let Some(name) = model["display_name"]
        .as_str()
        .or_else(|| model["name"].as_str())
    {
        entry["name"] = json!(name);
    }
    if let Some(levels) = model["supported_reasoning_levels"].as_array() {
        let levels: Vec<_> = levels
            .iter()
            .filter_map(|v| v["effort"].as_str().or_else(|| v.as_str()))
            .collect();
        if let Some(default) = model["default_reasoning_level"]
            .as_str()
            .filter(|v| levels.contains(v))
        {
            entry["default_reasoning_level"] = json!(default);
        }
        entry["supported_reasoning_levels"] = json!(levels);
    }
    Some(entry)
}

/// A Chat Completions request as a plan Responses request: system messages
/// become `instructions`, tools one namespace, and the request is streamed
/// and not stored, as plan use requires.
pub(crate) fn responses_body(chat: &Value) -> Result<Value, String> {
    let model = chat["model"]
        .as_str()
        .filter(|m| !m.is_empty())
        .ok_or("model required")?;
    let tools = chat["tools"].as_array().cloned().unwrap_or_default();
    let mut instructions = Vec::new();
    let mut input = Vec::new();
    let text = |content: &Value| match content {
        Value::String(text) => text.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|p| p["text"].as_str())
            .collect::<Vec<_>>()
            .join(""),
        _ => String::new(),
    };
    let user_content = |content: &Value| -> Result<Value, String> {
        let Some(parts) = content.as_array() else {
            return Ok(json!(text(content)));
        };
        let mut translated = Vec::with_capacity(parts.len());
        for part in parts {
            translated.push(match part["type"].as_str() {
                Some("text") => json!({"type": "input_text", "text": part["text"].as_str().ok_or("message text required")?}),
                Some("image_url") => {
                    let url = part["image_url"]["url"]
                        .as_str()
                        .filter(|url| url.starts_with("data:image/jpeg;base64,") || url.starts_with("data:image/png;base64,"))
                        .ok_or("embedded screenshot image required")?;
                    json!({"type": "input_image", "image_url": url, "detail": "auto"})
                }
                _ => return Err("unsupported user content part".into()),
            });
        }
        Ok(json!(translated))
    };
    for message in chat["messages"].as_array().ok_or("messages required")? {
        match message["role"].as_str().unwrap_or_default() {
            "system" | "developer" => instructions.push(text(&message["content"])),
            "user" => input.push(json!({"role": "user", "content": user_content(&message["content"])?})),
            "assistant" => {
                let said = text(&message["content"]);
                if !said.is_empty() {
                    input.push(json!({"role": "assistant", "content": said}));
                }
                for call in message["tool_calls"].as_array().into_iter().flatten() {
                    let mut item = json!({"type": "function_call", "call_id": call["id"], "name": call["function"]["name"], "arguments": call["function"]["arguments"]});
                    if !tools.is_empty() {
                        item["namespace"] = json!(NAMESPACE);
                    }
                    input.push(item);
                }
            }
            "tool" => input.push(json!({"type": "function_call_output", "call_id": message["tool_call_id"], "output": text(&message["content"])})),
            _ => return Err("unsupported message role".into()),
        }
    }
    let mut request = Map::new();
    request.insert("model".into(), json!(model));
    if let Some(effort) = chat.get("reasoning_effort") {
        let value = effort
            .as_str()
            .filter(|v| {
                (1..=32).contains(&v.len())
                    && v.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            })
            .ok_or("invalid reasoning effort")?;
        request.insert("reasoning".into(), json!({"effort": value}));
    }
    if !instructions.is_empty() {
        request.insert("instructions".into(), json!(instructions.join("\n\n")));
    }
    request.insert("input".into(), Value::Array(input));
    if !tools.is_empty() {
        let functions = tools
            .iter()
            .filter(|t| t["type"] == "function")
            .map(|t| {
                let f = &t["function"];
                json!({"type": "function", "name": f["name"], "description": f["description"], "parameters": f["parameters"]})
            })
            .collect::<Vec<_>>();
        request.insert(
            "tools".into(),
            json!([{"type": "namespace", "name": NAMESPACE, "description": "Tools of the enzimOS assistant", "tools": functions}]),
        );
    }
    request.insert("stream".into(), json!(true));
    request.insert("store".into(), json!(false));
    Ok(Value::Object(request))
}

/// Responses stream events as `chat.completion.chunk` events.
#[derive(Default)]
pub(crate) struct Translator {
    line: Vec<u8>,
    calls: usize,
    pub(crate) done: bool,
}

impl Translator {
    pub(crate) fn feed(&mut self, bytes: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        let chunk = |delta: Value, out: &mut Vec<u8>| {
            let event = json!({"object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta}]});
            out.extend_from_slice(format!("data: {event}\n\n").as_bytes());
        };
        for &byte in bytes {
            if byte != b'\n' {
                if self.line.len() > 4 * 1024 * 1024 {
                    return Err("provider event exceeds bound".into());
                }
                self.line.push(byte);
                continue;
            }
            let line = std::mem::take(&mut self.line);
            let line = String::from_utf8_lossy(&line);
            let Some(data) = line
                .trim_end_matches('\r')
                .strip_prefix("data:")
                .map(str::trim)
            else {
                continue;
            };
            let Ok(event) = serde_json::from_str::<Value>(data) else {
                continue;
            };
            match event["type"].as_str().unwrap_or_default() {
                "response.output_text.delta" => chunk(json!({"content": event["delta"]}), &mut out),
                "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
                    chunk(json!({"reasoning_content": event["delta"]}), &mut out);
                }
                "response.output_item.done" if event["item"]["type"] == "function_call" => {
                    let item = &event["item"];
                    chunk(
                        json!({"tool_calls": [{"index": self.calls, "id": item["call_id"], "type": "function",
                            "function": {"name": item["name"], "arguments": item["arguments"]}}]}),
                        &mut out,
                    );
                    self.calls += 1;
                }
                "response.completed" => {
                    out.extend_from_slice(b"data: [DONE]\n\n");
                    self.done = true;
                    return Ok(out);
                }
                "response.failed" | "response.incomplete" | "error" => {
                    let error = &event["response"]["error"];
                    let code = error["code"]
                        .as_str()
                        .or_else(|| event["code"].as_str())
                        .unwrap_or("response failed");
                    return Err(match code {
                        "subscription_sharing_usage_limit_exceeded" => {
                            "the ChatGPT plan's usage limit is reached".into()
                        }
                        "subscription_sharing_usage_unavailable" => {
                            "ChatGPT plan use is unavailable for this account".into()
                        }
                        code => format!("ChatGPT: {code}"),
                    });
                }
                _ => {}
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
pub(crate) mod tests_support {
    use super::{Keys, Provider};
    use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair};
    use serde_json::{Value, json};

    pub(crate) fn base64url(data: &[u8]) -> String {
        super::base64url(data)
    }

    fn fixture_key() -> RsaKeyPair {
        RsaKeyPair::from_pkcs8(include_bytes!("fixtures/id-token-key.der")).unwrap()
    }

    /// An ID token signed with the fixture key.
    pub(crate) fn jwt(kid: &str, claims: &Value) -> String {
        let key = fixture_key();
        let part = |v: &Value| base64url(v.to_string().as_bytes());
        let signed = format!(
            "{}.{}",
            part(&json!({"alg": "RS256", "kid": kid})),
            part(claims)
        );
        let mut signature = vec![0; key.public_modulus_len()];
        let random = aws_lc_rs::rand::SystemRandom::new();
        key.sign(
            &RSA_PKCS1_SHA256,
            &random,
            signed.as_bytes(),
            &mut signature,
        )
        .unwrap();
        format!("{signed}.{}", base64url(&signature))
    }

    /// The key set that publishes the fixture key as `kid`.
    pub(crate) fn jwks(kid: &str) -> Value {
        let key = fixture_key();
        let public = key.public_key();
        json!({"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
            "n": base64url(public.modulus().big_endian_without_leading_zero()),
            "e": base64url(public.exponent().big_endian_without_leading_zero())}]})
    }

    pub(crate) struct Verifier(Provider, Keys);

    impl Verifier {
        pub(crate) fn new(auth: &str) -> Self {
            let provider = Provider::new(&json!({"auth_url": auth})).unwrap();
            Self(provider, Keys::default())
        }

        pub(crate) async fn claims(&mut self, token: &str) -> Result<Value, String> {
            self.1.claims(&self.0, token).await
        }

        /// Lets the kept keys look this old.
        pub(crate) fn age(&mut self, age: std::time::Duration) {
            let (_, at, _) = self.1.fetched.as_mut().unwrap();
            *at -= age;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_events_become_chat_chunks() {
        let mut translator = Translator::default();
        let events = [
            json!({"type": "response.created"}),
            json!({"type": "response.reasoning_summary_text.delta", "delta": "hm"}),
            json!({"type": "response.output_text.delta", "delta": "Hi"}),
            json!({"type": "response.output_item.done", "item": {"type": "function_call", "call_id": "c9", "name": "files_list", "namespace": "enzimos", "arguments": "{}"}}),
            json!({"type": "response.completed"}),
        ];
        let stream = events
            .iter()
            .map(|e| format!("event: x\ndata: {e}\n\n"))
            .collect::<String>();
        let (first, rest) = stream.as_bytes().split_at(40);
        let mut out = translator.feed(first).unwrap();
        out.extend(translator.feed(rest).unwrap());
        let out = String::from_utf8(out).unwrap();
        let chunks = out
            .split("\n\n")
            .filter(|c| !c.is_empty())
            .map(|c| c.trim_start_matches("data: "))
            .collect::<Vec<_>>();
        assert_eq!(chunks.len(), 4, "{out}");
        let delta = |i: usize| {
            serde_json::from_str::<Value>(chunks[i]).unwrap()["choices"][0]["delta"].clone()
        };
        assert_eq!(delta(0), json!({"reasoning_content": "hm"}));
        assert_eq!(delta(1), json!({"content": "Hi"}));
        assert_eq!(
            delta(2)["tool_calls"][0],
            json!({"index": 0, "id": "c9", "type": "function", "function": {"name": "files_list", "arguments": "{}"}})
        );
        assert_eq!(chunks[3], "[DONE]");
        assert!(translator.done);
        let mut failing = Translator::default();
        let limit = format!(
            "data: {}\n",
            json!({"type": "response.failed", "response": {"error": {"code": "subscription_sharing_usage_limit_exceeded"}}})
        );
        assert!(
            failing
                .feed(limit.as_bytes())
                .unwrap_err()
                .contains("usage limit")
        );
    }
}
