// SPDX-License-Identifier: MIT
use super::*;
use crate::chatgpt::tests_support::{Verifier, base64url, jwks, jwt};
use crate::preferences::tests::private_dir;
use std::os::unix::fs::PermissionsExt;
use tokio::net::TcpListener;

fn config(local: &str, remote: &str) -> Value {
    json!({"default_provider": "local", "providers": {
        "local": {"kind": "local", "socket": local},
        "cloud": {"kind": "openai-compatible", "enabled": true, "base_url": remote, "capabilities": ["chat", "responses"]},
        "off": {"kind": "openai-compatible", "enabled": false, "base_url": "https://example.com/v1"},
        "login": {"kind": "chatgpt-login"}}})
}
fn body(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

fn reply(out: &str) -> Value {
    serde_json::from_str(out.split_once("\r\n\r\n").unwrap().1).unwrap()
}

#[test]
fn speech_stays_local_under_a_cloud_default() {
    let mut c = config("/run/x.sock", "https://api.example.com/v1/");
    c["default_provider"] = json!("cloud");
    assert!(route(&c, &mut body(json!({})), "/v1/models/warmup").is_err());
    assert!(matches!(
        route(&c, &mut body(json!({"provider": "local", "model": "m"})), "/v1/models/warmup"),
        Ok(Target::Local { path, .. }) if path == "/v1/models/warmup"
    ));
    assert_eq!(
        route(&c, &mut body(json!({})), "/v1/audio/transcriptions").unwrap(),
        Target::Local {
            socket: "/run/x.sock".into(),
            path: "/v1/audio/transcriptions".into()
        }
    );
    assert!(matches!(
        route(&c, &mut body(json!({})), "/v1/chat/completions").unwrap(),
        Target::Remote { .. }
    ));
    assert!(
        route(
            &c,
            &mut body(json!({"provider": "cloud"})),
            "/v1/audio/transcriptions"
        )
        .is_err()
    );
}

#[test]
fn refusals_for_http_disabled_login_and_protocols() {
    let c = config("/run/x.sock", "http://api.example.com/v1");
    let refuse =
        |name: &str, path: &str| route(&c, &mut body(json!({"provider": name})), path).unwrap_err();
    assert_eq!(
        refuse("cloud", "/v1/chat/completions"),
        "remote providers require HTTPS"
    );
    assert_eq!(
        refuse("off", "/v1/chat/completions"),
        "cloud provider is disabled"
    );
    assert_eq!(
        refuse("login", "/v1/chat/completions"),
        "cloud provider is disabled"
    );
    assert_eq!(
        refuse("local", "/v1/responses"),
        "local runtime has no Responses adapter"
    );
    assert_eq!(refuse("nobody", "/v1/chat/completions"), "unknown provider");
    assert_eq!(refuse("local", "/v1/other"), "unsupported endpoint");
    let loopback = config("/x", "http://127.0.0.1:9/v1");
    assert!(
        route(
            &loopback,
            &mut body(json!({"provider": "cloud"})),
            "/v1/chat/completions"
        )
        .is_ok()
    );
    for url in [
        "https://example.com/v1\r\nX: injected",
        "https://example.com/a b",
        "https://[::1]junk/v1",
        "https://[invalid]/v1",
        "https://:443/v1",
        "https://bad..host/v1",
    ] {
        assert!(
            route(
                &config("/x", url),
                &mut body(json!({"provider":"cloud"})),
                "/v1/chat/completions"
            )
            .is_err(),
            "{url:?}"
        );
    }
    assert!(
        route(
            &config("/x", "http://[::1]:9/v1"),
            &mut body(json!({"provider":"cloud"})),
            "/v1/chat/completions"
        )
        .is_ok()
    );
    let userinfo = config("/x", "https://user:pw@example.com/v1");
    assert_eq!(
        route(
            &userinfo,
            &mut body(json!({"provider": "cloud"})),
            "/v1/chat/completions"
        )
        .unwrap_err(),
        "invalid provider URL"
    );
}

#[test]
fn credentials_must_be_private_regular_files() {
    let dir = private_dir();
    let path = dir.path().join("token");
    std::fs::write(&path, "sk-test\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(credential(path.to_str().unwrap()).unwrap(), "sk-test");
    let mut c = config("/x", "https://api.example.com/v1");
    c["providers"]["cloud"]["credential_file"] = json!(path.to_str().unwrap());
    let Target::Remote { headers, .. } = route(
        &c,
        &mut body(json!({"provider": "cloud"})),
        "/v1/chat/completions",
    )
    .unwrap() else {
        panic!()
    };
    assert_eq!(
        headers,
        [("Authorization".to_owned(), "Bearer sk-test".to_owned())]
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(credential(path.to_str().unwrap()).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(&path, dir.path().join("link")).unwrap();
    assert!(credential(dir.path().join("link").to_str().unwrap()).is_err());
    std::fs::write(&path, "bad token\n").unwrap();
    assert!(credential(path.to_str().unwrap()).is_err());
}

#[test]
fn keyring_credentials_come_from_the_cache_only() {
    let mut c = config("/x", "https://api.example.com/v1");
    c["providers"]["cloud"]["credential_keyring"] = json!(true);
    c["providers"]["keyed"] = c["providers"]["cloud"].clone();
    let route_to = |c: &Value, name: &str| {
        route(
            c,
            &mut body(json!({"provider": name})),
            "/v1/chat/completions",
        )
    };
    assert_eq!(
        route_to(&c, "cloud").unwrap_err(),
        "API key unavailable: unlock the keyring"
    );
    crate::keyring::insert("keyed", "sk-from-keyring");
    let Target::Remote { headers, .. } = route_to(&c, "keyed").unwrap() else {
        panic!("a cloud provider routes remotely")
    };
    assert_eq!(
        headers,
        [(
            "Authorization".to_owned(),
            "Bearer sk-from-keyring".to_owned()
        )]
    );
    c["providers"]["keyed"]["credential_file"] = json!("/x/token");
    assert_eq!(
        route_to(&c, "keyed").unwrap_err(),
        "invalid credential file"
    );
    c["providers"]["keyed"]["credential_file"] = Value::Null;
    c["providers"]["keyed"]["credential_keyring"] = json!("yes");
    assert_eq!(
        route_to(&c, "keyed").unwrap_err(),
        "invalid keyring credential"
    );
    assert_eq!(crate::keyring::token(b" sk-1\n"), Some("sk-1".to_owned()));
    assert_eq!(crate::keyring::token(b"two words"), None);
    assert_eq!(crate::keyring::token(b""), None);
}

async fn request(socket: &Path, raw: String) -> String {
    let mut stream = UnixStream::connect(socket).await.unwrap();
    stream.write_all(raw.as_bytes()).await.unwrap();
    let mut out = String::new();
    stream.read_to_string(&mut out).await.unwrap();
    out
}
fn post(path: &str, body: &Value) -> String {
    let data = body.to_string();
    format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{data}",
        data.len()
    )
}

async fn start(config: Value, dir: &Path, preferences: bool) -> PathBuf {
    let socket = dir.join("run/gateway.sock");
    let prefs = preferences.then(|| dir.join("state.json"));
    let gateway = Gateway::new(config, prefs.as_deref()).unwrap();
    let listener = bind(&socket).unwrap();
    tokio::spawn(gateway.serve(listener));
    socket
}

#[tokio::test(flavor = "current_thread")]
async fn credential_refresh_does_not_overbook_provider_requests() {
    let dir = private_dir();
    let local = dir.path().join("local.sock");
    let upstream = UnixListener::bind(&local).unwrap();
    let socket = start(
        config(local.to_str().unwrap(), "https://x.example/v1"),
        dir.path(),
        false,
    )
    .await;
    let send = || {
        let socket = socket.clone();
        tokio::spawn(async move {
            request(
                &socket,
                post(
                    "/v1/chat/completions",
                    &json!({"provider": "local", "messages": [], "stream": true}),
                ),
            )
            .await
        })
    };
    let first = send();
    let (mut first_upstream, _) = upstream.accept().await.unwrap();

    let refresh = crate::keyring::hold_refresh().await;
    let mut second = send();
    let mut third = send();
    let (reply, remaining) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::select! {
            out = &mut second => (out.unwrap(), third),
            out = &mut third => (out.unwrap(), second),
        }
    })
    .await
    .expect("one request must be refused while credential refresh is pending");
    assert!(reply.starts_with("HTTP/1.1 429"), "{reply}");
    drop(refresh);

    let (mut remaining_upstream, _) = upstream.accept().await.unwrap();
    for upstream in [&mut first_upstream, &mut remaining_upstream] {
        upstream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: done\n\n")
            .await
            .unwrap();
        upstream.shutdown().await.unwrap();
    }
    assert!(first.await.unwrap().starts_with("HTTP/1.1 200"));
    assert!(remaining.await.unwrap().starts_with("HTTP/1.1 200"));
}

#[tokio::test(flavor = "current_thread")]
async fn failed_local_never_reaches_the_cloud() {
    let dir = private_dir();
    let remote = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = remote.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let _ = remote.accept().await;
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    let socket = start(
        config(
            dir.path().join("missing.sock").to_str().unwrap(),
            &format!("http://127.0.0.1:{port}/v1"),
        ),
        dir.path(),
        false,
    )
    .await;
    let out = request(
        &socket,
        post("/v1/chat/completions", &json!({"messages": []})),
    )
    .await;
    assert!(
        out.starts_with("HTTP/1.1 503") && out.contains("selected provider unavailable"),
        "{out}"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_requests_are_refused() {
    let dir = private_dir();
    let socket = start(config("/x", "https://x.example/v1"), dir.path(), false).await;
    let dup = request(
        &socket,
        "GET /health HTTP/1.1\r\nHost: a\r\nhost: b\r\n\r\n".into(),
    )
    .await;
    assert!(dup.starts_with("HTTP/1.1 400") && dup.contains("duplicate header"));
    let chunked = request(
        &socket,
        "POST /v1/chat/completions HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".into(),
    )
    .await;
    assert!(chunked.starts_with("HTTP/1.1 400"));
    let array = request(&socket, post("/v1/chat/completions", &json!([1]))).await;
    assert!(array.contains("JSON object required"));
}

/// One recorded request to a fake HTTP server: method, path, headers, body.
type Seen = Arc<
    Mutex<
        Vec<(
            String,
            String,
            std::collections::HashMap<String, String>,
            String,
        )>,
    >,
>;

/// A loopback HTTP server answering each request with `answer`'s raw response.
async fn fake_http(
    answer: impl Fn(&str, &str, &str) -> String + Send + Sync + 'static,
) -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let seen: Seen = Arc::default();
    let log = seen.clone();
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let request = http::read_head(&mut s).await.unwrap();
            let length = request
                .headers
                .get("content-length")
                .map_or(0, |l| l.parse::<usize>().unwrap());
            let mut body = request.rest.clone();
            body.resize(length, 0);
            s.read_exact(&mut body[request.rest.len()..]).await.unwrap();
            let body = String::from_utf8(body).unwrap();
            let reply = answer(&request.method, &request.path, &body);
            log.lock()
                .unwrap()
                .push((request.method, request.path, request.headers, body));
            let _ = s.write_all(reply.as_bytes()).await;
        }
    });
    (base, seen)
}

fn json_reply(value: &Value) -> String {
    let data = value.to_string();
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",
        data.len()
    )
}

#[tokio::test(flavor = "current_thread")]
async fn id_tokens_need_a_published_key_and_follow_its_rotation() {
    let published = Arc::new(Mutex::new("one"));
    let current = published.clone();
    let (auth, seen) = fake_http(move |_, _, _| json_reply(&jwks(*current.lock().unwrap()))).await;
    let mut verifier = Verifier::new(&auth);
    let claims = json!({"sub": "ann"});
    let token = jwt("one", &claims);
    assert_eq!(verifier.claims(&token).await.unwrap(), claims);

    let (signed, signature) = token.rsplit_once('.').unwrap();
    let (header, _) = signed.split_once('.').unwrap();
    let other = base64url(json!({"sub": "eve"}).to_string().as_bytes());
    let none = base64url(br#"{"alg":"none","kid":"one"}"#);
    for forged in [
        format!("{header}.{other}.{signature}"),
        format!("{none}.{other}."),
        jwt("two", &claims),
    ] {
        assert!(verifier.claims(&forged).await.is_err(), "{forged}");
    }
    assert_eq!(seen.lock().unwrap().len(), 1, "the keys are kept");

    *published.lock().unwrap() = "two";
    verifier.age(Duration::from_secs(60));
    let rotated = jwt("two", &claims);
    assert_eq!(verifier.claims(&rotated).await.unwrap(), claims);
    assert!(verifier.claims(&token).await.is_err());
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "needs a private session with an unlocked Secret Service"]
async fn chatgpt_sign_in_relay_refresh_and_sign_out() {
    let dir = private_dir();
    let nonce = Arc::new(Mutex::new(String::new()));
    let issued = nonce.clone();
    let (auth, auth_seen) = {
        let base = Arc::new(Mutex::new(String::new()));
        let own = base.clone();
        let (url, seen) = fake_http(move |method, path, body| {
            let base = own.lock().unwrap().clone();
            match (method, path) {
                ("GET", "/.well-known/jwks.json") => json_reply(&jwks("one")),
                ("GET", "/.well-known/openid-configuration") => json_reply(&json!({"revocation_endpoint": format!("{base}/oauth/revoke")})),
                ("POST", "/oauth/revoke") => "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".into(),
                ("POST", "/api/accounts/oauth/token") => {
                    let form = upstream::query(body);
                    let fresh = form["grant_type"] == "refresh_token";
                    let id = jwt("one", &json!({"iss": base, "aud": "oaiapp_1", "exp": 4_000_000_000u64, "nonce": *issued.lock().unwrap(), "email": "ann@example.org"}));
                    json_reply(&json!({"access_token": if fresh { "at2" } else { "at1" }, "refresh_token": if fresh { "rt2" } else { "rt1" },
                        "id_token": id, "expires_in": 3600, "token_type": "Bearer",
                        "scope": "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"}))
                }
                _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".into(),
            }
        })
        .await;
        *base.lock().unwrap() = url.clone();
        (url, seen)
    };
    let (api, api_seen) = fake_http(|_, path, _| {
        if path.ends_with("/models") {
            return json_reply(&json!({"models": [{"slug": "gpt-a", "visibility": "list","supported_reasoning_levels":[{"effort":"low"},{"effort":"high"}],"default_reasoning_level":"low"}, {"slug": "hidden", "visibility": "hide"}]}));
        }
        let events = [json!({"type": "response.output_text.delta", "delta": "Hi"}), json!({"type": "response.completed"})]
            .iter()
            .map(|e| format!("data: {e}\n\n"))
            .collect::<String>();
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{events}\r\n0\r\n\r\n", events.len())
    })
    .await;
    let config = json!({"default_provider": "chatgpt", "providers": {"chatgpt": {"kind": "chatgpt-login", "enabled": true,
        "auth_url": auth, "api_url": format!("{api}/v1")}}});
    let socket = start(config, dir.path(), true).await;

    let login = || {
        post(
            "/v1/accounts/chatgpt/login",
            &json!({"provider": "chatgpt"}),
        )
    };
    let status_request = || "GET /v1/accounts/chatgpt HTTP/1.1\r\n\r\n".into();
    let first = reply(&request(&socket, login()).await);
    let first_url = first["authorize_url"].as_str().unwrap();
    let old = upstream::query(first_url.split_once('?').unwrap().1);
    let old_address = old["redirect_uri"]
        .strip_prefix("http://")
        .unwrap()
        .split_once('/')
        .unwrap()
        .0;
    let mut abandoned = tokio::net::TcpStream::connect(old_address).await.unwrap();
    let begun = reply(&request(&socket, login()).await);
    let url = begun["authorize_url"].as_str().unwrap();
    assert!(
        url.starts_with(&format!("{auth}/api/accounts/authorize?")),
        "{url}"
    );
    let pairs = upstream::query(url.split_once('?').unwrap().1);
    let pending = reply(&request(&socket, status_request()).await);
    assert_eq!(pending["waiting"], true);
    assert_eq!(pending["authorize_url"], url);
    for key in ["state", "nonce", "code_challenge"] {
        assert_ne!(old[key], pairs[key]);
    }
    let closed = tokio::time::timeout(Duration::from_secs(2), abandoned.read_u8())
        .await
        .unwrap();
    assert!(
        closed.is_err(),
        "previous callback connection remained open"
    );
    assert_eq!(pairs["client_id"], "dynamic_agent_client");
    assert!(pairs["ext_agent_host_id"].starts_with("urn:uuid:"), "{url}");
    assert_eq!(pairs["agent_name_hint"], "enzimOS");
    assert_eq!(pairs["resource"], "https://api.openai.com/v1");
    assert!(pairs["scope"].contains("chatgpt.tokens.use.direct"));
    *nonce.lock().unwrap() = pairs["nonce"].clone();
    let callback = pairs["redirect_uri"]
        .strip_prefix("http://")
        .unwrap()
        .split_once('/')
        .unwrap();
    let mut stale = tokio::net::TcpStream::connect(callback.0).await.unwrap();
    let expired = format!(
        "GET /{}?code=old&state={} HTTP/1.1\r\nHost: x\r\n\r\n",
        callback.1, old["state"]
    );
    stale.write_all(expired.as_bytes()).await.unwrap();
    let mut rejected = String::new();
    stale.read_to_string(&mut rejected).await.unwrap();
    assert!(rejected.starts_with("HTTP/1.1 400"), "{rejected}");
    assert_eq!(
        reply(&request(&socket, status_request()).await)["authorize_url"],
        url
    );
    let mut browser = tokio::net::TcpStream::connect(callback.0).await.unwrap();
    let back = format!(
        "GET /{}?code=c0de&state={}&client_id=oaiapp_1 HTTP/1.1\r\nHost: x\r\n\r\n",
        callback.1, pairs["state"]
    );
    browser.write_all(back.as_bytes()).await.unwrap();
    let mut page = String::new();
    browser.read_to_string(&mut page).await.unwrap();
    assert!(page.contains("Signed in"), "{page}");
    let mut status = Value::Null;
    for _ in 0..100 {
        status = reply(&request(&socket, status_request()).await);
        if status["signed_in"] == true {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        (&status["signed_in"], &status["email"]),
        (&json!(true), &json!("ann@example.org")),
        "{status}"
    );
    assert_eq!(status["account_known"], true);
    let catalogue_id = status["catalogue_id"].as_str().unwrap().to_owned();
    assert!(catalogue_id.starts_with("urn:uuid:"));
    assert_eq!(status["waiting"], false);
    assert!(status["authorize_url"].is_null());
    let exchange = auth_seen
        .lock()
        .unwrap()
        .iter()
        .find(|r| r.1 == "/api/accounts/oauth/token")
        .unwrap()
        .3
        .clone();
    let form = upstream::query(&exchange);
    let challenge = base64url(
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, form["code_verifier"].as_bytes())
            .as_ref(),
    );
    assert_eq!(
        (form["client_id"].as_str(), form["code"].as_str(), challenge),
        ("oaiapp_1", "c0de", pairs["code_challenge"].clone())
    );
    let account = dir.path().join("chatgpt-account.json");
    assert!(!account.exists());
    let keyring = keyring::Keyring::open().await.unwrap();
    let load = |raw: Vec<u8>| serde_json::from_slice::<Value>(&raw).unwrap();
    let account_secret = || keyring.read(keyring::ACCOUNT_SCHEMA, "chatgpt");
    assert_eq!(
        load(account_secret().await.unwrap().unwrap())["refresh_token"],
        "rt1"
    );

    let chat = json!({"provider": "chatgpt", "model": "gpt-a", "reasoning_effort":"high", "stream": true, "messages": [{"role": "user", "content": "hi"}]});
    let out = request(&socket, post("/v1/chat/completions", &chat)).await;
    assert!(
        out.contains("\"content\":\"Hi\"") && out.ends_with("data: [DONE]\n\n"),
        "{out}"
    );
    let sent = api_seen.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        (sent.1.as_str(), sent.2["authorization"].as_str()),
        ("/v1/responses", "Bearer at1")
    );
    let body = serde_json::from_str::<Value>(&sent.3).unwrap();
    assert_eq!(body["store"], false);
    assert_eq!(body["reasoning"], json!({"effort":"high"}));

    let mut saved = load(account_secret().await.unwrap().unwrap());
    saved["expires_at"] = json!(0);
    keyring
        .write(
            keyring::ACCOUNT_SCHEMA,
            "chatgpt",
            &serde_json::to_vec(&saved).unwrap(),
        )
        .await
        .unwrap();
    let models = reply(&request(&socket, "GET /v1/models HTTP/1.1\r\n\r\n".into()).await);
    assert_eq!(
        models["data"],
        json!([{"id":"gpt-a","object":"model","supported_reasoning_levels":["low","high"],"default_reasoning_level":"low"}])
    );
    assert_eq!(
        api_seen.lock().unwrap().last().unwrap().2["authorization"],
        "Bearer at2"
    );
    let saved = load(account_secret().await.unwrap().unwrap());
    assert_eq!(saved["refresh_token"], "rt2");
    assert!(!account.exists());

    assert!(saved["id_token"].is_string());
    let reauth = reply(&request(&socket, login()).await);
    let status = reply(&request(&socket, status_request()).await);
    assert_eq!(status["authorize_url"], reauth["authorize_url"]);
    for response in [&reauth, &status] {
        let url = response["authorize_url"].as_str().unwrap();
        let query = upstream::query(url.split_once('?').unwrap().1);
        assert_eq!(query["client_id"], "oaiapp_1");
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(query["code_challenge"].len(), 43);
        assert_ne!(query["code_challenge"], pairs["code_challenge"]);
        for key in [
            "id_token_hint",
            "login_hint",
            "id_token",
            "access_token",
            "refresh_token",
            "code_verifier",
        ] {
            assert!(!query.contains_key(key), "unexpected {key} in browser link");
        }
        for key in ["id_token", "access_token", "refresh_token", "email"] {
            assert!(
                !query.values().any(|value| saved[key] == *value),
                "leaked {key}"
            );
        }
    }

    let out = reply(
        &request(
            &socket,
            post(
                "/v1/accounts/chatgpt/logout",
                &json!({"provider": "chatgpt"}),
            ),
        )
        .await,
    );
    assert_eq!(out, json!({"signed_in": false, "revoked": true}));
    let signed_out = reply(&request(&socket, status_request()).await);
    assert_eq!(signed_out["account_known"], true);
    assert_eq!(signed_out["signed_in"], false);
    assert!(signed_out["catalogue_id"].is_null());
    assert!(account_secret().await.unwrap().is_none());
    let revoked = auth_seen
        .lock()
        .unwrap()
        .iter()
        .find(|r| r.1 == "/oauth/revoke")
        .unwrap()
        .3
        .clone();
    assert_eq!(upstream::query(&revoked)["token"], "rt2");
    let out = request(&socket, post("/v1/chat/completions", &chat)).await;
    assert!(out.contains("sign in to ChatGPT"), "{out}");

    let again = reply(&request(&socket, login()).await);
    let url = again["authorize_url"].as_str().unwrap();
    let next = upstream::query(url.split_once('?').unwrap().1);
    assert_eq!(next["ext_agent_host_id"], pairs["ext_agent_host_id"]);
    assert_ne!(next["state"], pairs["state"]);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "needs a private session with an unlocked Secret Service"]
async fn legacy_credentials_migrate_to_keyring_once() {
    let dir = private_dir();
    let provider = "migrated-fixture";
    let key_path = dir.path().join("legacy.key");
    let account_path = dir.path().join("chatgpt-account.json");
    let account = json!({"refresh_token": "fixture-refresh", "email": "fixture@example.org"});
    for (path, contents) in [
        (&key_path, "sk-fixture-migrated".to_owned()),
        (&account_path, account.to_string()),
    ] {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        std::io::Write::write_all(&mut file, contents.as_bytes()).unwrap();
    }
    let ring = keyring::Keyring::open().await.unwrap();
    let mut config = config("/x", "https://x.example/v1");
    config["providers"][provider] = json!({
        "kind": "openai-compatible", "enabled": true, "base_url": "https://x.example/v1",
        "credential_file": key_path,
    });
    let socket = start(config.clone(), dir.path(), true).await;
    let status = reply(&request(&socket, "GET /v1/accounts/chatgpt HTTP/1.1\r\n\r\n".into()).await);
    assert_eq!(status["signed_in"], true);
    assert_eq!(status["email"], "fixture@example.org");
    assert!(!account_path.exists());
    assert_eq!(
        serde_json::from_slice::<Value>(
            &ring
                .read(keyring::ACCOUNT_SCHEMA, "chatgpt")
                .await
                .unwrap()
                .unwrap()
        )
        .unwrap(),
        account,
    );

    keyring::ensure(&config).await;
    assert!(!key_path.exists());
    assert_eq!(
        ring.read(keyring::SCHEMA, provider).await.unwrap().unwrap(),
        b"sk-fixture-migrated"
    );
    let mut body = body(json!({"model": "m", "messages": []}));
    body.insert("provider".into(), json!(provider));
    let target = route(&config, &mut body, "/v1/chat/completions").unwrap();
    let Target::Remote { headers, .. } = target else {
        panic!("expected a cloud route")
    };
    assert_eq!(
        headers,
        [(
            "Authorization".to_owned(),
            "Bearer sk-fixture-migrated".to_owned()
        )]
    );
    ring.delete(keyring::SCHEMA, provider).await.unwrap();
    ring.delete(keyring::ACCOUNT_SCHEMA, "chatgpt")
        .await
        .unwrap();
}

#[test]
fn legacy_credential_unlink_checks_identity() {
    let dir = private_dir();
    let path = dir.path().join("credential");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    std::io::Write::write_all(&mut &file, b"sk-old").unwrap();
    let (read, _) = legacy_credential(&path, 16).unwrap().unwrap();
    std::fs::write(&path, "edited").unwrap();
    assert!(unlink_credential(&path, &read).is_err());
    let (read, _) = legacy_credential(&path, 16).unwrap().unwrap();
    std::fs::rename(&path, dir.path().join("original")).unwrap();
    std::fs::write(&path, "replacement").unwrap();
    assert!(unlink_credential(&path, &read).is_err());
    assert_eq!(std::fs::read_to_string(path).unwrap(), "replacement");
}

#[tokio::test(flavor = "current_thread")]
async fn a_crashed_request_frees_its_place() {
    let dir = private_dir();
    let gateway = Gateway::new(config("/x", "https://x.example/v1"), None).unwrap();
    let socket = dir.path().join("run/gateway.sock");
    tokio::spawn(gateway.clone().serve(bind(&socket).unwrap()));
    let health = || request(&socket, "GET /health HTTP/1.1\r\n\r\n".into());
    let shared = gateway.clone();
    let poisoned = std::thread::spawn(move || {
        let _config = shared.config.lock().unwrap();
        panic!("on purpose");
    });
    assert!(poisoned.join().is_err());
    for _ in 0..20 {
        assert_eq!(health().await, "");
    }
    gateway.config.clear_poison();
    assert!(health().await.starts_with("HTTP/1.1 200"));
}

#[tokio::test(flavor = "current_thread")]
async fn providers_and_models_have_readable_names() {
    let dir = private_dir();
    let (base, _) = fake_http(|_, path, _| {
        if path.starts_with("/list/") {
            return json_reply(&json!([{"id": "bare"}, "text"]));
        }
        json_reply(
            &json!({"data": [{"id": "fixture-1", "display_name": "Fixture 1"}, {"id": "plain"}]}),
        )
    })
    .await;
    let mut c = config("/x", &format!("{base}/v1"));
    c["providers"]["mine"] = json!({"kind": "openai-compatible", "enabled": true, "base_url": "https://api.anthropic.com/v1"});
    c["providers"]["list"] =
        json!({"kind": "openai-compatible", "enabled": true, "base_url": format!("{base}/list")});
    let socket = start(c, dir.path(), false).await;
    let get = |path: &str| request(&socket, format!("GET {path} HTTP/1.1\r\n\r\n"));
    let models = reply(&get("/v1/models?provider=cloud").await);
    assert_eq!(models["data"][0]["name"], "Fixture 1");
    assert_eq!(models["data"][1], json!({"id": "plain"}));
    let list = reply(&get("/v1/models?provider=list").await);
    assert_eq!(list, json!([{"id": "bare"}, "text"]));
    let providers = reply(&get("/v1/providers").await);
    let name = |id: &str| {
        let all = providers["providers"].as_array().unwrap();
        all.iter().find(|p| p["id"] == id).unwrap()["name"].clone()
    };
    assert_eq!(
        (name("mine"), name("login"), name("cloud")),
        (json!("Anthropic"), json!("ChatGPT"), json!("cloud"))
    );
}

#[tokio::test(flavor = "current_thread")]
async fn stored_keys_reach_only_their_provider() {
    let dir = private_dir();
    let (base, seen) = fake_http(|_, _, _| json_reply(&json!({"data": []}))).await;
    let mut c = config("/x", &format!("{base}/v1"));
    let folder = dir.path().join("keys");
    std::fs::create_dir(&folder).unwrap();
    c["credential_directory"] = json!(folder);
    c["providers"]["cloud"]["credential_keyring"] = json!(true);
    let gateway = Gateway::new(c, None).unwrap();
    let socket = dir.path().join("run/gateway.sock");
    let control = dir.path().join("run/control.sock");
    tokio::spawn(gateway.clone().serve(bind(&socket).unwrap()));
    tokio::spawn(gateway.serve_control(bind(&control).unwrap()));
    let store = |body: Value| request(&control, post("/v1/credentials", &body));
    let models = || {
        request(
            &socket,
            "GET /v1/models?provider=cloud HTTP/1.1\r\n\r\n".into(),
        )
    };
    let made_up = json!({"provider": "cloud", "key": "made-up"});

    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(store(made_up.clone()).await.starts_with("HTTP/1.1 400"));
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();
    for wrong in [
        json!({"provider": "off", "key": "made-up"}),
        json!({"provider": "../cloud", "key": "made-up"}),
        json!({"provider": "cloud", "key": "two\nlines"}),
        json!({"provider": "cloud"}),
    ] {
        assert!(store(wrong).await.starts_with("HTTP/1.1 400"));
    }
    assert!(models().await.contains("API key missing"));

    let refused = request(&socket, post("/v1/credentials", &made_up)).await;
    assert!(refused.contains("unsupported request"));
    assert!(models().await.contains("API key missing"));
    let stored = store(made_up).await;
    assert_eq!(
        reply(&stored),
        json!({"provider": "cloud", "has_key": true})
    );
    let file = std::fs::metadata(folder.join("cloud")).unwrap();
    assert_eq!(file.permissions().mode() & 0o777, 0o600);
    assert!(models().await.starts_with("HTTP/1.1 200"));
    assert_eq!(seen.lock().unwrap()[0].2["authorization"], "Bearer made-up");
    let listed = request(&socket, "GET /v1/providers HTTP/1.1\r\n\r\n".into()).await;
    assert!(listed.contains("\"has_key\":true") && !listed.contains("made-up"));

    store(json!({"provider": "cloud", "key": null})).await;
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
    assert!(models().await.contains("API key missing"));
}

/// A paired server's CA, its HTTPS certificate for `localhost`, and a device
/// certificate from its separate device authority, as PEM.
struct PairedFixture {
    ca: String,
    server_chain: String,
    server_key: String,
    device_ca: String,
    device: String,
}

fn paired_fixture() -> PairedFixture {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    let authority = |name: &str| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), Issuer::new(params, key))
    };
    let (ca, ca_issuer) = authority("server CA");
    let (device_ca, device_issuer) = authority("device CA");
    let server_key = KeyPair::generate().unwrap();
    let server = CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .signed_by(&server_key, &ca_issuer)
        .unwrap();
    let device_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "device-1");
    let device = params.signed_by(&device_key, &device_issuer).unwrap();
    PairedFixture {
        server_chain: format!("{}{ca}", server.pem()),
        ca,
        server_key: server_key.serialize_pem(),
        device_ca,
        device: format!("{}{}", device.pem(), device_key.serialize_pem()),
    }
}

/// A local runtime that records each request.
async fn fake_local(path: PathBuf) -> Arc<Mutex<Vec<String>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let listener = UnixListener::bind(&path).unwrap();
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 65536];
            let n = s.read(&mut buf).await.unwrap();
            log.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf[..n]).into_owned());
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
        }
    });
    seen
}

#[tokio::test(flavor = "current_thread")]
async fn a_starting_local_service_gets_waiting_requests_once() {
    let dir = private_dir();
    let local = dir.path().join("local.sock");
    let socket = start(
        config(local.to_str().unwrap(), "https://x.example/v1"),
        dir.path(),
        false,
    )
    .await;
    let raw = |text: &str| {
        post(
            "/v1/chat/completions",
            &json!({"messages": [{"role": "user", "content": text}]}),
        )
    };
    let mut cancelled = UnixStream::connect(&socket).await.unwrap();
    cancelled
        .write_all(raw("cancelled").as_bytes())
        .await
        .unwrap();
    let waiting = tokio::spawn({
        let (socket, raw) = (socket.clone(), raw("waiting"));
        async move { request(&socket, raw).await }
    });
    tokio::time::sleep(Duration::from_millis(250)).await;
    drop(cancelled);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let seen = fake_local(local).await;
    assert!(waiting.await.unwrap().starts_with("HTTP/1.1 200"));
    tokio::time::sleep(Duration::from_millis(250)).await;
    let seen = seen.lock().unwrap();
    assert!(seen.len() == 1 && seen[0].contains("waiting"), "{seen:?}");
}

/// A server that answers only devices of its own authority: it records each
/// request and streams a reply.
async fn fake_server(
    fixture: &PairedFixture,
) -> (u16, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(fixture.device_ca.as_bytes()).unwrap())
        .unwrap();
    let verifier = tokio_rustls::rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    let config = tokio_rustls::rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            CertificateDer::pem_slice_iter(fixture.server_chain.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            PrivateKeyDer::from_pem_slice(fixture.server_key.as_bytes()).unwrap(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let task = tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let mut buf = vec![0u8; 65536];
            let n = tls.read(&mut buf).await.unwrap_or(0);
            log.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf[..n]).into_owned());
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: from the server\n\n")
                .await;
            let _ = tls.shutdown().await;
        }
    });
    (port, seen, task)
}

fn private_file(path: &Path, contents: &str) {
    std::fs::write(path, contents).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn paired_server_uses_the_device_certificate_and_never_falls_back() {
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = private_dir();
    let local = dir.path().join("local.sock");
    let local_seen = fake_local(local.clone()).await;
    let fixture = paired_fixture();
    let (port, seen, server) = fake_server(&fixture).await;
    private_file(&dir.path().join("ca.pem"), &fixture.ca);
    private_file(&dir.path().join("device.pem"), &fixture.device);

    let providers = dir.path().join("providers.d");
    std::fs::create_dir(&providers).unwrap();
    let provider = |kind: &str| {
        json!({"providers": {"server-tower": {
            "kind": kind, "enabled": true, "label": "tower",
            "base_url": format!("https://localhost:{port}/api/v1/device/ai/v1"),
            "ca_file": dir.path().join("ca.pem"), "identity_file": dir.path().join("device.pem"),
            "capabilities": ["chat"]}}})
        .to_string()
    };
    private_file(
        &providers.join("server-tower.json"),
        &provider("enzimos-server"),
    );
    // The name requests go to by default, another kind, or a file others
    // could change adds nothing.
    private_file(
        &providers.join("default.json"),
        &provider("enzimos-server").replace("server-tower", "local"),
    );
    private_file(
        &providers.join("other.json"),
        &provider("openai-compatible").replace("server-tower", "server-sneaky"),
    );
    let loose = providers.join("loose.json");
    private_file(
        &loose,
        &provider("enzimos-server").replace("server-tower", "server-loose"),
    );
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o666)).unwrap();

    let mut empty = json!({});
    add_server_providers(&mut empty, &providers);
    assert!(empty["providers"].get("local").is_none());
    let mut c = json!({"default_provider": "local", "providers": {"local": {"kind": "local", "socket": local}}});
    add_server_providers(&mut c, &providers);
    let names: Vec<&String> = c["providers"].as_object().unwrap().keys().collect();
    assert_eq!(names, ["local", "server-tower"]);
    let socket = start(c, dir.path(), false).await;

    let list = request(&socket, "GET /v1/providers HTTP/1.1\r\n\r\n".into()).await;
    assert!(list.contains(r#""name":"tower""#), "{list}");
    // Nobody picked the server: the request stays local.
    request(
        &socket,
        post("/v1/chat/completions", &json!({"messages": []})),
    )
    .await;
    assert_eq!(local_seen.lock().unwrap().len(), 1);
    assert!(seen.lock().unwrap().is_empty());

    let ask = || {
        request(
            &socket,
            post(
                "/v1/chat/completions",
                &json!({"provider": "server-tower", "messages": [{"role": "user", "content": "hi"}], "stream": true}),
            ),
        )
    };
    let out = ask().await;
    assert!(
        out.starts_with("HTTP/1.1 200 OK") && out.contains("from the server"),
        "{out}"
    );
    let forwarded = seen.lock().unwrap()[0].clone();
    assert!(
        forwarded.starts_with("POST /api/v1/device/ai/v1/chat/completions HTTP/1.1"),
        "{forwarded}"
    );
    assert!(!forwarded.contains("server-tower"), "{forwarded}");

    // The server goes away: the request fails and nothing goes to the local model.
    server.abort();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let out = ask().await;
    assert!(out.starts_with("HTTP/1.1 503"), "{out}");
    assert_eq!(local_seen.lock().unwrap().len(), 1);

    // The server was the default and is forgotten: still nothing goes elsewhere.
    let after = private_dir();
    private_file(
        &after.path().join("state.json"),
        r#"{"default_provider":"server-tower"}"#,
    );
    let c = json!({"default_provider": "local", "providers": {"local": {"kind": "local", "socket": local}}});
    let socket = start(c, after.path(), true).await;
    let out = request(
        &socket,
        post("/v1/chat/completions", &json!({"messages": []})),
    )
    .await;
    assert!(
        out.starts_with("HTTP/1.1 400") && out.contains("choose another"),
        "{out}"
    );
    assert_eq!(local_seen.lock().unwrap().len(), 1);
}
