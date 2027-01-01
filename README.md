# enzimOS AI provider gateway

Rust; one binary, `enzimos-ai-gateway`. Remote providers use rustls with the
system CA store.

Separate per-user service for explicitly selecting a local inference socket or an
OpenAI-compatible HTTPS endpoint. It does not load weights, detect hardware or
choose llama.cpp flags. It manages provider credentials and account sign-in.

<p align="center">
  <a href="docs/screenshots/settings.png"><img src="docs/screenshots/settings.png" width="800" alt="The AI page in Settings with chat, writing, dictation, translation and photos all handled on this computer"></a>
  <br><sub>Choosing where each AI task runs, in Settings</sub>
</p>

Implemented: local chat/PCM-speech routing, explicitly enabled remote chat and
Responses protocol routes, streaming relay, private Unix IPC, credential-file
permission checks, output/connection bounds, disconnect cancellation. No implicit
local-to-cloud fallback: a failed local request does not transmit prompts elsewhere.
No provider credentials or prompt contents are logged or shipped in images.

`provider` chooses a configured provider; it is removed before sending the request.
The default is `local`. Remote endpoints use HTTPS. Loopback endpoints can use HTTP.
Responses and Chat are explicit capabilities; the gateway does not pretend their
request/event formats are identical. Cloud PCM speech adaptation remains future work,
so a transcription without `provider` uses a local provider even when the default is
a cloud provider.

## Experimental ChatGPT account adapter

A `chatgpt-login` provider (`{"kind": "chatgpt-login", "enabled": true}`) implements a
public-client-style account flow: dynamic
registration on the first sign-in (`dynamic_agent_client`, `agent_name_hint`
enzimOS, a stable per-host `ext_agent_host_id`), PKCE S256 and a loopback callback
on `127.0.0.1:1455` (another free port when that one is taken). No client ID or
secret is shipped, and no other program's auth cache is read.

- `POST /v1/accounts/chatgpt/login` `{"provider": NAME}` returns `authorize_url`
  for the browser. Starting again cancels the previous callback and replaces its link.
- `GET /v1/accounts/chatgpt` returns `signed_in`, `email`, `waiting` and the last
  sign-in `error`. While waiting, `authorize_url` holds the current browser link.
- `POST /v1/accounts/chatgpt/logout` `{"provider": NAME}` revokes the refresh
  token (the discovery document's `revocation_endpoint`) and forgets the tokens.

Sign-in needs `--preferences`. The user’s Secret Service keyring stores the
account tokens. The gateway serializes refreshes and retains the rotated refresh token.
The adapter checks the ID token's RS256 signature against OpenAI's published keys,
then its issuer, audience, expiry and nonce. Keys are kept for an hour and read
again when a token names an unknown one. The token only labels the account. A grant
without `chatgpt.tokens.use.direct` is refused.

Plan inference is Responses-only. Clients keep speaking Chat Completions:
requests become streamed, unstored Responses requests (system messages become
`instructions`, function tools one `enzimos` namespace), and the event stream is
translated back into `chat.completion.chunk` events ending in `[DONE]`. Usage-limit
and plan-unavailable failures are reported as such. The flow is tested against
loopback fixture auth and API servers. Real-account access and provider approval
have not been validated; fixture success is not a claim of supported account access.

`GET /v1/models[?provider=NAME]` lists a provider's models (default: the selected
one): the local runtime's list, an OpenAI-compatible endpoint's `/models`, or the
plan models with `visibility: list`. For plan models, the gateway returns
`supported_reasoning_levels` as effort strings and includes
`default_reasoning_level` when the advertised default is in that list.
`name` holds a model's readable name when the provider gives one, and
`GET /v1/providers` has a `name` for each provider.
On chat requests, `reasoning_effort` passes through to compatible APIs and
maps to `reasoning.effort` for ChatGPT. Omitting it leaves the provider in
control.

```sh
enzimos-ai-gateway --config /path/providers.json \
  --socket /path/private-directory/service.sock
```

The socket directory must be private and owned. The packaged user unit starts with the enzUI session and reads `ai-providers.json` from the user manager’s XDG configuration directory. Without that file it starts only when a paired server offers its AI, with this computer's own AI as the default. Provider API keys and ChatGPT accounts are stored in the user's Secret Service
keyring. The gateway imports private legacy key and account files after the
keyring is unlocked and removes the old files after verifying the stored secret.

### Keys without a keyring

On a system without a user session, `"credential_directory": "/path"` in the
configuration keeps the keys of providers with `"credential_keyring": true` in
that folder instead, which must be owned and mode 0700. The keyring is then never
asked. On the socket given with `--control PATH`, `POST /v1/credentials` `{"provider": NAME, "key": KEY}` stores a key and
`"key": null` deletes it. `GET /v1/providers` tells whether there is one as
`has_key`. No call returns a key, and none adds a provider.
The control socket answers every other call too; the main one refuses this one.

## Paired enzimOS Server

An `enzimos-server` provider sends chat (and the local speech envelope) to a
paired enzimOS Server's models:

```json
{"kind": "enzimos-server", "enabled": true, "label": "tower",
 "base_url": "https://tower.local/api/v1/device/ai/v1",
 "ca_file": "/run/user/1000/enzimos-server-link/ID/server-ca.pem",
 "identity_file": "/run/user/1000/enzimos-server-link/ID/device.pem",
 "capabilities": ["chat"]}
```

TLS trusts only the server's own CA, and the computer authenticates with the
device certificate from pairing; both files are read on each connection.
Server Link writes one such provider per paired server into the directory
given by `--providers-dir` (the user unit uses
`%E/enzimos/ai-providers.d`) and restarts the gateway. Only
`enzimos-server` providers named `server-…` are read from there, names already in
the main configuration are never replaced, and files other users could change
are ignored. A request goes to a server only when it names that provider or
someone chose it as the default. A failed server request is an error, never a local or cloud retry.

## Typed preference control

`GET /v1/preferences` returns schema1, a content-derived `revision`, `persistent`
and redacted `preferences`. `POST /v1/preferences` accepts exactly
`{"schema_version":1,"revision":"<read revision>","preferences":{...}}`.
Unknown fields, unsupported values and unavailable providers/runtimes are refused.
HTTP409 means active work or a stale revision; re-read and review before retrying.
Preferences never interrupt an admitted gateway job.
Gateway selection never sends a request or falls back to another provider.

The gateway accepts only `default_provider`, selected from already configured,
enabled chat providers. This API cannot add provider endpoints, accounts,
credentials or an OAuth registration.

The optional `--preferences FILE` enables persistent mutations; its existing parent
must be owned mode0700. Files are owned mode0600, regular, single-link and opened
without following symlinks. Writes use an exclusive lock, atomic rename and fsync;
external edits cause a conflict until restart. Without this option the read API
works but mutation is unavailable. Sample units use a private `StateDirectory`
and `%S/<service>/preferences.json`. The user unit grants write access to
the old Settings credential directory for migration.

Settings must use its existing broker consent and call-liveness checks before
forwarding agent changes. The socket authenticates the account UID, not a specific
application: this API is not a replacement for sandbox admission or MCP consent.
Reads do not reveal model paths, credentials or endpoint URLs and do not load models.
No service is enabled or provisioned with models/accounts by this interface.

## Build and test

Requires Linux and Rust 1.95 or newer. Remote HTTPS uses the system CA store.

```sh
cargo build --release --locked
cargo test --locked
cargo clippy --all-targets --locked
cargo fmt --check
```

Tests use private sockets, temporary credentials and loopback provider fixtures.
They do not discover real credentials, contact paid providers or start host services.
`deploy/` supplies an opt-in user unit; building does not enable it.

## Community

Questions, ideas or something to show? Join the [enzimOS forum](https://forum.enzim.dev).

## License

MIT; see [LICENSE](LICENSE).
