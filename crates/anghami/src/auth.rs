// SPDX-FileCopyrightText: 2026 Mohamed Hammad
// SPDX-License-Identifier: GPL-3.0-or-later

//! Sign-in for Anghami: the OAuth authorization code flow with PKCE, and the tokens it leaves
//! behind, kept in the provider's own accounts folder.
//!
//! The listener approves Sonora on Anghami's page, which sends the browser back to a port this
//! computer listens on for as long as the sign-in lasts. No client secret is involved.
//!
//! The requests follow the published OpenAPI document, which names its fields in camel case and
//! wraps the tokens in `token`. The prose guide shows snake case instead.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use music::{SignInFailure, SignInProblem, credentials, link};
use reqwest::{StatusCode, Url};
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};

use crate::lock;

/// The provider's slug, which also names its accounts folder.
pub(crate) const SLUG: &str = "anghami";

pub(crate) const BASE: &str = "https://sdk.anghami.com";
/// Where the browser comes back to. The port is Sonora's own choice, one above the one Spotify's
/// sign-in listens on, and has to be registered with the client id exactly as written here.
pub(crate) const REDIRECT: &str = "http://127.0.0.1:8990/anghami";
/// Reading alone. `stream` is what lets an app start billable streams, and nothing here does.
const SCOPE: &str = "read";
/// The scope of [`SCOPE`] as a token answer names it.
const READ: &str = "AUTH_SCOPE_READ";

/// How long the listener has to approve the sign-in, long enough to look a password up.
const WAIT: Duration = Duration::from_secs(300);
/// How long one browser connection may take to say what it wants, so one that opens and stays
/// silent, as browsers do ahead of time, cannot hold the sign-in up.
const REQUEST_WAIT: Duration = Duration::from_secs(5);
/// The longest request line read from the browser, far beyond any code Anghami would issue.
const REQUEST_LIMIT: u64 = 16 * 1024;
/// How long sign-out keeps trying to revoke the session.
const REVOKE_WAIT: Duration = Duration::from_secs(10);
/// Random bytes behind the verifier and the state. RFC 7636 recommends 32, which encode to the
/// 43 characters it asks for at least.
const RANDOM: usize = 32;
/// How long before it expires an access token is renewed, so a request never leaves with one that
/// runs out on the way.
const MARGIN: Duration = Duration::from_secs(60);

/// Bumped by every sign-out, and held while credentials are written or removed, so a renewal
/// that finishes after a sign-out cannot write the sign-in back.
static SIGN_OUTS: Mutex<u64> = Mutex::new(0);

/// The OAuth client Sonora signs in as, and the server it talks to.
#[derive(Clone, Debug)]
pub(crate) struct App {
    pub client_id: String,
    pub redirect: Url,
    pub base: Url,
}

/// A signed-in session as it is kept on disk. Renewing replaces the whole thing.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Credentials {
    pub access_token: String,
    pub refresh_token: String,
    /// Seconds since the epoch at which `access_token` stops working.
    pub expires_at: u64,
    /// The client the tokens were issued to, which is the only one that can renew them.
    pub client_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Exchange<'a> {
    code: &'a str,
    redirect_uri: &'a str,
    client_id: &'a str,
    code_verifier: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Refresh<'a> {
    refresh_token: &'a str,
    client_id: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Revoke<'a> {
    token: &'a str,
    client_id: &'a str,
}

#[derive(Deserialize)]
struct Issued {
    token: Token,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Token {
    access_token: String,
    expires_in: u64,
    /// Only the first answer is documented to carry one, and a renewal may replace it.
    #[serde(default)]
    refresh_token: String,
    /// What the listener granted, which may be less than what was asked for.
    #[serde(default)]
    scopes: Vec<String>,
}

/// What a request from the browser says about the sign-in.
#[derive(Debug, PartialEq, Eq)]
enum Callback {
    Code(String),
    Denied(String),
    /// Something else the browser asked for, or an answer to another sign-in.
    Unrelated,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("client_id", &self.client_id)
            .finish()
    }
}

impl Credentials {
    /// Whether the access token is close enough to its end to renew before using it.
    pub fn stale(&self) -> bool {
        now().saturating_add(MARGIN.as_secs()) >= self.expires_at
    }
}

impl App {
    /// The configured client, or `None` when no client id is.
    pub fn from_env() -> Result<Option<Self>> {
        let configured = |name: &str, built: Option<&str>| {
            std::env::var(name)
                .ok()
                .or_else(|| built.map(str::to_owned))
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let Some(client_id) = configured(
            "SONORA_ANGHAMI_CLIENT_ID",
            option_env!("SONORA_ANGHAMI_CLIENT_ID"),
        ) else {
            return Ok(None);
        };
        let redirect = configured(
            "SONORA_ANGHAMI_REDIRECT_URI",
            option_env!("SONORA_ANGHAMI_REDIRECT_URI"),
        );
        Self::new(client_id, redirect.as_deref().unwrap_or(REDIRECT), BASE).map(Some)
    }

    /// A client that comes back through `redirect`, which has to be a plain http address of this
    /// computer, since that is all the sign-in can listen on.
    pub fn new(client_id: String, redirect: &str, base: &str) -> Result<Self> {
        let redirect = Url::parse(redirect).context("cannot read the anghami redirect address")?;
        ensure!(
            redirect.scheme() == "http"
                && matches!(redirect.host_str(), Some("127.0.0.1" | "localhost")),
            "the anghami redirect address has to be an http address of this computer"
        );
        Ok(Self {
            client_id,
            redirect,
            base: Url::parse(base).context("cannot read the anghami api address")?,
        })
    }

    /// The address of `path`, given as its segments, each of which is escaped.
    pub fn url(&self, path: &[&str]) -> Url {
        let mut url = self.base.clone();
        if let Ok(mut segments) = url.path_segments_mut() {
            segments.pop_if_empty().extend(path);
        }
        url
    }

    /// The consent page for one sign-in.
    fn consent(&self, verifier: &str, state: &str) -> Url {
        let digest = ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
        let mut url = self.url(&["v1", "auth", "authorize"]);
        url.query_pairs_mut()
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", self.redirect.as_str())
            .append_pair("response_type", "code")
            .append_pair("scope", SCOPE)
            .append_pair("code_challenge", &URL_SAFE_NO_PAD.encode(digest))
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", state);
        url
    }

    /// Reads the browser's request line as the answer to the sign-in `state` belongs to.
    fn callback(&self, line: &str, state: &str) -> Callback {
        let asked = line
            .split_whitespace()
            .nth(1)
            .and_then(|target| self.redirect.join(target).ok());
        let Some(url) = asked.filter(|url| {
            url.path() == self.redirect.path()
                && link::query(url, "state").as_deref() == Some(state)
        }) else {
            return Callback::Unrelated;
        };
        match (link::query(&url, "code"), link::query(&url, "error")) {
            (_, Some(error)) => Callback::Denied(error),
            (Some(code), None) => Callback::Code(code),
            (None, None) => Callback::Unrelated,
        }
    }
}

/// Runs the browser sign-in: listens for the browser, hands the consent page to `show`, and
/// trades the code the browser comes back with for tokens. Canceling is the caller's to watch
/// for, by dropping this future.
pub(crate) async fn authorize(
    http: &reqwest::Client,
    app: &App,
    show: impl FnOnce(&str),
) -> Result<Credentials> {
    let port = app
        .redirect
        .port_or_known_default()
        .context("the anghami redirect address names no port")?;
    // Listening starts before the page is shown, so an instant approval finds someone home.
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .with_context(|| format!("cannot listen on port {port} for the anghami sign-in"))?;
    let (verifier, state) = (random()?, random()?);
    show(app.consent(&verifier, &state).as_str());
    let code = tokio::time::timeout(WAIT, code(&listener, app, &state))
        .await
        .map_err(|_| SignInFailure(SignInProblem::Cancelled))
        .context("the anghami sign-in was not approved in time")??;
    let token = issue(
        http,
        app,
        &["v1", "auth", "token"],
        &Exchange {
            code: &code,
            redirect_uri: app.redirect.as_str(),
            client_id: &app.client_id,
            code_verifier: &verifier,
        },
    )
    .await
    .context("cannot finish the anghami sign-in")?;
    // An answer that names no scopes at all is taken at its word that the request was granted.
    ensure!(
        token.scopes.is_empty() || token.scopes.iter().any(|scope| scope == READ),
        "the anghami sign-in did not allow reading the library"
    );
    kept(token, app, None)
}

/// Swaps the refresh token for a new access token. A refusal means the sign-in is gone.
pub(crate) async fn refresh(
    http: &reqwest::Client,
    app: &App,
    stale: &Credentials,
) -> Result<Credentials> {
    let token = issue(
        http,
        app,
        &["v1", "auth", "token", "refresh"],
        &Refresh {
            refresh_token: &stale.refresh_token,
            client_id: &app.client_id,
        },
    )
    .await
    .context("cannot renew the anghami session")?;
    kept(token, app, Some(stale))
}

/// Tells Anghami a signed-out session is over, on a thread of its own since signing out does not
/// wait and may happen outside the async runtime. Failing changes nothing on this computer,
/// where the sign-in is already gone.
pub(crate) fn revoke_in_background(app: App, ended: Credentials) {
    std::thread::spawn(move || {
        let revoked = reqwest::blocking::Client::builder()
            .user_agent(agent::named())
            .timeout(REVOKE_WAIT)
            .build()
            .and_then(|http| {
                http.post(app.url(&["v1", "auth", "token", "revoke"]))
                    .json(&Revoke {
                        token: &ended.refresh_token,
                        client_id: &app.client_id,
                    })
                    .send()
            })
            .and_then(reqwest::blocking::Response::error_for_status);
        if let Err(error) = revoked {
            log::warn!("anghami: cannot revoke the signed-out session: {error}");
        }
    });
}

/// Whether a failure is Anghami refusing the credentials, as opposed to the network or Anghami
/// itself failing. Only a refusal is a reason to give up on a stored sign-in.
pub(crate) fn refused(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<SignInFailure>()
        .is_some_and(|failure| failure.0 == SignInProblem::Credentials)
}

/// The stored sign-in, unless it was made with another client id, whose tokens this one cannot
/// renew.
pub(crate) fn load(app: &App) -> Option<Credentials> {
    let bytes = std::fs::read(path()).ok()?;
    let credentials: Credentials = serde_json::from_slice(&bytes)
        .inspect_err(|error| log::warn!("anghami: the stored sign-in cannot be read: {error}"))
        .ok()?;
    (credentials.client_id == app.client_id && !credentials.refresh_token.is_empty())
        .then_some(credentials)
}

/// The stored sign-in and the sign-out count it was read at, read together so a sign-out cannot
/// fall between them.
pub(crate) fn restore(app: &App) -> Option<(Credentials, u64)> {
    let held = lock(&SIGN_OUTS);
    Some((load(app)?, *held))
}

/// Stores a sign-in that has just been made, and answers with the sign-out count it was stored
/// at, which its session keeps its renewals under.
pub(crate) fn store(credentials: &Credentials) -> Result<u64> {
    let held = lock(&SIGN_OUTS);
    write(credentials)?;
    Ok(*held)
}

/// Stores a renewed sign-in, unless the listener has signed out since the session renewing it
/// began.
pub(crate) fn keep(generation: u64, credentials: &Credentials) -> Result<()> {
    let held = lock(&SIGN_OUTS);
    match *held == generation {
        true => write(credentials),
        false => Ok(()),
    }
}

/// The stored sign-in, when another session of the same generation has renewed it since
/// `current` was read, so a refresh token that was already swapped is not spent again.
pub(crate) fn newer(app: &App, generation: u64, current: &Credentials) -> Option<Credentials> {
    let held = lock(&SIGN_OUTS);
    if *held != generation {
        return None;
    }
    load(app).filter(|stored| stored.expires_at > current.expires_at)
}

/// Removes a stored sign-in Anghami has refused. It goes only when it still holds one of the
/// `refused` refresh tokens and no sign-out came since, so a sign-in made in the meantime stays.
pub(crate) fn abandon(generation: u64, refused: &[&str]) {
    let held = lock(&SIGN_OUTS);
    if *held != generation {
        return;
    }
    let stored = std::fs::read(path())
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Credentials>(&bytes).ok());
    if stored.is_some_and(|stored| refused.contains(&stored.refresh_token.as_str())) {
        credentials::remove(&path());
    }
}

/// Removes the stored sign-in and answers with what it was, for the caller to revoke.
pub(crate) fn forget(app: &App) -> Option<Credentials> {
    let mut held = lock(&SIGN_OUTS);
    *held += 1;
    let ended = load(app);
    credentials::remove(&path());
    ended
}

/// Waits for the browser to come back with the answer to this sign-in. Anything else that
/// reaches the port is turned away and does not end the wait.
async fn code(listener: &TcpListener, app: &App, state: &str) -> Result<String> {
    loop {
        let (mut stream, _) = listener
            .accept()
            .await
            .context("cannot accept the anghami sign-in callback")?;
        let Ok(Ok(line)) = tokio::time::timeout(REQUEST_WAIT, request_line(&mut stream)).await
        else {
            continue;
        };
        match app.callback(&line, state) {
            Callback::Code(code) => {
                answer(
                    &mut stream,
                    "200 OK",
                    "Sonora is connected. You can close this tab.",
                )
                .await;
                return Ok(code);
            }
            Callback::Denied(reason) => {
                answer(
                    &mut stream,
                    "200 OK",
                    "Sonora was not connected. You can close this tab.",
                )
                .await;
                return Err(SignInFailure(SignInProblem::Cancelled))
                    .with_context(|| format!("the anghami sign-in was refused: {reason}"));
            }
            Callback::Unrelated => answer(&mut stream, "404 Not Found", "Nothing here.").await,
        }
    }
}

/// Reads the first line of a request, and the headers after it, since closing on unread bytes
/// would reset the connection before the browser shows the answer.
async fn request_line(stream: &mut TcpStream) -> std::io::Result<String> {
    let mut reader = BufReader::new(stream.take(REQUEST_LIMIT));
    let mut first = String::new();
    reader.read_line(&mut first).await?;
    let mut header = String::new();
    while reader.read_line(&mut header).await? > 0 && !header.trim().is_empty() {
        header.clear();
    }
    Ok(first)
}

async fn answer(stream: &mut TcpStream, status: &str, text: &str) {
    let page = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{text}",
        text.len()
    );
    if let Err(error) = stream.write_all(page.as_bytes()).await {
        log::debug!("anghami: cannot answer the browser: {error}");
    }
}

/// One round trip to the token endpoint at `path`.
async fn issue(
    http: &reqwest::Client,
    app: &App,
    path: &[&str],
    body: &impl Serialize,
) -> Result<Token> {
    let response = http
        .post(app.url(path))
        .json(body)
        .send()
        .await
        .map_err(|error| {
            anyhow::Error::new(error).context(SignInFailure(SignInProblem::Network))
        })?;
    let status = response.status();
    match status {
        _ if status.is_success() => {}
        // A 400 is left out: the API answers it to a request it cannot read, which says nothing
        // about the tokens and must not cost the listener their sign-in.
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            return Err(SignInFailure(SignInProblem::Credentials))
                .with_context(|| format!("anghami refused the tokens ({status})"));
        }
        _ if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS => {
            return Err(SignInFailure(SignInProblem::Network))
                .with_context(|| format!("anghami is unavailable for now ({status})"));
        }
        _ => bail!("anghami answered the token request with {status}"),
    }
    let issued: Issued = response
        .json()
        .await
        .context("cannot read the anghami tokens")?;
    Ok(issued.token)
}

/// The credentials a token answer makes. A renewal that names no refresh token keeps the old one.
fn kept(token: Token, app: &App, previous: Option<&Credentials>) -> Result<Credentials> {
    let refresh_token = Some(token.refresh_token)
        .filter(|token| !token.is_empty())
        .or_else(|| previous.map(|previous| previous.refresh_token.clone()))
        .context("anghami handed out no refresh token")?;
    ensure!(
        !token.access_token.is_empty(),
        "anghami handed out an empty access token"
    );
    Ok(Credentials {
        access_token: token.access_token,
        refresh_token,
        expires_at: now().saturating_add(token.expires_in),
        client_id: app.client_id.clone(),
    })
}

fn random() -> Result<String> {
    let mut bytes = [0; RANDOM];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("cannot draw random bytes for the anghami sign-in"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn path() -> PathBuf {
    credentials::dir(SLUG).join(credentials::FILE)
}

fn write(credentials: &Credentials) -> Result<()> {
    let bytes =
        serde_json::to_vec_pretty(credentials).context("cannot serialize anghami credentials")?;
    credentials::write(&path(), &bytes).context("cannot store anghami credentials")
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> App {
        App::new("sonora".to_owned(), REDIRECT, BASE).expect("a valid client")
    }

    fn token(refresh_token: &str) -> Token {
        Token {
            access_token: "access-2".to_owned(),
            expires_in: 3600,
            refresh_token: refresh_token.to_owned(),
            scopes: Vec::new(),
        }
    }

    #[test]
    fn the_consent_page_carries_the_challenge_and_never_the_verifier() {
        // The verifier and challenge of RFC 7636, appendix B.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let url = app().consent(verifier, "state-1");
        let asked = |key| link::query(&url, key);
        assert_eq!(
            asked("code_challenge").as_deref(),
            Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
        );
        assert_eq!(asked("scope").as_deref(), Some("read"));
        assert_eq!(asked("redirect_uri").as_deref(), Some(REDIRECT));
        assert!(!url.as_str().contains(verifier));
    }

    #[test]
    fn only_an_answer_to_this_sign_in_counts() {
        let app = app();
        let read = |target: &str| app.callback(&format!("GET {target} HTTP/1.1\r\n"), "mine");
        assert_eq!(
            read("/anghami?code=a%2Bb&state=mine"),
            Callback::Code("a+b".to_owned())
        );
        assert_eq!(
            read("/anghami?error=access_denied&state=mine"),
            Callback::Denied("access_denied".to_owned())
        );
        for other in [
            "/anghami?code=stolen&state=theirs",
            "/anghami?code=stolen",
            "/favicon.ico?code=x&state=mine",
            "/anghami?state=mine",
        ] {
            assert_eq!(read(other), Callback::Unrelated, "{other}");
        }
        assert_eq!(app.callback("", "mine"), Callback::Unrelated);
    }

    #[test]
    fn a_redirect_off_this_computer_is_refused() {
        for redirect in ["https://127.0.0.1:1/x", "http://example.com/x", "nonsense"] {
            assert!(App::new("id".to_owned(), redirect, BASE).is_err());
        }
    }

    #[test]
    fn a_renewal_keeps_the_refresh_token_unless_it_brings_a_new_one() {
        let first = kept(token("refresh-1"), &app(), None).expect("a first sign-in");
        let same = kept(token(""), &app(), Some(&first)).expect("a renewal");
        assert_eq!(same.refresh_token, "refresh-1");
        let rotated = kept(token("refresh-2"), &app(), Some(&first)).expect("a rotation");
        assert_eq!(rotated.refresh_token, "refresh-2");
        assert!(kept(token(""), &app(), None).is_err());
    }

    #[test]
    fn credentials_do_not_print_their_tokens() {
        let credentials = kept(token("refresh-1"), &app(), None).expect("credentials");
        let printed = format!("{credentials:?}");
        assert!(!printed.contains("access-2") && !printed.contains("refresh-1"));
    }
}
