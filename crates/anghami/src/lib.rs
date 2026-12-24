// SPDX-FileCopyrightText: 2026 Mohamed Hammad
// SPDX-License-Identifier: GPL-3.0-or-later

//! Anghami, over the public API its SDK describes at <https://docs.sdk.anghami.com>: sign-in,
//! search and the account's library.
//!
//! The API is read-only, so nothing here can like a song or change a playlist, and every
//! attempt fails with [`ReadOnly`]. Playback is not written yet. Starting a stream is billed to
//! whoever owns the client id and needs the `stream` scope, which the sign-in does not ask for,
//! so every track is listed as one that cannot be played.
//!
//! Anghami hands client ids out itself and Sonora has none, so [`AnghamiProvider::from_env`]
//! answers only where one is configured.

mod auth;
mod client;
mod playback;
mod wire;

#[cfg(test)]
mod tests;

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anyhow::{Context as _, Result};
use async_trait::async_trait;
use music::features::ArtistBios;
use music::{
    Features, InputSource, MusicApi as _, MusicProvider, PromptSink, ProviderSession, Shape,
    SignIn, SignInFailure, SignInProblem,
};

use crate::auth::App;
pub use crate::client::{AnghamiClient, ReadOnly};

/// Anghami as the app sees it before an account is chosen: how to sign in, and the session a
/// sign-in or a stored one opens.
#[derive(Debug)]
pub struct AnghamiProvider {
    app: App,
}

impl AnghamiProvider {
    /// The provider over the given client id, coming back through Sonora's usual address.
    pub fn new(client_id: &str) -> Result<Self> {
        Ok(Self {
            app: App::new(client_id.to_owned(), auth::REDIRECT, auth::BASE)?,
        })
    }

    /// The provider, when a client id is configured. `SONORA_ANGHAMI_CLIENT_ID` names it, in the
    /// environment the app runs in or else in the one it was built in, and
    /// `SONORA_ANGHAMI_REDIRECT_URI` replaces the address registered with it.
    ///
    /// `None` without a client id, since no sign-in could work, and for a redirect address the
    /// browser could not reach this computer through.
    pub fn from_env() -> Option<Self> {
        match App::from_env() {
            Ok(app) => app.map(|app| Self { app }),
            Err(error) => {
                log::error!("anghami: cannot use the configured client: {error:#}");
                None
            }
        }
    }

    /// Opens the stored sign-in. When Anghami refuses it, the stored sign-in is forgotten and the
    /// refusal returned, so the listener is told once and the app stops trying it.
    async fn restore_stored(&self) -> Result<Option<ProviderSession>> {
        let Some((stored, generation)) = auth::restore(&self.app) else {
            return Ok(None);
        };
        let first = stored.refresh_token.clone();
        let client =
            AnghamiClient::new(client::http()?, self.app.clone(), stored, Some(generation));
        match session(client.clone()).await {
            Ok(session) => Ok(Some(session)),
            Err(error) if auth::refused(&error) => {
                log::warn!("anghami: the stored session is no longer usable: {error:#}");
                let last = client.credentials().await.refresh_token;
                auth::abandon(generation, &[&first, &last]);
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    /// The browser sign-in from the consent page to an open session. Nothing is stored until all
    /// of it has worked, so dropping this future part way leaves no sign-in behind.
    async fn sign_in_by_browser(&self, prompt: &PromptSink) -> Result<ProviderSession> {
        let http = client::http()?;
        let credentials = auth::authorize(&http, &self.app, |url| {
            prompt(music::SignInPrompt::Url(url.to_owned()));
            open::that_in_background(url);
        })
        .await?;
        let client = AnghamiClient::new(http, self.app.clone(), credentials, None);
        let session = session(client.clone()).await?;
        client.stored_at(auth::store(&client.credentials().await)?);
        Ok(session)
    }
}

#[async_trait]
impl MusicProvider for AnghamiProvider {
    fn name(&self) -> &'static str {
        "Anghami"
    }

    fn slug(&self) -> &'static str {
        auth::SLUG
    }

    fn reach(&self) -> Option<String> {
        self.app.base.host_str().map(str::to_owned)
    }

    fn sign_in_options(&self) -> Vec<SignIn> {
        vec![SignIn::Default]
    }

    fn stored(&self) -> bool {
        auth::load(&self.app).is_some()
    }

    async fn restore(&self) -> Result<Option<ProviderSession>> {
        self.restore_stored().await
    }

    async fn sign_in(
        &self,
        method: SignIn,
        prompt: PromptSink,
        mut input: InputSource,
    ) -> Result<ProviderSession> {
        match method {
            // The app cancels by closing `input`, which nothing is ever sent on.
            SignIn::Default => tokio::select! {
                signed_in = self.sign_in_by_browser(&prompt) => signed_in,
                () = closed(&mut input) => Err(SignInFailure(SignInProblem::Cancelled))
                    .context("the anghami sign-in was canceled"),
            },
            SignIn::Secret | SignIn::Anonymous | SignIn::Path(_) | SignIn::Credentials { .. } => {
                Err(anyhow::anyhow!("anghami only signs in through the browser"))
            }
        }
    }

    fn sign_out(&self) {
        if let Some(ended) = auth::forget(&self.app) {
            auth::revoke_in_background(self.app.clone(), ended);
        }
    }
}

/// The session `client` opens, once the account behind it has answered.
async fn session(client: AnghamiClient) -> Result<ProviderSession> {
    Ok(ProviderSession {
        profile: client.profile().await?,
        playback: Arc::new(playback::Silent),
        shape: Shape::Saved,
        authenticated: true,
        features: Features::default().fact(ArtistBios),
        api: Arc::new(client),
    })
}

/// Waits until the app closes the sign-in's input, which is how it says the listener canceled.
async fn closed(input: &mut InputSource) {
    while input.recv().await.is_some() {}
}

/// Locks a mutex whose guarded value is still sound after a panic elsewhere.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
