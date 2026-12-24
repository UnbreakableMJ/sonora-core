// SPDX-FileCopyrightText: 2026 Mohamed Hammad
// SPDX-License-Identifier: GPL-3.0-or-later

//! The player of a provider that cannot play yet. It answers every load with
//! [`PlaybackEvent::Unavailable`], so a track that reaches it anyway fails out loud rather than
//! leaving the player bar loading.

use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use music::{
    PlaybackConfig, PlaybackEvent, PlaybackEvents, PlaybackFactory, Player, TrackId, Unplayable,
};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

/// Starts players that play nothing.
pub(crate) struct Silent;

struct SilentPlayer(UnboundedSender<PlaybackEvent>);

struct SilentEvents(UnboundedReceiver<PlaybackEvent>);

impl PlaybackFactory for Silent {
    fn start(&self, _config: PlaybackConfig) -> (Box<dyn Player>, Box<dyn PlaybackEvents>) {
        let (sender, receiver) = unbounded_channel();
        (
            Box::new(SilentPlayer(sender)),
            Box::new(SilentEvents(receiver)),
        )
    }

    fn downloads(&self) -> bool {
        false
    }
}

impl SilentPlayer {
    fn refuse(&self, id: &TrackId) {
        log::warn!("playback: anghami tracks cannot be played yet");
        // The receiver is gone only once the app has dropped this engine.
        self.0
            .send(PlaybackEvent::Unavailable {
                id: Some(id.clone()),
                cause: Unplayable::Failed,
            })
            .ok();
    }
}

impl Player for SilentPlayer {
    fn load(&self, track_id: &TrackId, _at: Duration, _seamless: bool) -> Result<()> {
        self.refuse(track_id);
        Ok(())
    }

    fn load_paused_at(&self, track_id: &TrackId, _at: Duration) -> Result<()> {
        self.refuse(track_id);
        Ok(())
    }

    fn preload(&self, _track_id: &TrackId, _segue: bool) -> Result<()> {
        Ok(())
    }

    fn play(&self) {}
    fn pause(&self) {}
    fn seek(&self, _position: Duration) {}
    fn set_gain(&self, _gain: f32) {}
}

#[async_trait]
impl PlaybackEvents for SilentEvents {
    async fn next(&mut self) -> Option<PlaybackEvent> {
        self.0.recv().await
    }
}
