// SPDX-FileCopyrightText: 2026 Mohamed Hammad
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the API sends, as its OpenAPI document describes it, and what each of it is to Sonora.
//!
//! The answers follow the JSON form of protocol buffers, so a field at its default value may be
//! left out and a 64-bit number is written as text.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use music::{
    Album, ArtistRef, ItemId, Playlist, ReleaseDate, ReleaseType, SavedArtist, Track, TrackId,
    UserProfile, iso_8601_to_epoch,
};
use serde::{Deserialize, Deserializer, Serialize};

/// Whether tracks can be played. Playback is not written yet, and a track listed as playable
/// would only fail once pressed.
const PLAYABLE: bool = false;

/// The width a cover is drawn at in lists, at twice the logical size of the largest.
const COVER: u32 = 320;

/// An id, which the API wraps in an object of its own kind.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) struct Id {
    #[serde(default)]
    pub value: String,
}

/// A text in the language asked for, beside the one it was written in.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct Text {
    value: String,
    original_value: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Image {
    url: String,
    width: u32,
}

/// One page of any listing. Every endpoint names its rows differently, and no answer carries
/// two of the names.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Listing<T> {
    #[serde(
        default = "Vec::new",
        alias = "albums",
        alias = "entries",
        alias = "playlists",
        alias = "results",
        alias = "tracks"
    )]
    pub items: Vec<T>,
    /// Empty on the last page.
    #[serde(default)]
    pub next_page_token: String,
}

/// The rows of a playlist and the playlist they belong to.
#[derive(Debug, Deserialize)]
pub(crate) struct PlaylistPage {
    pub playlist: PlaylistInfo,
    #[serde(flatten)]
    pub rows: Listing<PlaylistItem>,
}

/// Answers of a batch lookup by the id they were asked for.
#[derive(Debug, Deserialize)]
pub(crate) struct Batch<T> {
    #[serde(default = "HashMap::new")]
    pub results: HashMap<String, T>,
}

/// One answer of a batch lookup, holding nothing for an id that could not be read.
#[derive(Debug, Deserialize)]
pub(crate) struct SongResult {
    pub song: Option<Song>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AlbumResult {
    pub album: Option<AlbumInfo>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ArtistResult {
    pub artist: Option<ArtistInfo>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UserAnswer {
    pub user: User,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct User {
    id: Id,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    avatar: Image,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Song {
    pub id: Id,
    #[serde(default)]
    title: Text,
    #[serde(default)]
    artists: Vec<Credited>,
    #[serde(default)]
    pub album_id: Id,
    #[serde(default)]
    duration_ms: u64,
    #[serde(default)]
    track_number: u32,
    #[serde(default)]
    disc_number: u32,
    #[serde(default)]
    release_date: String,
    #[serde(default)]
    genres: Vec<String>,
    #[serde(default)]
    is_explicit: bool,
    #[serde(default)]
    isrc: String,
    #[serde(default)]
    popularity: u32,
    #[serde(default)]
    artwork: Vec<Image>,
}

/// An artist as a song or an album credits them.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Credited {
    id: Id,
    name: Text,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AlbumInfo {
    id: Id,
    #[serde(default)]
    title: Text,
    #[serde(default)]
    artists: Vec<Credited>,
    #[serde(default)]
    album_type: String,
    #[serde(default)]
    release_date: String,
    #[serde(default)]
    track_count: u32,
    #[serde(default)]
    artwork: Vec<Image>,
    #[serde(default)]
    label: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ArtistInfo {
    #[serde(default)]
    name: Text,
    #[serde(default)]
    bio: Text,
    #[serde(default, deserialize_with = "count")]
    pub follower_count: Option<u64>,
    #[serde(default, deserialize_with = "count")]
    pub monthly_listeners: Option<u64>,
    #[serde(default)]
    artwork: Vec<Image>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PlaylistInfo {
    id: Id,
    #[serde(default)]
    name: Text,
    #[serde(default)]
    visibility: String,
    #[serde(default)]
    owner_id: Id,
    #[serde(default)]
    owner_name: String,
    #[serde(default)]
    cover_artwork: Image,
    #[serde(default)]
    item_count: u32,
    #[serde(default)]
    updated_at: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PlaylistItem {
    #[serde(default)]
    pub content: Content,
    #[serde(default)]
    pub added_at: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HistoryEntry {
    #[serde(default)]
    pub content: Content,
    #[serde(default)]
    pub played_at: String,
}

/// A row of a listing that can hold any kind of thing. Exactly one of the ids is set. The kinds
/// Sonora has no place for, which are all video, are left unread and match none of them.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct Content {
    pub song_id: Option<Id>,
    pub album_id: Option<Id>,
    pub artist_id: Option<Id>,
    pub playlist_id: Option<Id>,
    title: String,
    subtitle: String,
    artwork: Artwork,
}

/// The one picture of a [`Content`], shared by every track that falls back on it.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Artwork {
    url: String,
}

impl Id {
    pub fn new(value: &str) -> Self {
        Self {
            value: value.to_owned(),
        }
    }

    fn item(&self) -> Option<ItemId> {
        (!self.value.is_empty()).then(|| ItemId::provider(&self.value))
    }
}

impl Text {
    /// The text to show, which is the original where nothing was resolved for the language.
    fn shown(self) -> String {
        match self.value.is_empty() {
            true => self.original_value,
            false => self.value,
        }
    }
}

impl User {
    pub fn profile(self) -> UserProfile {
        UserProfile {
            id: self.id.value,
            display_name: self.display_name,
            avatar: filled(self.avatar.url),
        }
    }
}

impl Song {
    /// The song as a track. The API names a song's album by id alone, so `albums` supplies the
    /// rest where it holds that album.
    pub fn track(self, albums: &HashMap<String, Album>) -> Track {
        let album = albums.get(&self.album_id.value);
        let artists = credits(self.artists);
        let mut track = Track {
            name: self.title.shown(),
            playable: PLAYABLE,
            artists: names(&artists).into(),
            artist_refs: artists.into(),
            album: album.map_or_else(Arc::default, |album| album.name.as_str().into()),
            album_artist: album.map_or_else(Arc::default, |album| album.artists.as_str().into()),
            album_id: self.album_id.item(),
            cover: cover(&self.artwork, COVER)
                .or_else(|| album?.cover.clone())
                .map(Into::into),
            duration: Duration::from_millis(self.duration_ms),
            release_date: ReleaseDate::parse(&self.release_date),
            popularity: self.popularity,
            explicit: self.is_explicit,
            track_number: self.track_number,
            disc_number: self.disc_number,
            genres: self.genres,
            id: Some(TrackId::Provider(self.id.value)),
            ..Track::default()
        };
        if let Some(isrc) = filled(self.isrc) {
            track.meta.edit(|meta| meta.isrc = Some(isrc));
        }
        track
    }
}

impl AlbumInfo {
    pub fn album(self) -> Album {
        let artists = credits(self.artists);
        let release_date = ReleaseDate::parse(&self.release_date);
        Album {
            id: ItemId::provider(&self.id.value),
            name: self.title.shown(),
            artists: names(&artists),
            artist_refs: artists,
            cover: cover(&self.artwork, COVER),
            cover_large: cover(&self.artwork, u32::MAX),
            release_type: match self.album_type.as_str() {
                "ALBUM_TYPE_SINGLE" => ReleaseType::Single,
                "ALBUM_TYPE_COMPILATION" => ReleaseType::Compilation,
                "ALBUM_TYPE_EP" => ReleaseType::Ep,
                _ => ReleaseType::Album,
            },
            year: release_date
                .and_then(|date| i32::try_from(date.year()).ok())
                .unwrap_or_default(),
            track_count: self.track_count,
            release_date,
            label: self.label,
            ..Album::default()
        }
    }
}

impl ArtistInfo {
    /// The artist's name, biography and largest picture.
    pub fn portrait(self) -> (String, Option<String>, Option<String>) {
        let picture = cover(&self.artwork, u32::MAX);
        (self.name.shown(), filled(self.bio.shown()), picture)
    }

    pub fn picture(&self) -> Option<String> {
        cover(&self.artwork, COVER)
    }
}

impl PlaylistInfo {
    /// The playlist as Sonora lists it. It is never `owned`, even by the listener who made it,
    /// since that is what offers renaming, deleting and filling it, and the API does none.
    pub fn playlist(self) -> Playlist {
        Playlist {
            id: ItemId::provider(&self.id.value),
            name: self.name.shown(),
            owner: self.owner_name,
            owner_id: self.owner_id.value,
            public: self.visibility == "PLAYLIST_VISIBILITY_PUBLIC",
            cover: filled(self.cover_artwork.url),
            track_count: self.item_count,
            modified_at: iso_8601_to_epoch(Some(&self.updated_at)),
            read_only: true,
            ..Playlist::default()
        }
    }
}

impl Content {
    /// A track out of what the row alone says, for a song the lookup had no answer for.
    pub fn track(self) -> Option<Track> {
        Some(Track {
            id: Some(TrackId::Provider(self.song_id?.value)),
            name: self.title,
            playable: PLAYABLE,
            artist_refs: Arc::new([ArtistRef {
                name: self.subtitle.clone(),
                ..ArtistRef::default()
            }]),
            artists: self.subtitle.into(),
            cover: filled(self.artwork.url).map(Into::into),
            ..Track::default()
        })
    }

    /// An album out of what the row alone says.
    pub fn album(self) -> Option<Album> {
        let cover = filled(self.artwork.url);
        Some(Album {
            id: self.album_id?.item()?,
            name: self.title,
            artists: self.subtitle,
            cover_large: cover.clone(),
            cover,
            ..Album::default()
        })
    }

    pub fn artist(self) -> Option<SavedArtist> {
        Some(SavedArtist {
            id: self.artist_id?.item()?,
            name: self.title,
            cover: filled(self.artwork.url),
            added_at: None,
        })
    }

    pub fn playlist(self) -> Option<Playlist> {
        Some(Playlist {
            id: self.playlist_id?.item()?,
            name: self.title,
            owner: self.subtitle,
            cover: filled(self.artwork.url),
            read_only: true,
            ..Playlist::default()
        })
    }
}

/// The smallest picture that covers `edge` pixels, or the widest where none does.
fn cover(images: &[Image], edge: u32) -> Option<String> {
    let usable = || images.iter().filter(|image| !image.url.is_empty());
    usable()
        .filter(|image| image.width >= edge)
        .min_by_key(|image| image.width)
        .or_else(|| usable().max_by_key(|image| image.width))
        .map(|image| image.url.clone())
}

fn credits(artists: Vec<Credited>) -> Vec<ArtistRef> {
    artists
        .into_iter()
        .map(|artist| ArtistRef {
            id: artist.id.item(),
            name: artist.name.shown(),
            channel: false,
        })
        .collect()
}

fn names(artists: &[ArtistRef]) -> String {
    let names: Vec<&str> = artists.iter().map(|artist| artist.name.as_str()).collect();
    names.join(", ")
}

fn filled(text: String) -> Option<String> {
    (!text.is_empty()).then_some(text)
}

/// Reads a 64-bit count, which arrives as text, though a plain number is as valid.
fn count<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u64>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Count {
        Text(String),
        Number(u64),
    }
    Ok(match Option::<Count>::deserialize(deserializer)? {
        Some(Count::Text(text)) => text.parse().ok(),
        Some(Count::Number(number)) => Some(number),
        None => None,
    })
}
