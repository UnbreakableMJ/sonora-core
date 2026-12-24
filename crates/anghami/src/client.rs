// SPDX-FileCopyrightText: 2026 Mohamed Hammad
// SPDX-License-Identifier: GPL-3.0-or-later

//! The signed-in client: the catalog, search and the account's library.
//!
//! Lists that can hold any kind of thing name only a title, a subtitle and a picture, so songs
//! and albums found in one are looked up in batches for the rest.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use async_trait::async_trait;
use music::{
    Album, AlbumDetail, Artist, ArtistProfile, Credit, Found, MediaKind, MusicApi, Page, Pages,
    Playlist, PlaylistDetail, Plays, SavedArtist, SearchPart, SignInFailure, SignInProblem,
    Throttled, Track, UserProfile, distinct_covers, iso_8601_to_epoch, newest_first,
};
use reqwest::{RequestBuilder, StatusCode, Url};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use tokio::sync::RwLock;

use crate::auth::{self, App, Credentials};
use crate::lock;
use crate::wire::{
    AlbumInfo, AlbumResult, ArtistInfo, ArtistResult, Batch, Content, HistoryEntry, Id, Listing,
    PlaylistInfo, PlaylistPage, Song, SongResult, UserAnswer,
};

/// How many rows a page or a batch holds, the most the API takes for either.
const PAGE: usize = 100;
/// How many pages of one listing are read at most, so a server that never ends one cannot keep
/// the app asking. It allows for 50,000 rows.
const PAGES: usize = 500;
/// How many results of each kind a search asks for.
const RESULTS: usize = 50;
/// How many results a suggestion asks for, across all kinds.
const SUGGESTIONS: usize = 20;
/// How many pages may wait for the app to take them before the next is fetched.
const AHEAD: usize = 2;
const CONNECT: Duration = Duration::from_secs(10);
/// How long an answer may stand still before it is given up on.
const STALL: Duration = Duration::from_secs(30);

/// Held while a session is renewed. A refresh token may be good for one renewal only, so two
/// sessions of one account must not spend the same one.
static RENEWING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A change was asked of the account, and Anghami's API only reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadOnly;

/// A signed-in Anghami account. A clone shares the session.
#[derive(Clone)]
pub struct AnghamiClient {
    inner: Arc<Inner>,
}

struct Inner {
    http: reqwest::Client,
    app: App,
    credentials: RwLock<Credentials>,
    /// The sign-out count the sign-in was stored at, `None` until it is stored.
    generation: Mutex<Option<u64>>,
}

/// A kind of thing a search can find.
#[derive(Clone, Copy)]
enum Kind {
    Song,
    Album,
    Artist,
    Playlist,
}

#[derive(Deserialize)]
struct SongAnswer {
    song: Song,
}

#[derive(Deserialize)]
struct AlbumAnswer {
    album: AlbumInfo,
}

#[derive(Deserialize)]
struct ArtistAnswer {
    artist: ArtistInfo,
}

impl std::fmt::Display for ReadOnly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("anghami's api cannot change the library or playlists")
    }
}

impl std::error::Error for ReadOnly {}

impl std::fmt::Debug for AnghamiClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnghamiClient")
            .field("app", &self.inner.app)
            .finish_non_exhaustive()
    }
}

impl Kind {
    /// The kind as the API's `ContentType` names it.
    fn name(self) -> &'static str {
        match self {
            Self::Song => "CONTENT_TYPE_SONG",
            Self::Album => "CONTENT_TYPE_ALBUM",
            Self::Artist => "CONTENT_TYPE_ARTIST",
            Self::Playlist => "CONTENT_TYPE_PLAYLIST",
        }
    }
}

impl AnghamiClient {
    pub(crate) fn new(
        http: reqwest::Client,
        app: App,
        credentials: Credentials,
        generation: Option<u64>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                http,
                app,
                credentials: RwLock::new(credentials),
                generation: Mutex::new(generation),
            }),
        }
    }

    pub(crate) async fn credentials(&self) -> Credentials {
        self.inner.credentials.read().await.clone()
    }

    /// Notes that the sign-in is on disk, so renewals are kept from now on.
    pub(crate) fn stored_at(&self, generation: u64) {
        *lock(&self.inner.generation) = Some(generation);
    }

    /// The access token, renewed first when it is about to run out or when it is `rejected`, the
    /// token Anghami has just refused.
    async fn token(&self, rejected: Option<&str>) -> Result<String> {
        let usable = |credentials: &Credentials| {
            !credentials.stale() && rejected != Some(credentials.access_token.as_str())
        };
        {
            let credentials = self.inner.credentials.read().await;
            if usable(&credentials) {
                return Ok(credentials.access_token.clone());
            }
        }
        let _renewing = RENEWING.lock().await;
        let mut current = self.credentials().await;
        let generation = *lock(&self.inner.generation);
        if let Some(newer) =
            generation.and_then(|generation| auth::newer(&self.inner.app, generation, &current))
        {
            current = newer;
        }
        if !usable(&current) {
            current = auth::refresh(&self.inner.http, &self.inner.app, &current).await?;
            // The session carries on from memory when the disk is full or read-only.
            if let Some(generation) = generation
                && let Err(error) = auth::keep(generation, &current)
            {
                log::warn!("anghami: cannot keep the renewed session: {error:#}");
            }
        }
        let token = current.access_token.clone();
        *self.inner.credentials.write().await = current;
        Ok(token)
    }

    /// Sends the request `build` makes and reads its answer. A refused token is renewed once.
    async fn send<T: DeserializeOwned>(
        &self,
        build: impl Fn(&reqwest::Client) -> RequestBuilder,
    ) -> Result<T> {
        let mut token = self.token(None).await?;
        let mut renewed = false;
        loop {
            let response = build(&self.inner.http)
                .bearer_auth(&token)
                .send()
                .await
                .context(SignInFailure(SignInProblem::Network))?;
            let status = response.status();
            match status {
                _ if status.is_success() => {
                    return response
                        .json()
                        .await
                        .context("cannot read anghami's answer");
                }
                StatusCode::UNAUTHORIZED if !renewed => {
                    renewed = true;
                    token = self.token(Some(&token)).await?;
                }
                StatusCode::UNAUTHORIZED => {
                    return Err(SignInFailure(SignInProblem::Credentials))
                        .context("anghami refused the session");
                }
                StatusCode::TOO_MANY_REQUESTS => {
                    return Err(Throttled).context("anghami is asked too much for now");
                }
                _ if status.is_server_error() => {
                    return Err(SignInFailure(SignInProblem::Network))
                        .with_context(|| format!("anghami is unavailable for now ({status})"));
                }
                _ => bail!("anghami answered {status}"),
            }
        }
    }

    async fn get<T: DeserializeOwned>(&self, path: &[&str], query: &[(&str, &str)]) -> Result<T> {
        let mut url: Url = self.inner.app.url(path);
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        self.send(|http| http.get(url.clone())).await
    }

    /// One page of a listing, from `token` on, or the first when it is empty.
    async fn page<T: DeserializeOwned>(
        &self,
        path: &[&str],
        query: &[(&str, &str)],
        size: usize,
        token: &str,
    ) -> Result<T> {
        let size = size.to_string();
        let mut asked = query.to_vec();
        asked.push(("page_size", &size));
        if !token.is_empty() {
            asked.push(("page_token", token));
        }
        self.get(path, &asked).await
    }

    /// Every row of a listing.
    async fn all<T: DeserializeOwned>(
        &self,
        path: &[&str],
        query: &[(&str, &str)],
    ) -> Result<Vec<T>> {
        let mut rows = Vec::new();
        let mut token = String::new();
        for _ in 0..PAGES {
            let page: Listing<T> = self.page(path, query, PAGE, &token).await?;
            rows.extend(page.items);
            if ended(&token, &page.next_page_token) {
                return Ok(rows);
            }
            token = page.next_page_token;
        }
        log::warn!("anghami: a listing did not end after {PAGES} pages");
        Ok(rows)
    }

    /// A listing handed over a page at a time, with each page's rows read by `read`.
    fn paged<T, R, F>(
        &self,
        path: &'static [&'static str],
        query: &'static [(&'static str, &'static str)],
        read: impl Fn(Self, Vec<R>) -> F + Send + Sync + 'static,
    ) -> Pages<T>
    where
        T: Send + 'static,
        R: DeserializeOwned + Send,
        F: Future<Output = Result<Vec<T>>> + Send,
    {
        let (sink, pages) = tokio::sync::mpsc::channel(AHEAD);
        let client = self.clone();
        tokio::spawn(async move {
            let mut token = String::new();
            for _ in 0..PAGES {
                let turned = async {
                    let page: Listing<R> = client.page(path, query, PAGE, &token).await?;
                    let items = read(client.clone(), page.items).await?;
                    anyhow::Ok((items, page.next_page_token))
                };
                let (items, next) = match turned.await {
                    Ok(turned) => turned,
                    Err(error) => {
                        // Nobody is left to tell once the app has dropped the listing.
                        sink.send(Err(error)).await.ok();
                        return;
                    }
                };
                let sent = sink.send(Ok(Page { total: None, items })).await;
                if sent.is_err() || ended(&token, &next) {
                    return;
                }
                token = next;
            }
            log::warn!("anghami: a listing did not end after {PAGES} pages");
        });
        pages
    }

    /// Looks `ids` up at `path`, each once, in as few requests as the API allows. `field` is what
    /// the request calls its ids. An id Anghami cannot answer for is missing from the result.
    async fn batch<T: DeserializeOwned>(
        &self,
        path: &[&str],
        field: &str,
        ids: impl IntoIterator<Item = &str>,
    ) -> Result<HashMap<String, T>> {
        let mut seen = HashSet::new();
        let wanted: Vec<Id> = ids
            .into_iter()
            .filter(|id| !id.is_empty() && seen.insert(*id))
            .map(Id::new)
            .collect();
        let url = self.inner.app.url(path);
        let asked = wanted.chunks(PAGE).map(|ids| {
            let body = HashMap::from([(field, ids)]);
            let url = url.clone();
            async move {
                self.send::<Batch<T>>(|http| http.post(url.clone()).json(&body))
                    .await
            }
        });
        let answers = futures::future::try_join_all(asked).await?;
        Ok(answers
            .into_iter()
            .flat_map(|batch| batch.results)
            .collect())
    }

    async fn songs(&self, ids: impl IntoIterator<Item = &str>) -> Result<HashMap<String, Song>> {
        let found: HashMap<String, SongResult> = self
            .batch(&["v1", "music", "songs:batchGet"], "songIdList", ids)
            .await?;
        Ok(found
            .into_iter()
            .filter_map(|(id, found)| Some((id, found.song?)))
            .collect())
    }

    async fn albums(&self, ids: impl IntoIterator<Item = &str>) -> Result<HashMap<String, Album>> {
        let found: HashMap<String, AlbumResult> = self
            .batch(&["v1", "music", "albums:batchGet"], "albumIdList", ids)
            .await?;
        Ok(found
            .into_iter()
            .filter_map(|(id, found)| Some((id, found.album?.album())))
            .collect())
    }

    /// The albums `songs` name. A song is worth listing without its album's name, so failing to
    /// read them is no failure of the listing.
    async fn albums_of(&self, songs: impl IntoIterator<Item = &Song>) -> HashMap<String, Album> {
        let ids: Vec<&str> = songs
            .into_iter()
            .map(|song| song.album_id.value.as_str())
            .collect();
        self.albums(ids).await.unwrap_or_else(|error| {
            log::warn!("anghami: cannot name the albums of a listing: {error:#}");
            HashMap::new()
        })
    }

    async fn tracks(&self, songs: Vec<Song>) -> Vec<Track> {
        let albums = self.albums_of(&songs).await;
        songs.into_iter().map(|song| song.track(&albums)).collect()
    }

    /// The songs among `rows` as tracks, in their order, each beside what `rows` said with it.
    async fn tracks_among<T>(&self, rows: Vec<(Content, T)>) -> Result<Vec<(Track, T)>> {
        let ids: Vec<&str> = rows
            .iter()
            .filter_map(|(row, _)| Some(row.song_id.as_ref()?.value.as_str()))
            .collect();
        let songs = self.songs(ids).await?;
        let albums = self.albums_of(songs.values()).await;
        let known: HashMap<String, Track> = songs
            .into_iter()
            .map(|(id, song)| (id, song.track(&albums)))
            .collect();
        Ok(rows
            .into_iter()
            .filter_map(|(row, beside)| {
                let id = &row.song_id.as_ref()?.value;
                // The same song can be listed twice, so what was found stays for the next row.
                let track = known.get(id).cloned().or_else(|| row.track())?;
                Some((track, beside))
            })
            .collect())
    }

    async fn content_tracks(&self, rows: Vec<Content>) -> Result<Vec<Track>> {
        let rows = rows.into_iter().map(|row| (row, ())).collect();
        let tracks = self.tracks_among(rows).await?;
        Ok(tracks.into_iter().map(|(track, ())| track).collect())
    }

    async fn content_albums(&self, rows: Vec<Content>) -> Result<Vec<Album>> {
        let ids: Vec<&str> = rows
            .iter()
            .filter_map(|row| Some(row.album_id.as_ref()?.value.as_str()))
            .collect();
        let mut known = self.albums(ids).await?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let id = &row.album_id.as_ref()?.value;
                known.remove(id).or_else(|| row.album())
            })
            .collect())
    }

    /// The best matches of the given kinds, in Anghami's order.
    async fn find(&self, query: &str, kinds: &[Kind], size: usize) -> Result<Vec<Content>> {
        // The API refuses an empty query rather than finding nothing.
        if query.trim().is_empty() {
            return Ok(Vec::new());
        }
        let mut asked = vec![("q", query)];
        asked.extend(kinds.iter().map(|kind| ("types", kind.name())));
        let found: Listing<Content> = self
            .page(&["v1", "discovery", "search"], &asked, size, "")
            .await?;
        Ok(found.items)
    }

    async fn artist_info(&self, artist_id: &str) -> Result<ArtistInfo> {
        let answer: ArtistAnswer = self
            .get(&["v1", "music", "artists", artist_id], &[])
            .await
            .context("cannot load the anghami artist")?;
        Ok(answer.artist)
    }

    /// A playlist's header and all of its rows, songs or not.
    async fn playlist_rows(
        &self,
        playlist_id: &str,
    ) -> Result<(PlaylistInfo, Vec<Content>, Vec<String>)> {
        let path = ["v1", "playlists", playlist_id];
        let first: PlaylistPage = self.page(&path, &[], PAGE, "").await?;
        let header = first.playlist;
        let mut rows = first.rows.items;
        let mut token = String::new();
        let mut next = first.rows.next_page_token;
        for _ in 1..PAGES {
            if ended(&token, &next) {
                break;
            }
            token = next;
            let page: PlaylistPage = self.page(&path, &[], PAGE, &token).await?;
            rows.extend(page.rows.items);
            next = page.rows.next_page_token;
        }
        let (contents, added) = rows
            .into_iter()
            .map(|row| (row.content, row.added_at))
            .unzip();
        Ok((header, contents, added))
    }
}

#[async_trait]
impl MusicApi for AnghamiClient {
    /// The API names no page of its items on Anghami's website.
    fn share_url(&self, _kind: MediaKind, _id: &str) -> Option<String> {
        None
    }

    async fn profile(&self) -> Result<UserProfile> {
        let answer: UserAnswer = self
            .get(&["v1", "user", "me"], &[])
            .await
            .context("cannot load the anghami account")?;
        Ok(answer.user.profile())
    }

    async fn artist(&self, artist_id: &str) -> Result<Artist> {
        let top_path = ["v1", "music", "artists", artist_id, "top-tracks"];
        let albums_path = ["v1", "music", "artists", artist_id, "discography"];
        let (info, top, albums) = futures::try_join!(
            self.artist_info(artist_id),
            self.page::<Listing<Song>>(&top_path, &[], RESULTS, ""),
            self.all::<AlbumInfo>(&albums_path, &[]),
        )?;
        let (followers, monthly_listeners) = (info.follower_count, info.monthly_listeners);
        let (name, biography, cover_large) = info.portrait();
        Ok(Artist {
            name,
            cover_large,
            biography,
            followers,
            monthly_listeners,
            top_tracks: self.tracks(top.items).await,
            albums: newest_first(albums.into_iter().map(AlbumInfo::album).collect()),
            ..Artist::default()
        })
    }

    async fn artist_profile(&self, artist_id: &str) -> Result<ArtistProfile> {
        let (name, biography, cover_large) = self.artist_info(artist_id).await?.portrait();
        Ok(ArtistProfile {
            name,
            cover_large,
            biography,
        })
    }

    async fn artist_images(&self, ids: Vec<String>) -> Result<HashMap<String, String>> {
        let found: HashMap<String, ArtistResult> = self
            .batch(
                &["v1", "music", "artists:batchGet"],
                "artistIdList",
                ids.iter().map(String::as_str),
            )
            .await?;
        Ok(found
            .into_iter()
            .filter_map(|(id, found)| Some((id, found.artist?.picture()?)))
            .collect())
    }

    async fn saved_tracks(&self) -> Result<Vec<Track>> {
        gather(self.saved_tracks_paged().await?).await
    }

    async fn saved_tracks_paged(&self) -> Result<Pages<Track>> {
        Ok(self.paged(
            &["v1", "library", "likes"],
            &[("content_type", "LIKEABLE_CONTENT_TYPE_SONG")],
            |client, rows| async move { client.content_tracks(rows).await },
        ))
    }

    async fn set_track_saved(&self, _track_id: &str, _saved: bool) -> Result<()> {
        Err(ReadOnly.into())
    }

    async fn track(&self, track_id: &str) -> Result<Track> {
        let answer: SongAnswer = self
            .get(&["v1", "music", "songs", track_id], &[])
            .await
            .context("cannot load the anghami song")?;
        let albums = self.albums_of([&answer.song]).await;
        Ok(answer.song.track(&albums))
    }

    /// The API credits nobody beyond a song's artists.
    async fn credits(&self, _track_id: &str) -> Result<Vec<Credit>> {
        Ok(Vec::new())
    }

    async fn tracks_by_id(&self, ids: &[String]) -> Result<HashMap<String, Track>> {
        let songs = self.songs(ids.iter().map(String::as_str)).await?;
        let albums = self.albums_of(songs.values()).await;
        Ok(songs
            .into_iter()
            .map(|(id, song)| (id, song.track(&albums)))
            .collect())
    }

    async fn recently_played(&self) -> Result<Vec<Track>> {
        Ok(self.recently_played_page(None).await?.tracks)
    }

    async fn recently_played_page(&self, from: Option<&str>) -> Result<Plays> {
        let from = from.unwrap_or_default();
        let page: Listing<HistoryEntry> = self
            .page(
                &["v1", "library", "history"],
                &[("content_type", Kind::Song.name())],
                PAGE,
                from,
            )
            .await
            .context("cannot load the anghami history")?;
        let next = page.next_page_token;
        let rows = page
            .items
            .into_iter()
            .map(|entry| (entry.content, entry.played_at))
            .collect();
        let tracks = self.tracks_among(rows).await?;
        Ok(Plays {
            tracks: tracks.into_iter().map(dated).collect(),
            next: (!ended(from, &next)).then_some(next),
            dated: true,
        })
    }

    async fn playlists(&self) -> Result<Vec<Playlist>> {
        let playlists: Vec<PlaylistInfo> = self
            .all(&["v1", "playlists"], &[])
            .await
            .context("cannot load the anghami playlists")?;
        Ok(playlists.into_iter().map(PlaylistInfo::playlist).collect())
    }

    async fn create_playlist(&self, _name: &str) -> Result<String> {
        Err(ReadOnly.into())
    }

    async fn rename_playlist(&self, _playlist_id: &str, _name: &str) -> Result<()> {
        Err(ReadOnly.into())
    }

    async fn delete_playlist(&self, _playlist_id: &str) -> Result<()> {
        Err(ReadOnly.into())
    }

    async fn remove_playlist_from_library(&self, _playlist_id: &str) -> Result<()> {
        Err(ReadOnly.into())
    }

    async fn add_playlist_to_library(&self, _playlist_id: &str) -> Result<()> {
        Err(ReadOnly.into())
    }

    async fn add_track_to_playlist(&self, _playlist_id: &str, _track_id: &str) -> Result<()> {
        Err(ReadOnly.into())
    }

    async fn remove_track_from_playlist(&self, _playlist_id: &str, _track_id: &str) -> Result<()> {
        Err(ReadOnly.into())
    }

    async fn saved_albums(&self) -> Result<Vec<Album>> {
        gather(self.saved_albums_paged().await?).await
    }

    async fn saved_albums_paged(&self) -> Result<Pages<Album>> {
        Ok(self.paged(
            &["v1", "library", "likes"],
            &[("content_type", "LIKEABLE_CONTENT_TYPE_ALBUM")],
            |client, rows| async move { client.content_albums(rows).await },
        ))
    }

    async fn set_album_saved(&self, _album_id: &str, _saved: bool) -> Result<()> {
        Err(ReadOnly.into())
    }

    async fn saved_artists(&self) -> Result<Vec<SavedArtist>> {
        gather(self.saved_artists_paged().await?).await
    }

    async fn saved_artists_paged(&self) -> Result<Pages<SavedArtist>> {
        Ok(self.paged(
            &["v1", "library", "following", "artists"],
            &[],
            |_, rows: Vec<Content>| async move {
                Ok(rows.into_iter().filter_map(Content::artist).collect())
            },
        ))
    }

    async fn set_artist_saved(&self, _artist_id: &str, _saved: bool) -> Result<()> {
        Err(ReadOnly.into())
    }

    async fn album(&self, album_id: &str) -> Result<AlbumDetail> {
        let path = ["v1", "music", "albums", album_id];
        let tracks_path = ["v1", "music", "albums", album_id, "tracks"];
        let (answer, songs) = futures::try_join!(
            self.get::<AlbumAnswer>(&path, &[]),
            self.all::<Song>(&tracks_path, &[]),
        )
        .context("cannot load the anghami album")?;
        let album = answer.album.album();
        let albums = HashMap::from([(album_id.to_owned(), album)]);
        let tracks = songs.into_iter().map(|song| song.track(&albums)).collect();
        Ok(AlbumDetail {
            album: albums.into_values().next().unwrap_or_default(),
            tracks,
            release_at: None,
        })
    }

    async fn album_tracks(&self, album_id: &str) -> Result<Vec<Track>> {
        Ok(self.album(album_id).await?.tracks)
    }

    async fn playlist(&self, playlist_id: &str) -> Result<PlaylistDetail> {
        let (header, contents, added) = self
            .playlist_rows(playlist_id)
            .await
            .context("cannot load the anghami playlist")?;
        let rows = contents.into_iter().zip(added).collect();
        let tracks = self.tracks_among(rows).await?;
        Ok(PlaylistDetail {
            playlist: header.playlist(),
            tracks: tracks.into_iter().map(dated).collect(),
            continuation: None,
        })
    }

    async fn playlist_tracks(&self, playlist_id: &str) -> Result<Vec<Track>> {
        Ok(self.playlist(playlist_id).await?.tracks)
    }

    async fn playlist_covers(&self, playlist_id: &str, wanted: usize) -> Result<Vec<String>> {
        // The first page is enough for a mosaic of a few covers.
        let page: PlaylistPage = self
            .page(&["v1", "playlists", playlist_id], &[], PAGE, "")
            .await?;
        let rows = page.rows.items.into_iter().map(|row| row.content);
        let tracks: Vec<Track> = rows.filter_map(Content::track).collect();
        Ok(distinct_covers(&tracks, wanted))
    }

    async fn search(&self, query: &str) -> Result<Vec<Track>> {
        let found = self.find(query, &[Kind::Song], RESULTS).await?;
        self.content_tracks(found).await
    }

    async fn search_albums(&self, query: &str) -> Result<Vec<Album>> {
        let found = self.find(query, &[Kind::Album], RESULTS).await?;
        self.content_albums(found).await
    }

    async fn search_playlists(&self, query: &str) -> Result<Vec<Playlist>> {
        let found = self.find(query, &[Kind::Playlist], RESULTS).await?;
        Ok(found.into_iter().filter_map(Content::playlist).collect())
    }

    async fn search_artists(&self, query: &str) -> Result<Vec<SavedArtist>> {
        let found = self.find(query, &[Kind::Artist], RESULTS).await?;
        Ok(found.into_iter().filter_map(Content::artist).collect())
    }

    /// One search across every kind, where the search page makes one for each, since this runs
    /// while the listener types and the API limits how often it is asked.
    async fn suggest(&self, query: &str, _: tokio::sync::mpsc::Sender<SearchPart>) -> Found {
        let kinds = [Kind::Song, Kind::Album, Kind::Artist, Kind::Playlist];
        let rows = match self.find(query, &kinds, SUGGESTIONS).await {
            Ok(rows) => rows,
            Err(error) => return Found::failed(error),
        };
        let (tracks, albums) = futures::join!(
            self.content_tracks(rows.clone()),
            self.content_albums(rows.clone()),
        );
        Found {
            tracks,
            albums,
            artists: Ok(rows.iter().cloned().filter_map(Content::artist).collect()),
            playlists: Ok(rows.into_iter().filter_map(Content::playlist).collect()),
            mixed: None,
        }
    }
}

pub(crate) fn http() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(agent::named())
        .connect_timeout(CONNECT)
        .read_timeout(STALL)
        .build()
        .context("cannot build the anghami http client")
}

/// Whether a listing is over: `next` names no page, or the page `token` named already.
fn ended(token: &str, next: &str) -> bool {
    next.is_empty() || next == token
}

/// Dates a track with when it was added or played, as an ISO 8601 stamp.
fn dated((mut track, at): (Track, String)) -> Track {
    track.added_at = iso_8601_to_epoch(Some(&at));
    track
}

/// Every row of a paged listing at once.
async fn gather<T>(mut pages: Pages<T>) -> Result<Vec<T>> {
    let mut rows = Vec::new();
    while let Some(page) = pages.recv().await {
        rows.extend(page?.items);
    }
    Ok(rows)
}
