// SPDX-FileCopyrightText: 2026 Mohamed Hammad
// SPDX-License-Identifier: GPL-3.0-or-later

//! The client and the sign-in against a server of the test's own. Its answers are written from
//! the OpenAPI document, since nobody can record real ones without a client id.

use std::sync::{Arc, Mutex};

use music::{MediaKind, MusicApi as _, SignInFailure, SignInProblem, Throttled};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};

use crate::auth::{self, App, Credentials};
use crate::client::{AnghamiClient, ReadOnly, http};
use crate::lock;

/// What the client asked: the method and the target, the token it carried, and the body.
#[derive(Clone, Debug)]
struct Asked {
    line: String,
    bearer: String,
    body: Value,
}

struct Server {
    base: String,
    asked: Arc<Mutex<Vec<Asked>>>,
}

impl Server {
    /// Serves whatever `answer` makes of each request, as a status and a JSON body.
    async fn start(answer: impl Fn(&Asked) -> (u16, Value) + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
        let base = format!("http://{}", listener.local_addr().expect("an address"));
        let asked = Arc::new(Mutex::new(Vec::new()));
        let answer = Arc::new(answer);
        let seen = asked.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (seen, answer) = (seen.clone(), answer.clone());
                tokio::spawn(async move { serve(stream, &seen, &*answer).await });
            }
        });
        Self { base, asked }
    }

    fn app(&self, redirect: &str) -> App {
        App::new("sonora".to_owned(), redirect, &self.base).expect("a valid client")
    }

    fn client(&self) -> AnghamiClient {
        provide_crypto();
        let app = self.app("http://127.0.0.1:1/anghami");
        let credentials = Credentials {
            access_token: "access-1".to_owned(),
            refresh_token: "refresh-1".to_owned(),
            expires_at: u64::MAX,
            client_id: "sonora".to_owned(),
        };
        AnghamiClient::new(http().expect("a client"), app, credentials, None)
    }

    fn asked(&self) -> Vec<Asked> {
        lock(&self.asked).clone()
    }
}

async fn serve(
    stream: TcpStream,
    seen: &Mutex<Vec<Asked>>,
    answer: &(dyn Fn(&Asked) -> (u16, Value) + Send + Sync),
) {
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    stream.read_line(&mut line).await.expect("a request");
    let (mut length, mut bearer) = (0, String::new());
    loop {
        let mut header = String::new();
        stream.read_line(&mut header).await.expect("a header");
        let Some((name, value)) = header.trim().split_once(": ") else {
            break;
        };
        match name.to_ascii_lowercase().as_str() {
            "content-length" => length = value.parse().expect("a length"),
            "authorization" => bearer = value.trim_start_matches("Bearer ").to_owned(),
            _ => {}
        }
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.expect("a body");
    let asked = Asked {
        line: line.trim_end_matches(" HTTP/1.1\r\n").to_owned(),
        bearer,
        body: serde_json::from_slice(&body).unwrap_or_default(),
    };
    let (status, body) = answer(&asked);
    lock(seen).push(asked);
    let body = body.to_string();
    let head = format!(
        "HTTP/1.1 {status} Status\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all((head + &body).as_bytes())
        .await
        .expect("an answer sent");
}

/// Reqwest is built without a crypto provider, so a client made before one is installed panics.
fn provide_crypto() {
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
}

fn song(id: &str, title: &str) -> Value {
    json!({
        "id": {"value": id}, "title": {"value": title, "originalValue": "أصلي"},
        "artists": [{"id": {"value": "7"}, "name": {"value": "Fairuz"}},
                    {"id": {"value": "8"}, "name": {"originalValue": "زياد"}}],
        "albumId": {"value": "90"}, "durationMs": 201_500, "trackNumber": 3,
        "releaseDate": "1999-05-01", "isExplicit": true, "isrc": "LBA019900001",
        "artwork": [{"url": "small", "width": 100}, {"url": "right", "width": 400},
                    {"url": "huge", "width": 2000}]
    })
}

fn album() -> Value {
    json!({
        "id": {"value": "90"}, "title": {"value": "Wahdon"}, "albumType": "ALBUM_TYPE_EP",
        "artists": [{"id": {"value": "7"}, "name": {"value": "Fairuz"}}],
        "releaseDate": "1979", "trackCount": 2, "label": "Relax-In"
    })
}

/// The catalog lookups every listing leads to. Song 404 is one Anghami cannot answer for.
fn lookups(asked: &Asked) -> Option<(u16, Value)> {
    let results = |field: &str, read: &dyn Fn(&str) -> Value| {
        let ids = asked.body[field].as_array().expect("typed ids");
        let found = ids.iter().map(|id| {
            let id = id["value"].as_str().expect("an id");
            (id.to_owned(), read(id))
        });
        (
            200,
            json!({"results": found.collect::<serde_json::Map<_, _>>()}),
        )
    };
    match asked.line.as_str() {
        "POST /v1/music/songs:batchGet" => Some(results("songIdList", &|id| match id {
            "404" => json!({"error": {"code": "ERROR_CODE_NOT_FOUND"}}),
            _ => json!({"song": song(id, &format!("Song {id}"))}),
        })),
        "POST /v1/music/albums:batchGet" => {
            Some(results("albumIdList", &|_| json!({"album": album()})))
        }
        _ => None,
    }
}

#[tokio::test]
async fn liked_songs_are_read_to_the_last_page_and_filled_in_from_the_catalog() {
    let server = Server::start(|asked| {
        lookups(asked).unwrap_or_else(|| match asked.line.contains("page_token=two") {
            false => (
                200,
                json!({"items": [{"songId": {"value": "1"}, "title": "Row"}],
                                  "nextPageToken": "two"}),
            ),
            true => (
                200,
                json!({"items": [
                {"songId": {"value": "404"}, "title": "Gone", "subtitle": "Someone"},
                {"movieId": {"value": "5"}, "title": "A film"}]}),
            ),
        })
    })
    .await;
    let tracks = server.client().saved_tracks().await.expect("liked songs");
    let names: Vec<&str> = tracks.iter().map(|track| track.name.as_str()).collect();
    // The film is left out, and the song the catalog lost keeps what its row said.
    assert_eq!(names, ["Song 1", "Gone"]);
    assert_eq!(&*tracks[1].artists, "Someone");

    let track = &tracks[0];
    assert_eq!(&*track.artists, "Fairuz, زياد");
    assert_eq!((&*track.album, &*track.album_artist), ("Wahdon", "Fairuz"));
    assert_eq!(track.duration.as_millis(), 201_500);
    assert_eq!(track.cover.as_deref(), Some("right"));
    assert_eq!(track.meta.isrc.as_deref(), Some("LBA019900001"));
    assert!(track.explicit && !track.playable);
    assert_eq!(
        server.asked()[0].line,
        "GET /v1/library/likes?content_type=LIKEABLE_CONTENT_TYPE_SONG&page_size=100"
    );
}

#[tokio::test]
async fn a_failing_page_reaches_the_listing_as_an_error() {
    let server = Server::start(|asked| {
        lookups(asked).unwrap_or_else(|| match asked.line.contains("page_token") {
            false => (200, json!({"items": [], "nextPageToken": "two"})),
            true => (429, json!({"message": "slow down"})),
        })
    })
    .await;
    let error = server.client().saved_albums().await.expect_err("a refusal");
    assert!(error.is::<Throttled>(), "{error:#}");
}

#[tokio::test]
async fn a_listing_that_repeats_its_token_ends() {
    let server = Server::start(|_| {
        (
            200,
            json!({"playlists": [{"id": {"value": "p"}, "name": {"value": "Mine"}}],
                     "nextPageToken": "same"}),
        )
    })
    .await;
    let playlists = server.client().playlists().await.expect("playlists");
    assert_eq!(playlists.len(), 2);
    assert!(!playlists[0].takes_tracks() && !playlists[0].owned);
}

#[tokio::test]
async fn searches_ask_for_one_kind_and_suggestions_for_all_at_once() {
    let server = Server::start(|asked| {
        lookups(asked).unwrap_or_else(|| {
            (
                200,
                json!({"results": [
                {"playlistId": {"value": "p"}, "title": "Mix", "subtitle": "Anghami"},
                {"albumId": {"value": "90"}, "title": "Row"},
                {"artistId": {"value": "7"}, "title": "Fairuz", "artwork": {"url": "face"}},
                {"songId": {"value": "1"}, "title": "Row"}]}),
            )
        })
    })
    .await;
    let client = server.client();
    let (sink, _parts) = tokio::sync::mpsc::channel(4);
    let found = client.suggest("فيروز & co", sink).await;
    assert_eq!(found.tracks.expect("songs")[0].name, "Song 1");
    assert_eq!(found.albums.expect("albums")[0].name, "Wahdon");
    assert_eq!(
        found.artists.expect("artists")[0].cover.as_deref(),
        Some("face")
    );
    assert_eq!(found.playlists.expect("playlists")[0].owner, "Anghami");
    let line = &server.asked()[0].line;
    assert!(
        line.contains("%26+co&types=CONTENT_TYPE_SONG&types=CONTENT_TYPE_ALBUM"),
        "{line}"
    );

    let before = server.asked().len();
    client.search_artists("x").await.expect("artists");
    assert!(
        server.asked()[before]
            .line
            .contains("q=x&types=CONTENT_TYPE_ARTIST&")
    );
    // The API refuses an empty query, so none is sent.
    let before = server.asked().len();
    assert!(client.search("  ").await.expect("nothing").is_empty());
    assert_eq!(server.asked().len(), before);
}

#[tokio::test]
async fn an_album_page_dates_and_names_its_tracks() {
    let server = Server::start(|asked| match asked.line.contains("/tracks?") {
        true => (200, json!({"tracks": [song("1", "One"), song("2", "Two")]})),
        false => (200, json!({"album": album()})),
    })
    .await;
    let detail = server.client().album("90").await.expect("an album");
    assert_eq!(
        (detail.album.year, detail.album.label.as_str()),
        (1979, "Relax-In")
    );
    assert_eq!(detail.album.release_type, music::ReleaseType::Ep);
    assert_eq!(detail.tracks.len(), 2);
    assert_eq!(&*detail.tracks[1].album, "Wahdon");
    // One request for the album and one for its songs: the album is already known.
    assert_eq!(server.asked().len(), 2);
}

#[tokio::test]
async fn a_playlist_keeps_its_order_repeats_and_dates() {
    let server = Server::start(|asked| {
        let row = |id: &str| {
            json!({"content": {"songId": {"value": id}},
                                    "addedAt": "1970-01-02T00:00:00Z"})
        };
        lookups(asked).unwrap_or_else(|| {
            let (rows, next) = match asked.line.contains("page_token") {
                false => (json!([row("2"), row("1")]), "two"),
                true => (json!([row("2")]), ""),
            };
            (
                200,
                json!({"playlist": {"id": {"value": "a/b"}, "name": {"value": "Mine"},
                                      "itemCount": 3},
                         "items": rows, "nextPageToken": next}),
            )
        })
    })
    .await;
    let detail = server.client().playlist("a/b").await.expect("a playlist");
    let names: Vec<&str> = detail
        .tracks
        .iter()
        .map(|track| track.name.as_str())
        .collect();
    assert_eq!(names, ["Song 2", "Song 1", "Song 2"]);
    assert_eq!(detail.tracks[0].added_at, Some(86_400));
    assert_eq!(detail.playlist.name, "Mine");
    // The id is one segment of the path however it is spelled.
    assert!(
        server.asked()[0]
            .line
            .starts_with("GET /v1/playlists/a%2Fb?")
    );
}

#[tokio::test]
async fn an_artist_page_reads_counts_written_as_text() {
    let server = Server::start(|asked| {
        lookups(asked).unwrap_or_else(|| {
            let line = asked.line.as_str();
            if line.contains("top-tracks") {
                (200, json!({"tracks": [song("1", "One")]}))
            } else if line.contains("discography") {
                (200, json!({"albums": [album()]}))
            } else {
                (
                    200,
                    json!({"artist": {"id": {"value": "7"}, "name": {"value": "Fairuz"},
                    "bio": {"value": "Singer"}, "followerCount": "9007199254740993",
                    "monthlyListeners": 12}}),
                )
            }
        })
    })
    .await;
    let artist = server.client().artist("7").await.expect("an artist");
    assert_eq!(artist.followers, Some(9_007_199_254_740_993));
    assert_eq!(artist.monthly_listeners, Some(12));
    assert_eq!((artist.top_tracks.len(), artist.albums.len()), (1, 1));
}

#[tokio::test]
async fn history_hands_back_the_page_after_it() {
    let server = Server::start(|asked| {
        lookups(asked).unwrap_or_else(|| {
            (
                200,
                json!({"entries": [{"content": {"songId": {"value": "1"}},
                                      "playedAt": "1970-01-01T00:01:00Z"}],
                         "nextPageToken": "older"}),
            )
        })
    })
    .await;
    let client = server.client();
    let plays = client.recently_played_page(None).await.expect("plays");
    assert_eq!(plays.tracks[0].added_at, Some(60));
    assert_eq!(plays.next.as_deref(), Some("older"));
    let older = client
        .recently_played_page(Some("older"))
        .await
        .expect("more");
    assert_eq!(older.next, None, "the same token again is the end");
}

#[tokio::test]
async fn more_ids_than_a_batch_holds_are_asked_for_in_several() {
    let server = Server::start(|asked| lookups(asked).expect("only lookups")).await;
    let mut ids: Vec<String> = (0..101).map(|id| id.to_string()).collect();
    ids.push("0".to_owned());
    let found = server.client().tracks_by_id(&ids).await.expect("tracks");
    assert_eq!(found.len(), 101);
    let mut sizes: Vec<usize> = server
        .asked()
        .iter()
        .filter_map(|asked| Some(asked.body["songIdList"].as_array()?.len()))
        .collect();
    sizes.sort_unstable();
    assert_eq!(sizes, [1, 100]);
}

#[tokio::test]
async fn a_refused_token_is_renewed_once() {
    let server = Server::start(|asked| match (asked.line.as_str(), asked.bearer.as_str()) {
        ("POST /v1/auth/token/refresh", _) => (
            200,
            json!({"token": {"accessToken": "access-2", "expiresIn": 3600}}),
        ),
        (_, "access-2") => (
            200,
            json!({"user": {"id": {"value": "u"}, "displayName": "Ada"}}),
        ),
        _ => (401, json!({"message": "expired"})),
    })
    .await;
    let client = server.client();
    assert_eq!(
        client.profile().await.expect("an account").display_name,
        "Ada"
    );
    let asked = server.asked();
    assert_eq!(asked.len(), 3);
    assert_eq!(
        asked[1].body,
        json!({"refreshToken": "refresh-1", "clientId": "sonora"})
    );
    // The renewed token is kept, and the refresh token no answer replaced with it.
    client.profile().await.expect("an account");
    assert_eq!(server.asked().len(), 4);
    assert_eq!(client.credentials().await.refresh_token, "refresh-1");
}

#[tokio::test]
async fn only_a_refusal_ends_the_session() {
    for (status, ends) in [(401, true), (400, false), (429, false), (503, false)] {
        let server = Server::start(move |asked| match asked.line.contains("refresh") {
            true => (status, json!({"message": "no"})),
            false => (401, json!({"message": "expired"})),
        })
        .await;
        let error = server.client().profile().await.expect_err("a refusal");
        assert_eq!(auth::refused(&error), ends, "{status}: {error:#}");
    }
}

#[tokio::test]
async fn changes_are_refused_without_asking() {
    let server = Server::start(|_| (200, json!({}))).await;
    let client = server.client();
    let error = client
        .set_track_saved("1", true)
        .await
        .expect_err("read-only");
    assert!(error.is::<ReadOnly>());
    assert!(client.create_playlist("x").await.is_err());
    assert_eq!(client.share_url(MediaKind::Track, "1"), None);
    assert!(server.asked().is_empty());
}

/// Plays the browser: opens `target` on the port the sign-in listens on.
async fn browse(port: u16, target: String) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("a listener");
    stream
        .write_all(format!("GET {target} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
        .await
        .expect("a request sent");
    let mut page = String::new();
    stream.read_to_string(&mut page).await.expect("a page");
    page
}

/// Runs a whole sign-in whose browser comes back with `answer`, which is given the state.
async fn signed_in(
    server: &Server,
    answer: impl Fn(&str) -> String + Send + 'static,
) -> anyhow::Result<Credentials> {
    provide_crypto();
    let free = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let port = free.local_addr().expect("an address").port();
    drop(free);
    let app = server.app(&format!("http://127.0.0.1:{port}/anghami"));
    auth::authorize(&http().expect("a client"), &app, move |page| {
        let page = reqwest::Url::parse(page).expect("a consent page");
        let state = music::link::query(&page, "state").expect("a state");
        tokio::spawn(async move {
            // A connection that says nothing and a stray fetch must not end the wait.
            drop(TcpStream::connect(("127.0.0.1", port)).await);
            let stray = browse(port, "/favicon.ico".to_owned()).await;
            assert!(stray.starts_with("HTTP/1.1 404"));
            browse(port, answer(&state)).await;
        });
    })
    .await
}

#[tokio::test]
async fn a_sign_in_trades_the_code_for_tokens() {
    let server = Server::start(|_| {
        (
            200,
            json!({"token": {"accessToken": "a", "refreshToken": "r", "expiresIn": 3600,
                               "scopes": ["AUTH_SCOPE_READ"]}}),
        )
    })
    .await;
    let credentials = signed_in(&server, |state| format!("/anghami?code=c&state={state}"))
        .await
        .expect("a sign-in");
    assert_eq!(credentials.refresh_token, "r");
    assert!(!credentials.stale());
    let asked = server.asked();
    assert_eq!(asked[0].line, "POST /v1/auth/token");
    assert_eq!(asked[0].body["code"], "c");
    let verifier = asked[0].body["codeVerifier"].as_str().expect("a verifier");
    assert!((43..=128).contains(&verifier.len()));
}

#[tokio::test]
async fn a_sign_in_the_listener_refuses_is_canceled() {
    let server = Server::start(|_| (500, json!({}))).await;
    let error = signed_in(&server, |state| {
        format!("/anghami?error=access_denied&state={state}")
    })
    .await
    .expect_err("a refusal");
    let failure = error.downcast_ref::<SignInFailure>().expect("a reason");
    assert_eq!(failure.0, SignInProblem::Cancelled);
    assert!(server.asked().is_empty());
}

#[tokio::test]
async fn a_sign_in_that_may_not_read_is_refused() {
    let server = Server::start(|_| {
        (
            200,
            json!({"token": {"accessToken": "a", "refreshToken": "r", "expiresIn": 3600,
                               "scopes": ["AUTH_SCOPE_STREAM"]}}),
        )
    })
    .await;
    let signed = signed_in(&server, |state| format!("/anghami?code=c&state={state}")).await;
    assert!(signed.is_err());
}
