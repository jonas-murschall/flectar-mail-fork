//! RSS 2.0 and Atom 1.0 feeds, kept as folders of mail on this device.
//!
//! Each feed is a folder under the local account. An entry is filed once,
//! as a message, so reading it uses the same list and reader as mail. A
//! later fetch of the same entry leaves that message, and its read state,
//! as it is, unless the stored message is only its title and link and the
//! feed now carries the article.

use crate::db::repo;
use crate::error::{CoreError, Result};
use crate::models::now_ms;
use crate::Core;
use quick_xml::Reader;
use quick_xml::events::Event;
use rusqlite::OptionalExtension;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::Duration;

/// Largest feed document accepted, so one response cannot fill memory.
pub const MAX_FEED_BYTES: usize = 2 * 1024 * 1024;
/// Largest OPML document accepted.
pub const MAX_OPML_BYTES: usize = 1024 * 1024;
/// Entries filed from one fetch. Older ones stay on the server.
const MAX_ITEMS: usize = 200;
const PARENT_FOLDER: &str = "Feeds";

/// One entry of a feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedItem {
    pub id: String,
    pub title: String,
    pub link: Option<String>,
    pub author: Option<String>,
    pub published_ms: Option<i64>,
    pub html: String,
}

/// A parsed feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFeed {
    pub title: String,
    pub items: Vec<FeedItem>,
}

/// A feed the user follows.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedInfo {
    pub id: i64,
    pub folder_id: i64,
    pub url: String,
    pub title: String,
    pub unread: i64,
    pub error: Option<String>,
}

/// Only `http` and `https` addresses, with a host and no user info.
pub fn checked_feed_url(value: &str) -> Result<String> {
    let url = url::Url::parse(value.trim())
        .map_err(|_| CoreError::Other("a feed address must be an http or https URL".into()))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(CoreError::Other(
            "a feed address must be an http or https URL".into(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(CoreError::Other(
            "a feed address cannot contain a user name or password".into(),
        ));
    }
    Ok(url.to_string())
}

/// Parse an RSS 2.0 or Atom 1.0 document.
pub fn parse_feed(xml: &str) -> Result<ParsedFeed> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut path: Vec<String> = Vec::new();
    let mut title = String::new();
    let mut items = Vec::new();
    let mut current: Option<ItemBuild> = None;
    let mut text = String::new();
    let mut atom = false;
    let mut rss = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(start)) => {
                let name = local_name(start.name().as_ref());
                if path.is_empty() {
                    atom = name == "feed";
                    rss = name == "rss" || name == "rdf";
                }
                if matches!(name.as_str(), "item" | "entry") && current.is_none() {
                    current = Some(ItemBuild::default());
                }
                if name == "link"
                    && let Some(item) = current.as_mut()
                    && item.link.is_none()
                {
                    item.link = attr(&start, b"href");
                }
                // Nested markup inside a description is the article, not
                // further feed fields. Read it as one piece, including CDATA.
                if current.is_some() && is_body_field(&name) {
                    let end = start.to_end().into_owned();
                    let check = reader.config().check_end_names;
                    reader.config_mut().check_end_names = false;
                    let captured = reader.read_text(end.name());
                    reader.config_mut().check_end_names = check;
                    let raw = captured.map_err(|error| {
                        CoreError::Other(format!("the feed could not be read: {error}"))
                    })?;
                    if let Some(item) = current.as_mut() {
                        item.take_html(&name, &decode_feed_html(raw.as_ref()));
                    }
                    continue;
                }
                path.push(name);
                text.clear();
            }
            Ok(Event::Empty(start)) => {
                let name = local_name(start.name().as_ref());
                if name == "link" {
                    let href = attr(&start, b"href");
                    if let Some(item) = current.as_mut()
                        && item.link.is_none()
                    {
                        item.link = href;
                    }
                }
            }
            Ok(Event::Text(value)) => {
                text.push_str(&value.xml10_content());
            }
            Ok(Event::CData(value)) => {
                text.push_str(&value.xml10_content());
            }
            Ok(Event::GeneralRef(reference)) => {
                if let Ok(Some(character)) = reference.resolve_char_ref() {
                    text.push(character);
                } else if let Some(value) =
                    quick_xml::escape::resolve_predefined_entity(reference.as_ref())
                {
                    text.push_str(value);
                }
            }
            Ok(Event::End(end)) => {
                let name = local_name(end.name().as_ref());
                let value = text.trim().to_owned();
                text.clear();
                if let Some(item) = current.as_mut() {
                    item.take(&name, &value);
                    if (name == "item" || name == "entry")
                        && let Some(done) = current.take().and_then(ItemBuild::finish)
                        && items.len() < MAX_ITEMS
                    {
                        items.push(done);
                    }
                } else if name == "title" && title.is_empty() && path_is_feed_title(&path) {
                    title = value;
                }
                path.pop();
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(error) => {
                return Err(CoreError::Other(format!("the feed could not be read: {error}")));
            }
        }
    }
    if !atom && !rss {
        return Err(CoreError::Other(
            "the address did not return an RSS or Atom feed".into(),
        ));
    }
    if title.is_empty() {
        title = "Feed".into();
    }
    Ok(ParsedFeed { title, items })
}

/// Feed addresses named by an OPML subscription list.
pub fn parse_opml(xml: &str) -> Result<Vec<(String, String)>> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut feeds = Vec::new();
    let mut saw_opml = false;
    loop {
        match reader.read_event() {
            Ok(Event::Start(start)) | Ok(Event::Empty(start)) => {
                let name = local_name(start.name().as_ref());
                if name == "opml" {
                    saw_opml = true;
                }
                if name == "outline"
                    && let Some(url) = attr(&start, b"xmlUrl").or_else(|| attr(&start, b"xmlurl"))
                {
                    let title = attr(&start, b"title")
                        .or_else(|| attr(&start, b"text"))
                        .unwrap_or_else(|| url.clone());
                    if let Ok(url) = checked_feed_url(&url) {
                        feeds.push((title, url));
                    }
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(error) => {
                return Err(CoreError::Other(format!("the OPML file could not be read: {error}")));
            }
        }
    }
    if !saw_opml {
        return Err(CoreError::Other("the file is not an OPML subscription list".into()));
    }
    Ok(feeds)
}

/// The message filed for one entry. The Message-ID stays the same for the
/// same entry, so filing it again finds the message already there.
pub fn item_message(feed_title: &str, feed_id: i64, item: &FeedItem) -> Vec<u8> {
    let message_id = item_message_id(feed_id, &item.id);
    let date = item
        .published_ms
        .and_then(chrono::DateTime::from_timestamp_millis)
        .unwrap_or_else(chrono::Utc::now);
    let from = item
        .author
        .as_deref()
        .filter(|author| !author.is_empty())
        .unwrap_or(feed_title);
    let mut body = article_html(&item.html);
    if body.trim().is_empty() {
        body = format!("<p>{}</p>", escape_html(&item.title));
    }
    if let Some(link) = item.link.as_deref().filter(|link| safe_link(link)) {
        let href = escape_html(link);
        body.push_str(&format!("<p><a href=\"{href}\">{href}</a></p>"));
    }
    format!(
        "From: {from}\r\nSubject: {subject}\r\nDate: {date}\r\nMessage-ID: <{message_id}>\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{body}\r\n",
        from = header_text(from),
        subject = header_text(&item.title),
        date = date.to_rfc2822(),
    )
    .into_bytes()
}

fn item_message_id(feed_id: i64, item_id: &str) -> String {
    let digest = Sha256::digest(item_id.as_bytes());
    let hex: String = digest.iter().take(12).map(|byte| format!("{byte:02x}")).collect();
    format!("feed.{feed_id}.{hex}@feeds.flectar.invalid")
}

impl Core {
    /// Feeds followed on this device, with each folder's unread count.
    pub async fn list_feeds(&self) -> Result<Vec<FeedInfo>> {
        self.db
            .read(|conn| {
                let mut feeds = Vec::new();
                for feed in repo::feeds::list(conn)? {
                    let unread = conn.query_row(
                        "SELECT COUNT(*) FROM messages WHERE folder_id = ?1 AND is_read = 0",
                        [feed.folder_id],
                        |row| row.get(0),
                    )?;
                    feeds.push(FeedInfo {
                        id: feed.id,
                        folder_id: feed.folder_id,
                        url: feed.url,
                        title: feed.title,
                        unread,
                        error: feed.error,
                    });
                }
                Ok(feeds)
            })
            .await
    }

    /// Follow `url`, fetch it once, and file its entries.
    pub async fn add_feed(&self, url: String) -> Result<FeedInfo> {
        let url = checked_feed_url(&url)?;
        if self
            .db
            .read({
                let url = url.clone();
                move |conn| repo::feeds::by_url(conn, &url)
            })
            .await?
            .is_some()
        {
            return Err(CoreError::Other("this feed is already followed".into()));
        }
        let fetched = fetch_feed(&url, None, None).await?;
        let parsed = match &fetched.body {
            Some(body) => parse_feed(body)?,
            None => {
                return Err(CoreError::Other(
                    "the feed address returned no document".into(),
                ));
            }
        };
        let feed_id = self.store_new_feed(&url, &parsed.title).await?;
        self.file_feed(feed_id, &parsed, fetched.etag, fetched.last_modified)
            .await?;
        self.feed_info(feed_id).await
    }

    /// Fetch one feed, or every feed when `feed_id` is none.
    pub async fn refresh_feeds(&self, feed_id: Option<i64>) -> Result<()> {
        let feeds = self
            .db
            .read(move |conn| match feed_id {
                Some(id) => Ok(repo::feeds::get(conn, id)?.into_iter().collect()),
                None => repo::feeds::list(conn),
            })
            .await?;
        for feed in feeds {
            if let Err(error) = self.refresh_one(&feed).await {
                let message = error.to_string();
                let id = feed.id;
                let etag = feed.etag.clone();
                let modified = feed.last_modified.clone();
                let _ = self
                    .db
                    .write(move |conn| {
                        repo::feeds::note_fetch(
                            conn,
                            id,
                            etag.as_deref(),
                            modified.as_deref(),
                            now_ms(),
                            Some(&message),
                        )
                    })
                    .await;
            }
        }
        Ok(())
    }

    /// Stop following a feed and remove its folder.
    pub async fn remove_feed(&self, feed_id: i64) -> Result<()> {
        let feed = self
            .db
            .read(move |conn| repo::feeds::get(conn, feed_id))
            .await?
            .ok_or_else(|| CoreError::NotFound(format!("feed {feed_id}")))?;
        self.delete_folder(feed.folder_id).await?;
        self.db
            .write(move |conn| repo::feeds::delete(conn, feed_id))
            .await?;
        Ok(())
    }

    /// Follow every feed an OPML list names and that is not followed yet.
    /// `source` is the list itself, a file path, or an http or https address.
    pub async fn import_opml(&self, source: String) -> Result<usize> {
        let xml = read_opml_source(&source).await?;
        if xml.len() > MAX_OPML_BYTES {
            return Err(CoreError::Other("the OPML file is too large".into()));
        }
        let listed = parse_opml(&xml)?;
        let mut added = 0;
        for (_, url) in listed {
            let known = self
                .db
                .read({
                    let url = url.clone();
                    move |conn| repo::feeds::by_url(conn, &url)
                })
                .await?;
            if known.is_some() {
                continue;
            }
            if self.add_feed(url).await.is_ok() {
                added += 1;
            }
        }
        Ok(added)
    }

    /// File a document already downloaded, for tests and for a refresh.
    pub async fn ingest_feed_document(&self, feed_id: i64, xml: &str) -> Result<usize> {
        let parsed = parse_feed(xml)?;
        self.file_feed(feed_id, &parsed, None, None).await
    }

    async fn feed_loop(&self) {
        loop {
            let interval = crate::sync::engine::configured_sync_interval(&self.db).await;
            tokio::time::sleep(interval).await;
            let before = now_ms() - interval.as_millis() as i64;
            let due = self
                .db
                .read(move |conn| repo::feeds::due(conn, before))
                .await
                .unwrap_or_default();
            for feed in due {
                let _ = self.refresh_one(&feed).await;
            }
        }
    }

    async fn refresh_one(&self, feed: &repo::feeds::Feed) -> Result<()> {
        let fetched = fetch_feed(
            &feed.url,
            feed.etag.as_deref(),
            feed.last_modified.as_deref(),
        )
        .await?;
        if let Some(body) = fetched.body {
            let parsed = parse_feed(&body)?;
            self.file_feed(feed.id, &parsed, fetched.etag, fetched.last_modified)
                .await?;
        } else {
            let id = feed.id;
            let etag = fetched.etag.or_else(|| feed.etag.clone());
            let modified = fetched.last_modified.or_else(|| feed.last_modified.clone());
            self.db
                .write(move |conn| {
                    repo::feeds::note_fetch(
                        conn,
                        id,
                        etag.as_deref(),
                        modified.as_deref(),
                        now_ms(),
                        None,
                    )
                })
                .await?;
        }
        Ok(())
    }

    async fn store_new_feed(&self, url: &str, title: &str) -> Result<i64> {
        let account_id = self.ensure_local_mail().await?;
        let folder_name = folder_leaf(title);
        let url = url.to_owned();
        let title = title.to_owned();
        self.db
            .write(move |conn| {
                let tx = conn.transaction()?;
                let parent = ensure_parent(&tx, account_id)?;
                let leaf = unique_leaf(&tx, account_id, &folder_name)?;
                let folder_id = crate::insert_device_folder(
                    &tx,
                    account_id,
                    Some((parent, PARENT_FOLDER)),
                    &leaf,
                )?;
                let id = repo::feeds::insert(&tx, folder_id, &url, &title)?;
                tx.commit()?;
                Ok(id)
            })
            .await
    }

    async fn file_feed(
        &self,
        feed_id: i64,
        parsed: &ParsedFeed,
        etag: Option<String>,
        last_modified: Option<String>,
    ) -> Result<usize> {
        let feed = self
            .db
            .read(move |conn| repo::feeds::get(conn, feed_id))
            .await?
            .ok_or_else(|| CoreError::NotFound(format!("feed {feed_id}")))?;
        if !parsed.title.is_empty() && parsed.title != feed.title {
            let title = parsed.title.clone();
            self.db
                .write(move |conn| repo::feeds::set_title(conn, feed_id, &title))
                .await?;
        }
        let mut originals = HashMap::new();
        let mut filed = 0;
        for item in &parsed.items {
            let known = self
                .db
                .read({
                    let item_id = item.id.clone();
                    move |conn| repo::feeds::has_item(conn, feed_id, &item_id)
                })
                .await?;
            if known {
                if !item.html.trim().is_empty() {
                    self.refresh_thin_entry(feed_id, &feed.title, item).await?;
                }
                continue;
            }
            let raw = item_message(&feed.title, feed_id, item);
            let stored = self
                .store_in_folder(
                    feed.folder_id,
                    raw,
                    false,
                    false,
                    item.published_ms,
                    &mut originals,
                )
                .await?;
            let message_id = item_message_id(feed_id, &item.id);
            let folder_id = feed.folder_id;
            let found = self
                .db
                .read(move |conn| {
                    Ok(conn
                        .query_row(
                            "SELECT id FROM messages
                             WHERE folder_id = ?1 AND (message_id = ?2 OR message_id = ?3)",
                            rusqlite::params![folder_id, message_id, format!("<{message_id}>")],
                            |row| row.get::<_, i64>(0),
                        )
                        .optional()?)
                })
                .await?;
            if let Some(message_id) = found {
                let item_id = item.id.clone();
                self.db
                    .write(move |conn| repo::feeds::remember_item(conn, feed_id, &item_id, message_id))
                    .await?;
            }
            if stored {
                filed += 1;
            }
        }
        for originals in originals.into_values() {
            originals.settle().await;
        }
        self.db
            .write(move |conn| {
                repo::feeds::note_fetch(
                    conn,
                    feed_id,
                    etag.as_deref(),
                    last_modified.as_deref(),
                    now_ms(),
                    None,
                )
            })
            .await?;
        if filed > 0 {
            self.bus
                .emit(crate::events::CoreEvent::MailUpdated { thread_ids: vec![] });
        }
        Ok(filed)
    }

    /// Fill in an entry that was stored with only its title and link, once
    /// the feed carries the article. The read state stays as it is.
    async fn refresh_thin_entry(&self, feed_id: i64, feed_title: &str, item: &FeedItem) -> Result<()> {
        let item_id = item.id.clone();
        let stored = self
            .db
            .read(move |conn| {
                Ok(conn
                    .query_row(
                        "SELECT m.id, m.raw_path, b.html_body, b.text_body, m.subject
                         FROM feed_items fi
                         JOIN messages m ON m.id = fi.message_id
                         LEFT JOIN message_bodies b ON b.message_id = m.id
                         WHERE fi.feed_id = ?1 AND fi.item_id = ?2",
                        rusqlite::params![feed_id, item_id],
                        |row| {
                            Ok((
                                row.get::<_, i64>(0)?,
                                row.get::<_, Option<String>>(1)?,
                                row.get::<_, Option<String>>(2)?,
                                row.get::<_, Option<String>>(3)?,
                                row.get::<_, String>(4)?,
                            ))
                        },
                    )
                    .optional()?)
            })
            .await?;
        let Some((message_id, Some(raw_path), html, text, subject)) = stored else {
            return Ok(());
        };
        let shown = html.as_deref().or(text.as_deref()).unwrap_or("");
        if !only_title_and_link(shown, &subject, item.link.as_deref()) {
            return Ok(());
        }
        let raw = item_message(feed_title, feed_id, item);
        tokio::fs::write(&raw_path, &raw)
            .await
            .map_err(|error| CoreError::Other(format!("the feed entry could not be updated: {error}")))?;
        let parsed = crate::sync::ingest::parse_or_text(&raw);
        self.db
            .write(move |conn| crate::sync::ingest::store_body(conn, message_id, &raw_path, &parsed).map(|_| ()))
            .await?;
        self.bus
            .emit(crate::events::CoreEvent::MailUpdated { thread_ids: vec![] });
        Ok(())
    }

    async fn feed_info(&self, feed_id: i64) -> Result<FeedInfo> {
        self.list_feeds()
            .await?
            .into_iter()
            .find(|feed| feed.id == feed_id)
            .ok_or_else(|| CoreError::NotFound(format!("feed {feed_id}")))
    }
}

struct Fetched {
    body: Option<String>,
    etag: Option<String>,
    last_modified: Option<String>,
}

async fn fetch_feed(
    url: &str,
    etag: Option<&str>,
    last_modified: Option<&str>,
) -> Result<Fetched> {
    let client = crate::net::tls::client_builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::limited(5))
        .user_agent(concat!("Flectar-Mail/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|error| CoreError::Network(error.to_string()))?;
    let mut request = client.get(url);
    if let Some(etag) = etag {
        request = request.header(reqwest::header::IF_NONE_MATCH, etag);
    }
    if let Some(last_modified) = last_modified {
        request = request.header(reqwest::header::IF_MODIFIED_SINCE, last_modified);
    }
    let response = request
        .send()
        .await
        .map_err(|error| CoreError::Network(error.to_string()))?;
    if let Some(final_url) = response.url().as_str().split('#').next() {
        checked_feed_url(final_url)?;
    }
    let etag = header(&response, reqwest::header::ETAG);
    let last_modified = header(&response, reqwest::header::LAST_MODIFIED);
    if response.status() == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(Fetched {
            body: None,
            etag,
            last_modified,
        });
    }
    if !response.status().is_success() {
        return Err(CoreError::Network(format!(
            "the feed answered with status {}",
            response.status().as_u16()
        )));
    }
    let bytes = crate::http_body::bytes(response, MAX_FEED_BYTES, "the feed").await?;
    let body = String::from_utf8_lossy(&bytes).into_owned();
    Ok(Fetched {
        body: Some(body),
        etag,
        last_modified,
    })
}

fn header(response: &reqwest::Response, name: reqwest::header::HeaderName) -> Option<String> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

fn ensure_parent(tx: &rusqlite::Transaction<'_>, account_id: i64) -> Result<i64> {
    let existing = tx
        .query_row(
            "SELECT id FROM folders WHERE account_id = ?1 AND path = ?2",
            rusqlite::params![account_id, PARENT_FOLDER],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(id) = existing {
        return Ok(id);
    }
    crate::insert_device_folder(tx, account_id, None, PARENT_FOLDER)
}

fn unique_leaf(conn: &rusqlite::Connection, account_id: i64, name: &str) -> Result<String> {
    let mut leaf = name.to_owned();
    let mut n = 2;
    while repo::folders::path_exists(conn, account_id, &format!("{PARENT_FOLDER}/{leaf}"))? {
        leaf = format!("{name} {n}");
        n += 1;
    }
    Ok(leaf)
}

fn folder_leaf(title: &str) -> String {
    let leaf: String = title
        .chars()
        .map(|character| match character {
            '/' | '\\' => '_',
            character if character.is_control() => '_',
            character => character,
        })
        .take(80)
        .collect();
    let leaf = leaf.trim();
    if leaf.is_empty() {
        "Feed".into()
    } else {
        leaf.to_owned()
    }
}

#[derive(Default)]
struct ItemBuild {
    title: String,
    link: Option<String>,
    guid: Option<String>,
    atom_id: Option<String>,
    author: Option<String>,
    published: Option<String>,
    html: String,
    html_rank: u8,
}

impl ItemBuild {
    fn take(&mut self, name: &str, value: &str) {
        if value.is_empty() {
            return;
        }
        match name {
            "title" if self.title.is_empty() => self.title = value.to_owned(),
            "link" if self.link.is_none() => self.link = Some(value.to_owned()),
            "guid" => self.guid = Some(value.to_owned()),
            "id" if self.atom_id.is_none() => self.atom_id = Some(value.to_owned()),
            "author" | "name" | "dc:creator" | "creator" if self.author.is_none() => {
                self.author = Some(value.to_owned());
            }
            "pubdate" | "published" | "updated" | "date" if self.published.is_none() => {
                self.published = Some(value.to_owned());
            }
            "encoded" | "content" | "description" | "summary" => self.take_html(name, value),
            _ => {}
        }
    }

    /// `content:encoded` and Atom `content` replace a summary. A later
    /// summary does not replace an article already taken.
    fn take_html(&mut self, name: &str, value: &str) {
        let value = value.trim();
        if value.is_empty() {
            return;
        }
        let rank = if matches!(name, "encoded" | "content") {
            2
        } else {
            1
        };
        if self.html.is_empty() || rank >= self.html_rank {
            self.html = value.to_owned();
            self.html_rank = rank;
        }
    }

    fn finish(self) -> Option<FeedItem> {
        let id = self
            .guid
            .or(self.atom_id)
            .or_else(|| self.link.clone())
            .filter(|id| !id.is_empty())?;
        let title = if self.title.is_empty() {
            "Untitled".into()
        } else {
            self.title
        };
        Some(FeedItem {
            id,
            title,
            link: self.link.filter(|link| safe_link(link)),
            author: self.author,
            published_ms: self.published.as_deref().and_then(parse_date),
            html: self.html,
        })
    }
}

fn path_is_feed_title(path: &[String]) -> bool {
    matches!(
        path,
        [.., channel, title] if channel == "channel" && title == "title"
    ) || matches!(path, [feed, title] if feed == "feed" && title == "title")
}

fn local_name(name: &str) -> String {
    name.rsplit([':', '}'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase()
}

fn attr(start: &quick_xml::events::BytesStart<'_>, key: &[u8]) -> Option<String> {
    let wanted = String::from_utf8_lossy(key).to_ascii_lowercase();
    start.attributes().flatten().find_map(|attribute| {
        let name = local_name(attribute.key.as_ref());
        if name != wanted {
            return None;
        }
        attribute
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .ok()
            .map(|value| value.into_owned())
    })
}

fn parse_date(value: &str) -> Option<i64> {
    let value = value.trim();
    let normalized = value
        .strip_suffix(" GMT")
        .or_else(|| value.strip_suffix(" UT"))
        .or_else(|| value.strip_suffix(" UTC"))
        .map(|head| format!("{head} +0000"));
    let candidate = normalized.as_deref().unwrap_or(value);
    chrono::DateTime::parse_from_rfc2822(candidate)
        .or_else(|_| chrono::DateTime::parse_from_rfc3339(value))
        .ok()
        .map(|date| date.timestamp_millis())
}

fn safe_link(link: &str) -> bool {
    url::Url::parse(link)
        .ok()
        .is_some_and(|url| matches!(url.scheme(), "http" | "https"))
}

fn header_text(value: &str) -> String {
    value
        .chars()
        .map(|character| if character.is_control() { ' ' } else { character })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn is_body_field(name: &str) -> bool {
    matches!(name, "encoded" | "content" | "description" | "summary")
}

/// The article text of one entry. CDATA is unwrapped, and markup that the
/// feed escaped as text is turned back into tags.
fn decode_feed_html(raw: &str) -> String {
    let mut value = raw.trim().to_owned();
    if let Some(inner) = value
        .strip_prefix("<![CDATA[")
        .and_then(|rest| rest.strip_suffix("]]>"))
    {
        value = inner.trim().to_owned();
    }
    if !value.contains('<') && value.contains("&lt;") {
        if let Ok(unescaped) = quick_xml::escape::unescape(&value) {
            value = unescaped.into_owned();
        }
    }
    value
}

fn article_html(html: &str) -> String {
    let html = html.trim();
    if html.is_empty() {
        return String::new();
    }
    if html.contains('<') {
        crate::mime::sanitize_html(html)
    } else {
        let escaped = escape_html(html);
        format!(
            "<p>{}</p>",
            escaped.replace("\r\n", "\n").replace("\n\n", "</p><p>").replace('\n', "<br>")
        )
    }
}

fn plain_text(html: &str) -> String {
    let mut text = String::new();
    let mut in_tag = false;
    for character in html.chars() {
        match character {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => text.push(character),
            _ => {}
        }
    }
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Whether a stored entry is only its title and its link, so a later fetch
/// that now has the article can replace it.
fn only_title_and_link(stored: &str, title: &str, link: Option<&str>) -> bool {
    let mut rest = plain_text(stored);
    let title = title.trim();
    if !title.is_empty() {
        rest = rest.replace(title, "");
    }
    if let Some(link) = link {
        rest = rest.replace(link, "");
    }
    rest.chars().filter(|character| !character.is_whitespace()).count() < 8
}

/// The OPML list itself, the file at a path, or the document at an address.
async fn read_opml_source(source: &str) -> Result<String> {
    let source = source.trim();
    if source.is_empty() {
        return Err(CoreError::Other(
            "paste an OPML list, a file path, or an address".into(),
        ));
    }
    if source.starts_with('<') {
        if source.len() > MAX_OPML_BYTES {
            return Err(CoreError::Other("the OPML file is too large".into()));
        }
        return Ok(source.to_owned());
    }
    if source.starts_with("http://") || source.starts_with("https://") {
        let url = checked_feed_url(source)?;
        let fetched = fetch_feed(&url, None, None).await?;
        let body = fetched.body.ok_or_else(|| {
            CoreError::Other("the OPML address returned no document".into())
        })?;
        if body.len() > MAX_OPML_BYTES {
            return Err(CoreError::Other("the OPML file is too large".into()));
        }
        return Ok(body);
    }
    let path = opml_path(source)?;
    let meta = tokio::fs::metadata(&path).await.map_err(|_| {
        CoreError::Other("the OPML file could not be read".into())
    })?;
    if meta.len() > MAX_OPML_BYTES as u64 {
        return Err(CoreError::Other("the OPML file is too large".into()));
    }
    tokio::fs::read_to_string(&path)
        .await
        .map_err(|_| CoreError::Other("the OPML file could not be read".into()))
}

fn opml_path(source: &str) -> Result<std::path::PathBuf> {
    if source.starts_with("file:") {
        let url = url::Url::parse(source)
            .map_err(|_| CoreError::Other("the OPML file path isn't valid".into()))?;
        return url
            .to_file_path()
            .map_err(|_| CoreError::Other("the OPML file path isn't valid".into()));
    }
    Ok(std::path::PathBuf::from(source))
}

// Used by the feed loop spawned at startup.
pub(crate) async fn run_loop(core: Core) {
    core.feed_loop().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    const RSS: &str = r#"<?xml version="1.0"?>
<rss version="2.0"><channel>
<title>Example news</title>
<item>
<title>First story</title>
<link>https://example.test/first</link>
<guid>story-1</guid>
<pubDate>Tue, 01 Dec 2026 10:00:00 GMT</pubDate>
<description>Hello from the feed.</description>
</item>
</channel></rss>"#;

    const ATOM: &str = r#"<?xml version="1.0"?>
<feed xmlns="http://www.w3.org/2005/Atom">
<title>Example atom</title>
<entry>
<title>Atom story</title>
<link href="https://example.test/atom"/>
<id>tag:example.test,2026:atom</id>
<updated>2026-12-01T10:00:00Z</updated>
<content type="html">Atom body</content>
</entry>
</feed>"#;

    #[test]
    fn reads_rss_and_atom_entries() {
        let rss = parse_feed(RSS).unwrap();
        assert_eq!(rss.title, "Example news");
        assert_eq!(rss.items[0].id, "story-1");
        assert_eq!(rss.items[0].title, "First story");
        assert!(rss.items[0].published_ms.is_some());

        let atom = parse_feed(ATOM).unwrap();
        assert_eq!(atom.title, "Example atom");
        assert_eq!(atom.items[0].id, "tag:example.test,2026:atom");
        assert_eq!(atom.items[0].link.as_deref(), Some("https://example.test/atom"));
        assert!(rss.items[0].html.contains("Hello from the feed."));
        assert!(atom.items[0].html.contains("Atom body"));
    }

    #[test]
    fn reads_article_markup_inside_a_description() {
        let rss = r#"<?xml version="1.0"?>
<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel>
<title>Example news</title>
<item>
<title>Marked story</title>
<link>https://example.test/marked</link>
<guid>story-html</guid>
<description><p>The article itself.</p></description>
<content:encoded><![CDATA[<p>Full article text.</p>]]></content:encoded>
</item>
</channel></rss>"#;
        let feed = parse_feed(rss).unwrap();
        assert!(feed.items[0].html.contains("Full article text."), "{}", feed.items[0].html);
        let message = String::from_utf8(item_message("Example news", 1, &feed.items[0])).unwrap();
        assert!(message.contains("Full article text."), "{message}");
        assert!(message.contains("https://example.test/marked"), "{message}");
    }

    #[test]
    fn rejects_addresses_that_are_not_http() {
        assert!(checked_feed_url("https://example.test/feed.xml").is_ok());
        assert!(checked_feed_url("file:///tmp/feed.xml").is_err());
        assert!(checked_feed_url("javascript:alert(1)").is_err());
        assert!(checked_feed_url("https://user:secret@example.test/feed").is_err());
    }

    #[test]
    fn reads_opml_feed_addresses() {
        let opml = r#"<?xml version="1.0"?>
<opml version="2.0"><body>
<outline text="News" xmlUrl="https://example.test/rss.xml"/>
<outline text="Skip" xmlUrl="file:///tmp/feed.xml"/>
</body></opml>"#;
        let feeds = parse_opml(opml).unwrap();
        assert_eq!(feeds, vec![("News".into(), "https://example.test/rss.xml".into())]);
    }

    #[tokio::test]
    async fn filing_an_entry_again_keeps_its_read_state() {
        let tmp = tempfile::tempdir().unwrap();
        let core = Core::start(crate::config::Paths::for_tests(tmp.path()))
            .await
            .unwrap();
        let feed_id = core
            .store_new_feed("https://example.test/rss.xml", "Example news")
            .await
            .unwrap();
        assert_eq!(core.ingest_feed_document(feed_id, RSS).await.unwrap(), 1);
        let folder_id = core.feed_info(feed_id).await.unwrap().folder_id;
        core.db
            .write(move |conn| {
                conn.execute(
                    "UPDATE messages SET is_read = 1 WHERE folder_id = ?1",
                    [folder_id],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(core.ingest_feed_document(feed_id, RSS).await.unwrap(), 0);
        let unread = core.feed_info(feed_id).await.unwrap().unread;
        assert_eq!(unread, 0);
        let feeds = core.list_feeds().await.unwrap();
        assert_eq!(feeds.len(), 1);
        assert_eq!(feeds[0].title, "Example news");
    }

    #[tokio::test]
    async fn imports_opml_from_a_file_path() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("feeds.opml");
        std::fs::write(
            &path,
            r#"<?xml version="1.0"?><opml version="2.0"><body>
<outline text="News" xmlUrl="https://example.test/rss.xml"/>
</body></opml>"#,
        )
        .unwrap();
        let xml = read_opml_source(path.to_str().unwrap()).await.unwrap();
        let feeds = parse_opml(&xml).unwrap();
        assert_eq!(feeds, vec![("News".into(), "https://example.test/rss.xml".into())]);
    }

    #[tokio::test]
    async fn a_later_fetch_fills_in_an_entry_that_was_only_a_link() {
        let tmp = tempfile::tempdir().unwrap();
        let core = Core::start(crate::config::Paths::for_tests(tmp.path()))
            .await
            .unwrap();
        let feed_id = core
            .store_new_feed("https://example.test/rss.xml", "Example news")
            .await
            .unwrap();
        let thin = r#"<?xml version="1.0"?>
<rss version="2.0"><channel>
<title>Example news</title>
<item>
<title>First story</title>
<link>https://example.test/first</link>
<guid>story-1</guid>
</item>
</channel></rss>"#;
        assert_eq!(core.ingest_feed_document(feed_id, thin).await.unwrap(), 1);
        let folder_id = core.feed_info(feed_id).await.unwrap().folder_id;
        core.db
            .write(move |conn| {
                conn.execute(
                    "UPDATE messages SET is_read = 1 WHERE folder_id = ?1",
                    [folder_id],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        let full = r#"<?xml version="1.0"?>
<rss version="2.0"><channel>
<title>Example news</title>
<item>
<title>First story</title>
<link>https://example.test/first</link>
<guid>story-1</guid>
<description><p>The article itself.</p></description>
</item>
</channel></rss>"#;
        assert_eq!(core.ingest_feed_document(feed_id, full).await.unwrap(), 0);
        let body = core
            .db
            .read(move |conn| {
                Ok(conn.query_row(
                    "SELECT html_body FROM message_bodies WHERE message_id = (
                        SELECT id FROM messages WHERE folder_id = ?1)",
                    [folder_id],
                    |row| row.get::<_, Option<String>>(0),
                )?)
            })
            .await
            .unwrap()
            .unwrap_or_default();
        assert!(body.contains("The article itself."), "{body}");
        assert_eq!(core.feed_info(feed_id).await.unwrap().unread, 0);
    }
}
