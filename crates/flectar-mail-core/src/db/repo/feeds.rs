//! Feeds kept on this device, and the entries already filed from them.

use crate::error::Result;
use rusqlite::{Connection, OptionalExtension, params};

/// A feed and the folder its entries are filed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Feed {
    pub id: i64,
    pub folder_id: i64,
    pub url: String,
    pub title: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub fetched_at: Option<i64>,
    pub error: Option<String>,
}

fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Feed> {
    Ok(Feed {
        id: row.get(0)?,
        folder_id: row.get(1)?,
        url: row.get(2)?,
        title: row.get(3)?,
        etag: row.get(4)?,
        last_modified: row.get(5)?,
        fetched_at: row.get(6)?,
        error: row.get(7)?,
    })
}

const COLUMNS: &str =
    "id, folder_id, url, title, etag, last_modified, fetched_at, error";

pub fn list(conn: &Connection) -> Result<Vec<Feed>> {
    let mut stmt = conn.prepare(&format!("SELECT {COLUMNS} FROM feeds ORDER BY title, id"))?;
    let rows = stmt.query_map([], from_row)?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

pub fn get(conn: &Connection, id: i64) -> Result<Option<Feed>> {
    Ok(conn
        .query_row(
            &format!("SELECT {COLUMNS} FROM feeds WHERE id = ?1"),
            params![id],
            from_row,
        )
        .optional()?)
}

pub fn by_url(conn: &Connection, url: &str) -> Result<Option<Feed>> {
    Ok(conn
        .query_row(
            &format!("SELECT {COLUMNS} FROM feeds WHERE url = ?1"),
            params![url],
            from_row,
        )
        .optional()?)
}

pub fn insert(conn: &Connection, folder_id: i64, url: &str, title: &str) -> Result<i64> {
    conn.execute(
        "INSERT INTO feeds (folder_id, url, title) VALUES (?1, ?2, ?3)",
        params![folder_id, url, title],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn set_title(conn: &Connection, id: i64, title: &str) -> Result<()> {
    conn.execute(
        "UPDATE feeds SET title = ?2 WHERE id = ?1",
        params![id, title],
    )?;
    Ok(())
}

pub fn note_fetch(
    conn: &Connection,
    id: i64,
    etag: Option<&str>,
    last_modified: Option<&str>,
    fetched_at: i64,
    error: Option<&str>,
) -> Result<()> {
    conn.execute(
        "UPDATE feeds SET etag = ?2, last_modified = ?3, fetched_at = ?4, error = ?5
         WHERE id = ?1",
        params![id, etag, last_modified, fetched_at, error],
    )?;
    Ok(())
}

pub fn has_item(conn: &Connection, feed_id: i64, item_id: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM feed_items WHERE feed_id = ?1 AND item_id = ?2)",
        params![feed_id, item_id],
        |row| row.get(0),
    )?)
}

pub fn remember_item(conn: &Connection, feed_id: i64, item_id: &str, message_id: i64) -> Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO feed_items (feed_id, item_id, message_id) VALUES (?1, ?2, ?3)",
        params![feed_id, item_id, message_id],
    )?;
    Ok(())
}

/// Feeds whose last fetch is older than `before`, or that have never been fetched.
pub fn due(conn: &Connection, before: i64) -> Result<Vec<Feed>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {COLUMNS} FROM feeds
         WHERE fetched_at IS NULL OR fetched_at <= ?1
         ORDER BY id"
    ))?;
    let rows = stmt.query_map(params![before], from_row)?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

pub fn delete(conn: &Connection, id: i64) -> Result<()> {
    conn.execute("DELETE FROM feeds WHERE id = ?1", params![id])?;
    Ok(())
}
