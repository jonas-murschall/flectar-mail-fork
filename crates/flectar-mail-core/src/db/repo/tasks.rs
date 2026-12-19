//! Local tasks shown beside the calendar.

use crate::error::Result;
use crate::models::now_ms;
use rusqlite::{Connection, params};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Task {
    pub id: i64,
    pub title: String,
    pub notes: String,
    /// YYYY-MM-DD, or empty when the task has no day.
    pub due_date: String,
    pub done: bool,
}

fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Task> {
    Ok(Task {
        id: row.get(0)?,
        title: row.get(1)?,
        notes: row.get(2)?,
        due_date: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
        done: row.get::<_, i64>(4)? != 0,
    })
}

pub fn list(conn: &Connection) -> Result<Vec<Task>> {
    let mut stmt = conn.prepare(
        "SELECT id, title, notes, due_date, done FROM tasks
         ORDER BY done, due_date IS NULL, due_date, id",
    )?;
    let rows = stmt.query_map([], from_row)?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

pub fn insert(conn: &Connection, title: &str, notes: &str, due_date: Option<&str>) -> Result<i64> {
    conn.execute(
        "INSERT INTO tasks (title, notes, due_date, done, created_at)
         VALUES (?1, ?2, ?3, 0, ?4)",
        params![title, notes, due_date, now_ms()],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn set_done(conn: &Connection, id: i64, done: bool) -> Result<()> {
    conn.execute(
        "UPDATE tasks SET done = ?2 WHERE id = ?1",
        params![id, done as i64],
    )?;
    Ok(())
}

pub fn delete(conn: &Connection, id: i64) -> Result<()> {
    conn.execute("DELETE FROM tasks WHERE id = ?1", params![id])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tasks_keep_their_day_and_done_state() {
        let conn = crate::db::testutil::calendar_conn();
        let id = insert(&conn, "Write notes", "", Some("2026-12-20")).unwrap();
        let tasks = list(&conn).unwrap();
        assert_eq!(tasks[0].due_date, "2026-12-20");
        assert!(!tasks[0].done);
        set_done(&conn, id, true).unwrap();
        assert!(list(&conn).unwrap()[0].done);
        delete(&conn, id).unwrap();
        assert!(list(&conn).unwrap().is_empty());
    }
}
