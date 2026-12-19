//! Local tasks shown in the calendar.

use crate::Core;
use crate::db::repo;
use crate::error::{CoreError, Result};

impl Core {
    /// Local tasks, open ones first.
    pub async fn list_tasks(&self) -> Result<Vec<repo::tasks::Task>> {
        self.calendar_db.read(|conn| repo::tasks::list(conn)).await
    }

    /// Add a local task. `due_date` is YYYY-MM-DD, or empty for no day.
    pub async fn add_task(&self, title: String, notes: String, due_date: String) -> Result<i64> {
        let title = title.trim().to_owned();
        if title.is_empty() {
            return Err(CoreError::Other("a task needs a title".into()));
        }
        let due = due_date.trim().to_owned();
        if !due.is_empty() && !crate::rules::is_valid_date(&due) {
            return Err(CoreError::Other("a task date is YYYY-MM-DD".into()));
        }
        self.calendar_db
            .write(move |conn| {
                repo::tasks::insert(
                    conn,
                    &title,
                    notes.trim(),
                    (!due.is_empty()).then_some(due.as_str()),
                )
            })
            .await
    }

    pub async fn set_task_done(&self, id: i64, done: bool) -> Result<()> {
        self.calendar_db
            .write(move |conn| repo::tasks::set_done(conn, id, done))
            .await
    }

    pub async fn delete_task(&self, id: i64) -> Result<()> {
        self.calendar_db
            .write(move |conn| repo::tasks::delete(conn, id))
            .await
    }
}
