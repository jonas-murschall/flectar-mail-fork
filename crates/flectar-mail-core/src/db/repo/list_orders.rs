//! The order each mail list is shown in. Lists are newest first unless the
//! user chose another sort, so only those are kept, by the app's key for the
//! list.
use crate::error::Result;
use crate::models::{ListOrder, ListOwner};
use rusqlite::{Connection, params};

/// The saved sort of each list that is not newest first.
pub fn saved(conn: &Connection) -> Result<Vec<(String, ListOrder)>> {
    let mut stmt = conn.prepare("SELECT list_key, sort FROM list_sorts ORDER BY list_key")?;
    let rows = stmt.query_map([], |row| {
        let key: String = row.get(0)?;
        let sort: String = row.get(1)?;
        Ok((key, sort))
    })?;
    let mut saved = Vec::new();
    for row in rows {
        let (key, sort) = row?;
        if let Some(order) = ListOrder::parse(&sort)
            && order != ListOrder::NewestFirst
        {
            saved.push((key, order));
        }
    }
    Ok(saved)
}

/// The keys of the lists shown oldest first. Kept for callers that only ask
/// whether a list was turned around.
pub fn oldest_first(conn: &Connection) -> Result<Vec<String>> {
    Ok(saved(conn)?
        .into_iter()
        .filter(|(_, order)| *order == ListOrder::OldestFirst)
        .map(|(key, _)| key)
        .collect())
}

/// Show the list with `key` in `order`. `owner` is what the list belongs to,
/// which takes the saved order with it when it goes.
pub fn set(conn: &Connection, key: &str, owner: ListOwner, order: ListOrder) -> Result<()> {
    if order == ListOrder::NewestFirst {
        conn.execute("DELETE FROM list_sorts WHERE list_key = ?1", params![key])?;
        conn.execute(
            "DELETE FROM oldest_first_lists WHERE list_key = ?1",
            params![key],
        )?;
        return Ok(());
    }
    let (account_id, folder_id, label_id) = match owner {
        ListOwner::Unified => (None, None, None),
        ListOwner::Account(id) => (Some(id), None, None),
        ListOwner::Folder(id) => (None, Some(id), None),
        ListOwner::Label(id) => (None, None, Some(id)),
    };
    conn.execute(
        "INSERT INTO list_sorts (list_key, sort, account_id, folder_id, label_id)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(list_key) DO UPDATE SET
           sort = excluded.sort,
           account_id = excluded.account_id,
           folder_id = excluded.folder_id,
           label_id = excluded.label_id",
        params![key, order.as_str(), account_id, folder_id, label_id],
    )?;
    if order == ListOrder::OldestFirst {
        conn.execute(
            "INSERT INTO oldest_first_lists (list_key, account_id, folder_id, label_id)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(list_key) DO UPDATE SET
               account_id = excluded.account_id,
               folder_id = excluded.folder_id,
               label_id = excluded.label_id",
            params![key, account_id, folder_id, label_id],
        )?;
    } else {
        conn.execute(
            "DELETE FROM oldest_first_lists WHERE list_key = ?1",
            params![key],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::testutil;

    fn oldest_first_now(conn: &Connection, key: &str, owner: ListOwner) {
        set(conn, key, owner, ListOrder::OldestFirst).unwrap();
    }

    fn newest_first_now(conn: &Connection, key: &str) {
        set(conn, key, ListOwner::Unified, ListOrder::NewestFirst).unwrap();
    }

    #[test]
    fn lists_turn_around_and_back() {
        let conn = testutil::conn();
        testutil::seed_account(&conn);
        oldest_first_now(&conn, "Unified Inbox", ListOwner::Unified);
        oldest_first_now(&conn, "Folder:1", ListOwner::Folder(1));
        oldest_first_now(&conn, "Folder:1", ListOwner::Folder(1));
        assert_eq!(oldest_first(&conn).unwrap(), ["Folder:1", "Unified Inbox"]);

        newest_first_now(&conn, "Unified Inbox");
        newest_first_now(&conn, "Other");
        assert_eq!(oldest_first(&conn).unwrap(), ["Folder:1"]);
    }

    #[test]
    fn a_folder_keeps_the_sort_chosen_for_it() {
        let conn = testutil::conn();
        testutil::seed_account(&conn);
        conn.execute(
            "INSERT INTO folders (id, account_id, path, role) VALUES (2, 1, 'Projects', NULL)",
            [],
        )
        .unwrap();
        set(
            &conn,
            "Folder:2",
            ListOwner::Folder(2),
            ListOrder::SenderAsc,
        )
        .unwrap();
        set(
            &conn,
            "Unified Inbox",
            ListOwner::Unified,
            ListOrder::UnreadFirst,
        )
        .unwrap();
        assert_eq!(
            saved(&conn).unwrap(),
            [
                ("Folder:2".to_owned(), ListOrder::SenderAsc),
                ("Unified Inbox".to_owned(), ListOrder::UnreadFirst),
            ]
        );
    }

    #[test]
    fn an_order_goes_with_the_folder_label_or_account_it_belongs_to() {
        let conn = testutil::conn();
        testutil::seed_account(&conn);
        conn.execute(
            "INSERT INTO folders (id, account_id, path, role) VALUES (2, 1, 'Projects', NULL)",
            [],
        )
        .unwrap();
        oldest_first_now(&conn, "Folder:2", ListOwner::Folder(2));
        conn.execute("DELETE FROM folders WHERE id = 2", []).unwrap();
        assert!(saved(&conn).unwrap().is_empty());
    }
}
