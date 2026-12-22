-- The sort each mail list keeps. A list missing here stays newest first.
-- Lists that were only turned around keep that as oldest first.
CREATE TABLE list_sorts (
  list_key TEXT PRIMARY KEY NOT NULL,
  sort TEXT NOT NULL,
  account_id INTEGER REFERENCES accounts(id) ON DELETE CASCADE,
  folder_id INTEGER REFERENCES folders(id) ON DELETE CASCADE,
  label_id INTEGER REFERENCES labels(id) ON DELETE CASCADE
) WITHOUT ROWID;

INSERT INTO list_sorts (list_key, sort, account_id, folder_id, label_id)
SELECT list_key, 'oldest', account_id, folder_id, label_id FROM oldest_first_lists;
