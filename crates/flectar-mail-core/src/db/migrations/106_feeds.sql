-- RSS and Atom feeds kept on this device. Each feed is a folder of local
-- mail, so its entries use the same list, reader, and read state as mail.
CREATE TABLE feeds (
  id INTEGER PRIMARY KEY,
  folder_id INTEGER NOT NULL UNIQUE REFERENCES folders(id) ON DELETE CASCADE,
  url TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  etag TEXT,
  last_modified TEXT,
  fetched_at INTEGER,
  error TEXT
);

-- One row per entry already filed, so a later fetch leaves its read state.
CREATE TABLE feed_items (
  feed_id INTEGER NOT NULL REFERENCES feeds(id) ON DELETE CASCADE,
  item_id TEXT NOT NULL,
  message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
  PRIMARY KEY (feed_id, item_id)
);
