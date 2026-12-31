-- Every save adds a row, so earlier versions are kept. The highest version is current.
CREATE TABLE budget_versions (
  version  INTEGER PRIMARY KEY,
  data     TEXT NOT NULL,
  saved_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE TABLE login_attempts (
  ip TEXT NOT NULL,
  at INTEGER NOT NULL
);
CREATE INDEX login_attempts_at ON login_attempts (at);
