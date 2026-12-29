CREATE TABLE two_factor(
    parent_id INTEGER PRIMARY KEY REFERENCES parent(id) ON DELETE CASCADE,
    secret TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
    setup_session TEXT,
    expires INTEGER NOT NULL,
    last_step INTEGER NOT NULL,
    recovery TEXT NOT NULL
);
