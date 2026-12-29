CREATE TABLE child_view(sid TEXT PRIMARY KEY, device_id TEXT NOT NULL REFERENCES device(id) ON DELETE CASCADE, csrf TEXT NOT NULL, expires INTEGER NOT NULL, ticket INTEGER NOT NULL);
CREATE TABLE child_request(id TEXT PRIMARY KEY, device_id TEXT NOT NULL REFERENCES device(id) ON DELETE CASCADE, kind TEXT NOT NULL, subject TEXT NOT NULL, created INTEGER NOT NULL, result TEXT NOT NULL DEFAULT 'pending', answered INTEGER, note TEXT NOT NULL DEFAULT '');
CREATE INDEX request_device ON child_request(device_id,created);
CREATE INDEX event_report ON event_log(child_id,ts,type);
CREATE TABLE wipe_receipt(secret_hash TEXT PRIMARY KEY, owner INTEGER NOT NULL REFERENCES parent(id), created INTEGER NOT NULL);
