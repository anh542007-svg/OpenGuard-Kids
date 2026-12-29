CREATE TABLE family_task(
    id TEXT PRIMARY KEY,
    child_id INTEGER NOT NULL REFERENCES child(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    created INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('open','submitted','approved','cancelled')),
    device_id TEXT REFERENCES device(id) ON DELETE SET NULL,
    updated INTEGER NOT NULL
);
CREATE INDEX task_child_state ON family_task(child_id,state,updated);
