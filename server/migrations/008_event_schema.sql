ALTER TABLE event_log RENAME TO event_log_v7;
DROP INDEX event_report;
CREATE TABLE event_log (
    ts INTEGER NOT NULL,
    device_id TEXT NOT NULL REFERENCES device(id),
    child_id INTEGER NOT NULL REFERENCES child(id),
    type TEXT NOT NULL CHECK(type IN ('app_start','app_stop','domain_query','blocked_app','blocked_domain','quota_warning','locked','unlock_request','override_granted')),
    subject TEXT NOT NULL,
    duration_sec INTEGER NOT NULL,
    policy_id INTEGER NOT NULL
);
CREATE INDEX event_report ON event_log(child_id,ts,type);
CREATE TABLE event_receipt (
    device_id TEXT NOT NULL REFERENCES device(id) ON DELETE CASCADE,
    batch_key TEXT NOT NULL,
    ts INTEGER NOT NULL,
    PRIMARY KEY(device_id,batch_key)
);
CREATE INDEX event_receipt_expiry ON event_receipt(ts);
CREATE TABLE clock_warning (
    device_id TEXT NOT NULL REFERENCES device(id) ON DELETE CASCADE,
    ts INTEGER NOT NULL,
    policy_id INTEGER NOT NULL
);
CREATE INDEX clock_warning_device ON clock_warning(device_id,ts);
INSERT INTO event_receipt(device_id,batch_key,ts) SELECT device_id,batch_key,ts FROM event_log_v7;
INSERT INTO clock_warning(device_id,ts,policy_id) SELECT device_id,ts,policy_id FROM event_log_v7 WHERE type='clock_drift';
INSERT INTO event_log(ts,device_id,child_id,type,subject,duration_sec,policy_id) SELECT ts,device_id,child_id,type,subject,duration_sec,policy_id FROM event_log_v7 WHERE type<>'clock_drift';
DROP TABLE event_log_v7;
