"""Persist activity and transport/operational metadata in separate tables."""

def store(db, device_id, child_id, key, kind, subject, duration, ts, policy_id):
    # Caller owns the write transaction; failure rolls back receipt and payload.
    receipt = db.exec_driver_sql(
        'INSERT INTO event_receipt(device_id,batch_key,ts) VALUES(?,?,?) '
        'ON CONFLICT(device_id,batch_key) DO NOTHING', (device_id,key,ts))
    if not receipt.rowcount:
        return False
    if kind == 'clock_drift':
        db.exec_driver_sql('INSERT INTO clock_warning(device_id,ts,policy_id) VALUES(?,?,?)',
                           (device_id,ts,policy_id))
    else:
        db.exec_driver_sql('INSERT INTO event_log(ts,device_id,child_id,type,subject,duration_sec,policy_id) VALUES(?,?,?,?,?,?,?)',
                           (ts,device_id,child_id,kind,subject,duration,policy_id))
    return True
