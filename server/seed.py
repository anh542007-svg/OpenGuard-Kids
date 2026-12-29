"""Optional manual sample data seeder for evaluator demonstrations.

Run explicitly: `python -m server.seed` (never called automatically on server startup).
All generated records comply with NT2/F3 (7-column event_log, safe domains only).
"""
import argparse
from datetime import datetime, timedelta
import json
import sys

from server.analytics import VN
from server.common import digest, now
import server.db as server_db
from server.event_store import store
from server.privacy import reveal, seal


def seed_demo_data(child_id=None, *, force=False, days=7):
    if not (server_db.DATA / "server.sqlite3").exists():
        raise RuntimeError("Chưa thấy cơ sở dữ liệu server.sqlite3. Hãy chạy 1-server.cmd trước.")
    stamp = now()
    with server_db.engine.begin() as db:
        server_db.ensure_auxiliary_tables(db)
        if child_id is None:
            child = db.exec_driver_sql(
                "SELECT id, parent_id, alias, version FROM child ORDER BY id LIMIT 1"
            ).mappings().first()
        else:
            child = db.exec_driver_sql(
                "SELECT id, parent_id, alias, version FROM child WHERE id=?",
                (child_id,),
            ).mappings().first()
        if not child:
            raise RuntimeError("Không tìm thấy hồ sơ trẻ trong cơ sở dữ liệu.")
        cid = child["id"]
        pid = child["parent_id"]
        ver = child["version"]
        existing = db.exec_driver_sql(
            "SELECT COUNT(*) FROM event_log WHERE child_id=?", (cid,)
        ).scalar_one()
        if existing and not force:
            raise RuntimeError(
                f"Hồ sơ #{cid} đã có {existing} sự kiện. Dùng --force nếu vẫn muốn nạp thêm dữ liệu mẫu."
            )

        dev_id = f"seed{cid:04d}-0000-4000-8000-000000000001"
        if not db.exec_driver_sql("SELECT 1 FROM device WHERE id=?", (dev_id,)).first():
            db.exec_driver_sql(
                """INSERT INTO device(id,child_id,fingerprint_hash,access_hash,access_until,
                   refresh_hash,refresh_until,last_seen,reported_version,used_sec)
                   VALUES(?,?,?,?,0,?,0,?,?,0)""",
                (
                    dev_id,
                    cid,
                    digest("seed-fp-" + dev_id),
                    digest("seed-acc-" + dev_id),
                    digest("seed-ref-" + dev_id),
                    stamp - 300,
                    ver,
                ),
            )

        local_now = datetime.fromtimestamp(stamp, VN)
        today = local_now.date()
        app_plan = [
            ("code.exe", 9, 25 * 60),
            ("msedge.exe", 10, 18 * 60),
            ("winword.exe", 14, 22 * 60),
            ("notepad.exe", 16, 12 * 60),
            ("calculatorapp.exe", 19, 8 * 60),
            ("minecraft.exe", 20, 15 * 60),
        ]
        safe_domains = [
            "khanacademy.org",
            "moet.gov.vn",
            "hcmus.edu.vn",
            "wikipedia.org",
            "youtube.com",
        ]
        blocked_domains = [
            "games-01.example.org",
            "roblox.com",
            "tiktok.com",
            "facebook.com",
        ]

        inserted = 0
        for offset in range(days - 1, -1, -1):
            day = today - timedelta(days=offset)
            day_base = datetime.combine(day, datetime.min.time(), tzinfo=VN)
            factor = 1.25 if day.weekday() >= 5 else 1.0
            for idx, (exe, hour, base_sec) in enumerate(app_plan):
                ts = int((day_base + timedelta(hours=hour, minutes=10 + idx * 3)).timestamp())
                if ts >= stamp:
                    continue
                dur = int(base_sec * factor * (0.85 + 0.1 * ((offset + idx) % 4)))
                key_base = f"seed-{cid}-{day.isoformat()}-app-{idx}"
                if store(db, dev_id, cid, key_base + "-start", "app_start", exe, 0, ts, ver):
                    inserted += 1
                if store(db, dev_id, cid, key_base + "-stop", "app_stop", exe, dur, ts + min(dur, 600), ver):
                    inserted += 1

            for d_idx, dom in enumerate(safe_domains):
                for rep in range(2 + (offset + d_idx) % 3):
                    ts = int((day_base + timedelta(hours=9 + d_idx * 2, minutes=5 + rep * 7)).timestamp())
                    if ts >= stamp:
                        continue
                    key = f"seed-{cid}-{day.isoformat()}-dom-{d_idx}-{rep}"
                    if store(db, dev_id, cid, key, "domain_query", dom, 0, ts, ver):
                        inserted += 1

            for b_idx, dom in enumerate(blocked_domains):
                ts = int((day_base + timedelta(hours=15 + b_idx, minutes=20)).timestamp())
                if ts >= stamp:
                    continue
                key = f"seed-{cid}-{day.isoformat()}-blk-{b_idx}"
                if store(db, dev_id, cid, key, "blocked_domain", dom, 0, ts, ver):
                    inserted += 1

        req_domain_id = f"seed-req-dom-{cid}"
        if not db.exec_driver_sql("SELECT 1 FROM child_request WHERE id=?", (req_domain_id,)).first():
            db.exec_driver_sql(
                "INSERT INTO child_request(id,device_id,kind,subject,created,result,note) VALUES(?,?,?,?,?,'pending','')",
                (req_domain_id, dev_id, "domain", "example.org", stamp - 3600),
            )
        req_time_id = f"seed-req-time-{cid}"
        if not db.exec_driver_sql("SELECT 1 FROM child_request WHERE id=?", (req_time_id,)).first():
            db.exec_driver_sql(
                "INSERT INTO child_request(id,device_id,kind,subject,created,result,answered,note) VALUES(?,?,?,?,?,'approved',?,?)",
                (req_time_id, dev_id, "time", "", stamp - 86400, stamp - 86000, "Phụ huynh đồng ý cho em thêm 15 phút."),
            )
            store(db, dev_id, cid, f"seed-unlock-{cid}", "unlock_request", "", 0, stamp - 86400, ver)

        for t_idx, (title, state) in enumerate((
            ("Hoàn thành bài tập Toán", "open"),
            ("Đọc 20 trang sách khoa học", "approved"),
        )):
            tid = f"seed-task-{cid}-{t_idx}"
            if not db.exec_driver_sql("SELECT 1 FROM family_task WHERE id=?", (tid,)).first():
                db.exec_driver_sql(
                    "INSERT INTO family_task(id,child_id,title,created,state,device_id,updated) VALUES(?,?,?,?,?,?,?)",
                    (tid, cid, seal(title, "task"), stamp - 43200 * (t_idx + 1), state, dev_id if state != "open" else None, stamp - 3600),
                )

        if not db.exec_driver_sql(
            "SELECT 1 FROM audit WHERE child_id=? AND action='policy'", (cid,)
        ).first():
            db.exec_driver_sql(
                "INSERT INTO audit(at,parent_id,child_id,action,ip,old_value,new_value) VALUES(?,?,?,?,?,?,?)",
                (
                    stamp - 7200,
                    pid,
                    cid,
                    "policy",
                    seal("127.0.0.1", "ip"),
                    json.dumps({"weekday_minutes": 90, "weekend_minutes": 120}),
                    json.dumps({"weekday_minutes": 90, "weekend_minutes": 120, "web_mode": "standard"}),
                ),
            )

        alias = reveal(child["alias"], "alias")
    return {"child_id": cid, "alias": alias, "inserted_events": inserted}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Nạp dữ liệu mẫu cho báo cáo OGK (chạy thủ công).")
    parser.add_argument("--child-id", type=int, default=None, help="ID hồ sơ trẻ (mặc định: hồ sơ đầu tiên)")
    parser.add_argument("--days", type=int, default=7, help="Số ngày dữ liệu mẫu (1..30, mặc định 7)")
    parser.add_argument("--force", action="store_true", help="Nạp thêm ngay cả khi hồ sơ đã có sự kiện")
    args = parser.parse_args(argv)
    if not 1 <= args.days <= 30:
        parser.exit(2, "Số ngày mẫu phải từ 1 đến 30.\n")
    try:
        summary = seed_demo_data(child_id=args.child_id, force=args.force, days=args.days)
    except RuntimeError as exc:
        print(f"Không nạp được dữ liệu mẫu: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
    print(
        f"Đã nạp {summary['inserted_events']} sự kiện mẫu ({args.days} ngày) cho hồ sơ "
        f"#{summary['child_id']} ({summary['alias']})."
    )
    print(f"Mở Dashboard → /reports/{summary['child_id']} để xem biểu đồ, bản đồ nhiệt và xuất CSV/PDF.")


if __name__ == "__main__":
    main()