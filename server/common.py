import time, hashlib, secrets
import tldextract

registrable=tldextract.TLDExtract(suffix_list_urls=(),cache_dir=None)
from fastapi import HTTPException
from fastapi.responses import HTMLResponse
from jinja2 import Environment, FileSystemLoader, select_autoescape
from server.db import ROOT,engine

templates = Environment(loader=FileSystemLoader(ROOT / "dashboard"), autoescape=select_autoescape())
COOKIE = {"secure": True, "httponly": True, "samesite": "lax"}


# Keep the running server's report windows, heartbeat and token deadlines on one clock.
_WALL_AT_START = time.time()
_MONO_AT_START = time.monotonic()

def restore_server_clock(db, boot):
    global _WALL_AT_START, _MONO_AT_START
    wall, mono = time.time(), time.monotonic()
    db.exec_driver_sql("CREATE TABLE IF NOT EXISTS server_clock (id INTEGER PRIMARY KEY, boot TEXT, epoch REAL, mono REAL)")
    previous = db.exec_driver_sql("SELECT boot, epoch, mono FROM server_clock WHERE id=1").first()
    if previous and boot and boot == previous.boot and mono >= previous.mono:
        wall = previous.epoch + (mono - previous.mono)
    elif previous:
        wall = max(wall, previous.epoch)
    db.exec_driver_sql("INSERT OR REPLACE INTO server_clock VALUES (1,?,?,?)", (boot, wall, mono))
    _WALL_AT_START, _MONO_AT_START = wall, mono


def now():
    return int(_WALL_AT_START + (time.monotonic() - _MONO_AT_START))


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def page(**context):
    return HTMLResponse(templates.get_template("panel.html").render(**context),
                        headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY"})


def write_lock(db):
    db.exec_driver_sql("BEGIN IMMEDIATE")


def limit(request, action, maximum):
    bucket = digest(action + request.client.host)
    stamp = now()
    with engine.begin() as db:
        write_lock(db)
        db.exec_driver_sql("DELETE FROM throttle WHERE started<=?", (stamp-60,))
        db.exec_driver_sql("""INSERT INTO throttle VALUES(?,?,1)
                           ON CONFLICT(bucket) DO UPDATE SET n=n+1""", (bucket, stamp))
        count = db.exec_driver_sql("SELECT n FROM throttle WHERE bucket=?", (bucket,)).scalar_one()
    if count > maximum:
        raise HTTPException(429, "Hãy thử lại sau một phút")


def session(db, request):
    return db.exec_driver_sql("SELECT s.*,p.role FROM session s JOIN parent p ON p.id=s.parent_id WHERE s.id_hash=? AND s.expires>?",
                              (digest(request.cookies.get("ogk_sid", "")), now())).mappings().first()


def check_csrf(expected, supplied):
    if not expected or not secrets.compare_digest(expected.encode(), supplied.encode()):
        raise HTTPException(403, "Biểu mẫu hết hiệu lực. Hãy tải lại trang.")


def parent_form(db, request, csrf):
    current = session(db, request)
    if not current:
        raise HTTPException(401, "Cần đăng nhập lại")
    if current["role"]!="parent" and request.url.path!="/auth/logout":
        raise HTTPException(403)
    check_csrf(current["csrf"], csrf)
    return current


def device_policy(db, auth):
    scheme, _, credential = auth.partition(" ")
    if scheme.lower() != "bearer":
        raise HTTPException(401, "Thiếu access token")
    row = db.exec_driver_sql("""SELECT d.id,c.id AS child_id,c.policy,c.version FROM device d
                             JOIN child c ON d.child_id=c.id WHERE access_hash=? AND access_until>?""",
                             (digest(credential), now())).mappings().first()
    if not row:
        raise HTTPException(401, "Access token hết hiệu lực")
    return row




COMMAND_LABELS={"lock":"Khóa theo yêu cầu","unlock":"Bỏ khóa theo yêu cầu","plus15":"Cộng 15 phút"}


def queue_command(db,request,parent_id,child_id,device_id,action,command_id):
    from server.privacy import seal
    stamp=now()
    db.exec_driver_sql("INSERT INTO pending VALUES(?,?,?,?)",(command_id,device_id,action,stamp))
    label=COMMAND_LABELS[action]+" · "+device_id[:8]
    db.exec_driver_sql("""INSERT INTO audit(at,parent_id,child_id,action,ip,old_value,new_value,command_ref)
                          VALUES(?,?,?,?,?,?,?,?)""",
                       (stamp,parent_id,child_id,label,seal(request.client.host,"ip"),
                        "Chưa áp dụng","Đã gửi, chờ máy xác nhận",command_id))
