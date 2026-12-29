import asyncio
import csv
import io
import json
import re
import secrets
import uuid
from datetime import datetime
from pathlib import Path
from contextlib import asynccontextmanager, suppress
from fastapi import APIRouter, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from server.analytics import report, compact, VN
from server.db import engine
import server.db as server_db
from server.backup_cleanup import cleanup_legacy_backup
from server.privacy import reveal,seal
from server.common import (queue_command,templates, now, session, check_csrf, parent_form, device_policy,
                        COOKIE, digest, write_lock)

router = APIRouter()
KEEP = 90*86400
CHILD_COOKIE = "ogk_child"
ACTIONS = {"consent_pair":"Đồng ý ghép máy", "device_enrolled":"Đã ghép máy", "policy":"Đổi quy tắc",
           "command":"Gửi lệnh", "review":"Trả lời yêu cầu", "child_created":"Tạo hồ sơ","device_revoked":"Ngắt ghép thiết bị","pause":"Thay đổi thời gian tạm nghỉ", "password_reset":"Đặt lại mật khẩu cục bộ", "password_changed":"Đổi mật khẩu", "login_locked":"Tạm khóa đăng nhập", "child_erased":"Xóa hồ sơ"}

_ACTIVE_DB_FILES = frozenset({
    "server.sqlite3",
    "server.sqlite3-wal",
    "server.sqlite3-shm",
    "server.sqlite3-journal",
})
_BACKUP_DB_RE = re.compile(
    r"^(?:server\.sqlite3\..+|.*v[0-9]+.*\.sqlite3.*|.+\.sqlite3\.(?:bak|old|backup|orig|tmp).*|.+\.db\.(?:bak|old|backup).*)$",
    re.IGNORECASE,
)


def purge_stale_db_backups(data_dir, *, force=False, cutoff_ts=None, strict=False):
    """Safely remove legacy v7, expired, or orphaned SQLite backup files from data_dir."""
    root = Path(data_dir)
    if not root.is_dir():
        return []
    removed = []
    for entry in root.iterdir():
        try:
            if entry.is_symlink() or not entry.is_file():
                continue
            name = entry.name
            low = name.lower()
            if low in _ACTIVE_DB_FILES or not _BACKUP_DB_RE.match(name):
                continue
            is_legacy_v7 = bool(re.search(r"(?:^|[._-])v[0-7](?:$|[._-])", low))
            expired = cutoff_ts is not None and entry.stat().st_mtime < cutoff_ts
            if force or is_legacy_v7 or expired:
                entry.unlink(missing_ok=True)
                removed.append(name)
        except OSError:
            if strict:
                raise
            continue
    return sorted(removed)


def _checkpoint_wal():
    try:
        with engine.connect() as db:
            db.exec_driver_sql("PRAGMA wal_checkpoint(TRUNCATE)")
    except Exception:
        pass


def cleanup():
    cleanup_legacy_backup(server_db.DATA)
    cutoff = now()-KEEP
    with engine.begin() as db:
        for table, col in [
            ("event_log","ts"),("event_receipt","ts"),("clock_warning","ts"),
            ("device_app","last_seen"),("audit","at"),("child_request","created"),
            ("family_task","updated"),("throttle","started"),
        ]:
            db.exec_driver_sql(f"DELETE FROM {table} WHERE {col}<?",(cutoff,))
        db.exec_driver_sql("DELETE FROM child_view WHERE expires<=?",(now(),))
        db.exec_driver_sql("DELETE FROM session WHERE expires<=?",(now(),))
        db.exec_driver_sql("DELETE FROM two_factor WHERE enabled=0 AND expires<=?",(now(),))
        db.exec_driver_sql("DELETE FROM pairing WHERE expires<=?",(now(),))
    purge_stale_db_backups(server_db.DATA, force=False, cutoff_ts=cutoff)
    _checkpoint_wal()


@asynccontextmanager
async def lifecycle(app):
    from agent.timebase import boot_marker
    from server.common import restore_server_clock
    with engine.begin() as db:
        write_lock(db)
        restore_server_clock(db, boot_marker())
        from server.db import ensure_auxiliary_tables
        ensure_auxiliary_tables(db)
    await asyncio.to_thread(cleanup)
    async def repeat():
        while True:
            await asyncio.sleep(3600)
            await asyncio.to_thread(cleanup)
    job=asyncio.create_task(repeat())
    try:
        yield
    finally:
        job.cancel()
        with suppress(asyncio.CancelledError):
            await job


def html(name,**context):
    return HTMLResponse(templates.get_template(name).render(**context),
                        headers={"Cache-Control":"no-store","Referrer-Policy":"no-referrer","X-Frame-Options":"DENY"})


def stamp(ts):
    return datetime.fromtimestamp(ts,VN).strftime("%d/%m %H:%M")


def duration(s):
    minutes,seconds=divmod(int(s),60)
    return f"{minutes} phút {seconds} giây" if minutes else f"{seconds} giây"


templates.filters.update(vntime=stamp,elapsed=duration,compact=compact)


def parent_scope(db,request,child_id,csrf=None):
    user=parent_form(db,request,csrf) if csrf is not None else session(db,request)
    if not user:
        raise HTTPException(401,"Vui lòng đăng nhập")
    if user["role"]!="parent":
        raise HTTPException(403)
    child=db.exec_driver_sql("SELECT * FROM child WHERE id=? AND parent_id=?",(child_id,user["parent_id"])).mappings().first()
    if not child:
        raise HTTPException(404)
    return user,dict(child,alias=reveal(child["alias"],"alias"))


def child_scope(db,request,csrf=None):
    scope=db.exec_driver_sql("""SELECT c.*,v.device_id,v.csrf FROM child_view v JOIN device d ON d.id=v.device_id
             JOIN child c ON c.id=d.child_id WHERE v.sid=? AND v.ticket=0 AND v.expires>?""",
             (digest(request.cookies.get(CHILD_COOKIE,"")),now())).mappings().first()
    if not scope:
        raise HTTPException(401,"Em hãy mở lại báo cáo từ cửa sổ OGK.")
    if csrf is not None:
        check_csrf(scope["csrf"],csrf)
    return dict(scope,alias=reveal(scope["alias"],"alias"))


def family_page(db,child,user,period,kid=False,day=None,requests_page=1,audit_page=1):
    cid=child["id"]
    if not 1<=requests_page<=100000 or not 1<=audit_page<=100000:
        raise HTTPException(400,"Số trang không hợp lệ")
    size=12
    req=db.exec_driver_sql("""SELECT r.* FROM child_request r JOIN device d ON d.id=r.device_id
                           WHERE d.child_id=? ORDER BY r.created DESC,r.rowid DESC LIMIT ? OFFSET ?""",
                           (cid,size+1,(requests_page-1)*size)).mappings().all()
    audit=db.exec_driver_sql("""SELECT a.*,p.login FROM audit a JOIN parent p ON p.id=a.parent_id
                             WHERE a.child_id=? ORDER BY a.at DESC,a.id DESC LIMIT ? OFFSET ?""",
                             (cid,size+1,(audit_page-1)*size)).mappings().all()
    task_rows=db.exec_driver_sql("""SELECT id,title,state FROM family_task WHERE child_id=?
            ORDER BY CASE state WHEN 'submitted' THEN 0 WHEN 'open' THEN 1 ELSE 2 END, updated DESC,rowid DESC LIMIT 30""",
            (cid,)).mappings()
    tasks=[dict(t,title=reveal(t["title"],"task")) for t in task_rows]
    more_audit=len(audit)>size
    audit=[dict(a,ip=reveal(a["ip"],"ip")) for a in audit[:size]]
    return html("family.html",child=child,kid=kid,csrf=user["csrf"],period=period,day=day or "",
                tasks=tasks,requests=req[:size],more_req=len(req)>size,more_audit=more_audit,
                requests_page=requests_page,audit_page=audit_page,
                report=report(db,cid,period,day,now()),audit=audit,actions=ACTIONS)


@router.get("/reports/{child_id}")
def parent_report(request:Request,child_id:int,period:str="week",day:str|None=None,requests_page:int=1,audit_page:int=1):
    with engine.connect() as db:
        user,child=parent_scope(db,request,child_id)
        return family_page(db,child,user,period,day=day,requests_page=requests_page,audit_page=audit_page)


@router.get("/reports/{child_id}/csv")
def download(request:Request,child_id:int,period:str="week",day:str|None=None):
    with engine.connect() as db:
        parent_scope(db,request,child_id)
        data=report(db,child_id,period,day,now())
    f=io.StringIO()
    w=csv.writer(f)
    w.writerow(["Ngày","Thời lượng (giây)"])
    w.writerows(data["daily"])
    for title,header,rows in [("Ứng dụng",("Tên ứng dụng","Giây"),data["apps"]),
                              ("Tên miền",("Tên miền","Lượt hỏi DNS"),data["domains"]),
                              ("Miền bị chặn",("Tên miền","Lượt chặn DNS"),data["blocked_sites"])]:
        w.writerow([]);w.writerow([title]);w.writerow(header);w.writerows(rows)
    w.writerow([]);w.writerow(["Số lần bị chặn",data["blocks"]])
    return Response("\ufeff"+f.getvalue(),media_type="text/csv",headers={"Content-Disposition":f"attachment; filename=OGK-{period}.csv","Cache-Control":"no-store"})


@router.post("/child-ticket")
def child_ticket(authorization:str=Header(default="")):
    token=secrets.token_urlsafe(32)
    with engine.begin() as db:
        dev=device_policy(db,authorization)
        db.exec_driver_sql("INSERT INTO child_view VALUES(?,?,?,?,1)",(digest(token),dev["id"],"",now()+60))
    return {"ticket":token}


@router.get("/child/open")
def open_child():
    return html("child-open.html")


@router.post("/child/enter")
def child_enter(request:Request,ticket:str=Form(max_length=128)):
    with engine.begin() as db:
        row=db.exec_driver_sql("DELETE FROM child_view WHERE sid=? AND ticket=1 AND expires>? RETURNING device_id",
                               (digest(ticket),now())).first()
        if not row:
            raise HTTPException(401,"Vé đã hết hạn. Em hãy mở lại từ OGK.")
        db.exec_driver_sql("DELETE FROM session WHERE id_hash=?",(digest(request.cookies.get("ogk_sid","")),))
        token=secrets.token_urlsafe(32)
        db.exec_driver_sql("INSERT INTO child_view VALUES(?,?,?,?,0)",(digest(token),row[0],secrets.token_urlsafe(32),now()+3600))
    resp=RedirectResponse("/child/report",303)
    resp.delete_cookie("ogk_sid",**COOKIE)
    resp.set_cookie(CHILD_COOKIE,token,path="/child",max_age=3600,**COOKIE)
    return resp


@router.get("/child/report")
def kid_report(request:Request,period:str="today",day:str|None=None,requests_page:int=1,audit_page:int=1):
    with engine.connect() as db:
        child=child_scope(db,request)
        return family_page(db,child,child,period,True,day,requests_page,audit_page)


def normalize_domain(value):
    try:
        value=value.strip().rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise HTTPException(422,"Tên miền không hợp lệ") from None
    if len(value)>253 or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",value):
        raise HTTPException(422,"Chỉ nhập tên miền, ví dụ example.org")
    from server.common import registrable
    parsed=registrable(value)
    if parsed.suffix and not parsed.domain:
        raise HTTPException(422,"Nhập một website cụ thể thay vì hậu tố dùng chung.")
    return value


from agent.catalog import Catalog

preview_catalog=Catalog()


@router.post("/reports/{child_id}/domain-check")
def domain_check(request:Request,child_id:int,csrf:str=Form(),domain:str=Form(max_length=253)):
    with engine.connect() as db:
        user,child=parent_scope(db,request,child_id,csrf)
        domain=normalize_domain(domain)
        rules=json.loads(child["policy"])
        action,reason=preview_catalog.explain(domain,rules)
        if rules.get("pause_until",0)>now():
            action,reason="allow","Phụ huynh đang tạm nghỉ kiểm soát."
        return html("domain-check.html",domain=domain,alias=child["alias"],version=child["version"],
                    result={"allow":"Cho phép","block":"Chặn","safesearch":"SafeSearch"}[action],reason=reason)


def record_request(db,child,kind,subject):
    request_id=str(uuid.uuid4())
    created=now()
    inserted=db.exec_driver_sql("""INSERT INTO child_request(id,device_id,kind,subject,created)
                       SELECT ?,?,?,?,? WHERE NOT EXISTS(SELECT 1 FROM child_request
                       WHERE device_id=? AND kind=? AND subject=? AND result='pending')""",
                       (request_id,child["device_id"],kind,subject,created,child["device_id"],kind,subject))
    if inserted.rowcount and kind=="time":
        from server.event_store import store
        store(db,child["device_id"],child["id"],request_id,"unlock_request","",0,created,child["version"])


@router.post("/device/time-request")
def device_time_request(authorization:str=Header(default="")):
    with engine.begin() as db:
        write_lock(db)
        dev=device_policy(db,authorization)
        record_request(db,dict(id=dev["child_id"],device_id=dev["id"],version=dev["version"]), "time", "")
    return {"ok": True}


@router.post("/child/requests")
def ask(request:Request,csrf:str=Form(),kind:str=Form(),subject:str=Form(default="",max_length=253)):
    if kind not in ("time","domain"):
        raise HTTPException(422)
    subject=normalize_domain(subject) if kind=="domain" else ""
    with engine.begin() as db:
        write_lock(db)
        child=child_scope(db,request,csrf)
        record_request(db,child,kind,subject)
    return RedirectResponse("/child/report#requests",303)


@router.post("/reports/{child_id}/review")
def review(request:Request,child_id:int,csrf:str=Form(),rid:str=Form(),decision:str=Form()):
    if decision not in ("approved","declined"):
        raise HTTPException(422)
    with engine.begin() as db:
        write_lock(db)
        user,child=parent_scope(db,request,child_id,csrf)
        r=db.exec_driver_sql("""SELECT r.* FROM child_request r JOIN device d ON d.id=r.device_id
                              WHERE r.id=? AND d.child_id=?""",(rid,child_id)).mappings().first()
        if not r:
            raise HTTPException(404)
        if r["result"]=="pending":
            note="Phụ huynh đã xem và giữ quy tắc hiện tại."
            if decision=="approved":
                if r["kind"]=="time":
                    queue_command(db,request,user["parent_id"],child_id,r["device_id"],"plus15",rid)
                    note="Phụ huynh đồng ý cho em thêm 15 phút."
                else:
                    rules=json.loads(child["policy"])
                    rules["permitted_domains"]=sorted(set(rules.get("permitted_domains",[]))|{r["subject"]})
                    if preview_catalog.decide(r["subject"],rules)=="block":
                        raise HTTPException(422,"Miền này thuộc quy tắc DNS của máy. Hãy chọn giữ quy tắc để gửi phản hồi chính xác.")
                    new=json.dumps(rules)
                    db.exec_driver_sql("UPDATE child SET policy=?,version=version+1 WHERE id=?",(new,child_id))
                    audit_change(db,request,user,child_id,"policy",child["policy"],new)
                    note="Phụ huynh đã cho phép miền này."
            db.exec_driver_sql("UPDATE child_request SET result=?,answered=?,note=? WHERE id=?",(decision,now(),note,rid))
            audit_change(db,request,user,child_id,"review",f"Yêu cầu {rid[:8]} · pending",f"Yêu cầu {rid[:8]} · {decision}")
    return RedirectResponse(f"/reports/{child_id}#requests",303)


def audit_change(db,request,user,cid,action,old,new):
    db.exec_driver_sql("INSERT INTO audit(at,parent_id,child_id,action,ip,old_value,new_value) VALUES(?,?,?,?,?,?,?)",
                       (now(),user["parent_id"],cid,action,seal(request.client.host,"ip"),old,new))


@router.post("/children/create")
def create_child(request:Request,csrf:str=Form(),alias:str=Form(min_length=1,max_length=48)):
    from server.db import default_policy
    if not alias.strip():
        raise HTTPException(422)
    with engine.begin() as db:
        user=parent_form(db,request,csrf)
        cid=db.exec_driver_sql("INSERT INTO child(parent_id,alias,policy) VALUES(?,?,?) RETURNING id",
                               (user["parent_id"],seal(alias.strip(),"alias"),json.dumps(default_policy()))).scalar_one()
        audit_change(db,request,user,cid,"child_created","Chưa có hồ sơ","Đã tạo hồ sơ với chính sách mặc định")
    return RedirectResponse("/",303)


@router.post("/reports/{child_id}/erase")
def erase(request:Request,child_id:int,csrf:str=Form(),confirm:str=Form()):
    with engine.begin() as db:
        write_lock(db)
        user,child=parent_scope(db,request,child_id,csrf)
        if confirm!=child["alias"]:
            raise HTTPException(422,"Nhập đúng tên hồ sơ để xác nhận xóa")
        # Do not report erasure while an obsolete database copy retains activity.
        try:
            cleanup_legacy_backup(server_db.DATA)
            purge_stale_db_backups(server_db.DATA, force=True, strict=True)
        except OSError as exc:
            raise HTTPException(503, "Không thể dọn bản sao lưu cũ; cần quản trị viên kiểm tra.") from exc
        db.exec_driver_sql("""INSERT OR IGNORE INTO wipe_receipt SELECT refresh_hash,?,? FROM device
                              WHERE child_id=? AND refresh_until>0""",
                           (user["parent_id"],now(),child_id))
        db.exec_driver_sql("DELETE FROM pending WHERE device_id IN (SELECT id FROM device WHERE child_id=?)",(child_id,))
        for table in ("event_log","audit","pairing","device"):
            db.exec_driver_sql(f"DELETE FROM {table} WHERE child_id=?",(child_id,))
        db.exec_driver_sql("DELETE FROM child WHERE id=?",(child_id,))
        # Account-only receipt, deliberately without name, ID, device or activity of the erased child.
        audit_change(db,request,user,None,"child_erased","Có hồ sơ","Đã xóa hồ sơ trên máy chủ; máy ngoại tuyến xóa khi kết nối lại")
    _checkpoint_wal()
    return RedirectResponse("/",303)


@router.post("/device/wipe-status")
def wipe_status(authorization:str=Header(default=""),ack:bool=False):
    scheme,_,secret=authorization.partition(" ")
    if scheme!="Bearer" or not secret:
        raise HTTPException(401)
    with engine.begin() as db:
        pending=db.exec_driver_sql("SELECT 1 FROM wipe_receipt WHERE secret_hash=?",(digest(secret),)).first()
        if pending and ack:
            db.exec_driver_sql("DELETE FROM wipe_receipt WHERE secret_hash=?",(digest(secret),))
    return {"wipe":bool(pending)}


@router.post("/reports/{child_id}/measure-revision")
def measure_revision(request:Request,child_id:int,device_id:str=Form(),csrf:str=Form()):
    with engine.begin() as db:
        write_lock(db)
        user,child=parent_scope(db,request,child_id,csrf)
        if not db.exec_driver_sql("SELECT 1 FROM device WHERE id=? AND child_id=? AND refresh_until>0",(device_id,child_id)).first():
            raise HTTPException(404)
        version=db.exec_driver_sql("UPDATE child SET version=version+1 WHERE id=? RETURNING version",(child_id,)).scalar_one()
        audit_change(db,request,user,child_id,"Đo độ trễ M4",str(version-1),str(version))
        return {"version":version}


@router.post("/reports/{child_id}/devices/{device_id}/revoke")
def revoke_device(request:Request,child_id:int,device_id:str,csrf:str=Form(),confirm:str=Form(),intent:str=Form(default="revoke")):
    with engine.begin() as db:
        write_lock(db)
        user,_=parent_scope(db,request,child_id,csrf)
        device=db.exec_driver_sql("SELECT refresh_hash,refresh_until FROM device WHERE id=? AND child_id=?",
                                  (device_id,child_id)).mappings().first()
        if not device:
            raise HTTPException(404)
        if confirm.strip().lower()!=device_id[:8]:
            raise HTTPException(422,"Nhập tám ký tự đầu của mã máy để xác nhận ngắt ghép.")
        if device["refresh_until"]>0:
            db.exec_driver_sql("INSERT OR IGNORE INTO wipe_receipt VALUES(?,?,?)",(device["refresh_hash"],user["parent_id"],now()))
            db.exec_driver_sql("UPDATE device SET refresh_until=0,access_until=0 WHERE id=?",(device_id,))
            db.exec_driver_sql("DELETE FROM pending WHERE device_id=?",(device_id,))
            db.exec_driver_sql("DELETE FROM device_app WHERE device_id=?",(device_id,))
            db.exec_driver_sql("DELETE FROM child_view WHERE device_id=?",(device_id,))
            db.exec_driver_sql("UPDATE family_task SET state='open',device_id=NULL,updated=? WHERE device_id=? AND state='submitted'",(now(),device_id))
            db.exec_driver_sql("UPDATE child_request SET result='declined',answered=?,note=? WHERE device_id=? AND result='pending'",
                               (now(),"Thiết bị đã ngắt ghép theo yêu cầu của phụ huynh.",device_id))
            audit_change(db,request,user,child_id,"Yêu cầu gỡ OGK tại máy" if intent=="decommission" else "device_revoked",
                         f"Máy {device_id[:8]} · đang ghép",f"Máy {device_id[:8]} · đã ngắt ghép, chờ xác nhận xóa cache")
    return RedirectResponse("/",303)


@router.post("/reports/{child_id}/pause")
def pause(request:Request,child_id:int,csrf:str=Form(),action:str=Form(),base_version:int=Form()):
    if action not in ("pause","resume"):
        raise HTTPException(422)
    with engine.begin() as db:
        write_lock(db)
        user,child=parent_scope(db,request,child_id,csrf)
        if base_version!=child["version"]:
            raise HTTPException(409,"Chính sách vừa thay đổi. Hãy tải lại trang.")
        rules=json.loads(child["policy"])
        old=rules.get("pause_until",0)
        rules["pause_until"]=now()+7200 if action=="pause" else 0
        db.exec_driver_sql("UPDATE child SET policy=?,version=version+1 WHERE id=?",(json.dumps(rules),child_id))
        audit_change(db,request,user,child_id,"pause",stamp(old) if old else "Đang áp dụng",
                     "Tạm nghỉ đến "+stamp(rules["pause_until"]) if action=="pause" else "Tiếp tục áp dụng")
    return RedirectResponse("/",303)


@router.post("/reports/{child_id}/tasks")
def create_task(request:Request,child_id:int,csrf:str=Form(),title:str=Form(min_length=1,max_length=64)):
    title=" ".join(title.split())
    if not title:
        raise HTTPException(422,"Nhập tên nhiệm vụ")
    with engine.begin() as db:
        write_lock(db)
        user,_=parent_scope(db,request,child_id,csrf)
        active=db.exec_driver_sql("SELECT count(*) FROM family_task WHERE child_id=? AND state IN ('open','submitted')",(child_id,)).scalar_one()
        if active>=10:
            raise HTTPException(422,"Hồ sơ có 10 nhiệm vụ đang chờ. Hãy xử lý trước khi thêm.")
        task_id=str(uuid.uuid4())
        db.exec_driver_sql("INSERT INTO family_task(id,child_id,title,created,updated,state) VALUES(?,?,?,?,?,'open')",
                           (task_id,child_id,seal(title,"task"),now(),now()))
        audit_change(db,request,user,child_id,"Giao nhiệm vụ","Chưa giao nhiệm vụ",f"Nhiệm vụ {task_id[:8]} · Thưởng 15 phút khi được duyệt")
    return RedirectResponse(f"/reports/{child_id}#tasks",303)


@router.post("/child/tasks/{task_id}/submit")
def submit_task(request:Request,task_id:str,csrf:str=Form()):
    with engine.begin() as db:
        write_lock(db)
        scope=child_scope(db,request,csrf)
        task=db.exec_driver_sql("SELECT state FROM family_task WHERE id=? AND child_id=?",(task_id,scope["id"])).first()
        if not task:
            raise HTTPException(404)
        if task[0]=="open":
            db.exec_driver_sql("UPDATE family_task SET state='submitted',device_id=?,updated=? WHERE id=?",
                               (scope["device_id"],now(),task_id))
    return RedirectResponse("/child/report#tasks",303)


@router.post("/reports/{child_id}/tasks/{task_id}/review")
def review_task(request:Request,child_id:int,task_id:str,csrf:str=Form(),decision:str=Form()):
    if decision not in ("approve","return","cancel"):
        raise HTTPException(422)
    with engine.begin() as db:
        write_lock(db)
        user,_=parent_scope(db,request,child_id,csrf)
        task=db.exec_driver_sql("SELECT state,device_id FROM family_task WHERE id=? AND child_id=?",(task_id,child_id)).mappings().first()
        if not task:
            raise HTTPException(404)
        state=task["state"]
        if state in ("approved","cancelled"):
            return RedirectResponse(f"/reports/{child_id}#tasks",303)
        if decision=="approve":
            if state!="submitted" or not task["device_id"]:
                raise HTTPException(409,"Cần trẻ xác nhận đã hoàn thành trên thiết bị được ghép.")
            queue_command(db,request,user["parent_id"],child_id,task["device_id"],"plus15",task_id)
            updated="approved"
        elif decision=="return":
            if state!="submitted":
                raise HTTPException(409,"Nhiệm vụ chưa chờ xác nhận.")
            updated="open"
        else:
            updated="cancelled"
        db.exec_driver_sql("UPDATE family_task SET state=?,updated=? WHERE id=?",(updated,now(),task_id))
        label={"approved":"Đã thưởng 15 phút","open":"Mời em làm tiếp","cancelled":"Đã hủy"}
        audit_change(db,request,user,child_id,"Xử lý nhiệm vụ",f"Nhiệm vụ {task_id[:8]} · {state}",f"Nhiệm vụ {task_id[:8]} · {label[updated]}")
    return RedirectResponse(f"/reports/{child_id}#tasks",303)
