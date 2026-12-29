import base64
import json
import secrets
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Form, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.encoders import jsonable_encoder
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, ConfigDict, Field

from server.privacy import seal,reveal
from server.mfa import factor_ok, router as mfa_router
from server.db import DATA, ROOT, engine, password_hash, verify_password, legacy_password_verifier

app = FastAPI(title="OGK Lab", docs_url=None, redoc_url=None)
from server.common import (queue_command,templates, COOKIE, now,digest,page,write_lock,limit,session,check_csrf,parent_form,device_policy)


@app.get("/assets/family-desk.webp", include_in_schema=False)
def family_art():
    from fastapi.responses import FileResponse
    return FileResponse(ROOT/"dashboard/assets/family-desk.webp", media_type="image/webp")


def panel(db, current, code=None):
    rows = db.exec_driver_sql("""SELECT c.id,c.alias,c.policy,c.version,d.id AS device_id,d.last_seen,d.used_sec,
                              (SELECT at FROM device_stop WHERE device_id=d.id) AS stopped_at,
                              (SELECT max(ts) FROM clock_warning WHERE device_id=d.id) AS clock_warning,d.reported_version FROM child c LEFT JOIN device d ON d.child_id=c.id AND d.refresh_until>0
                              WHERE c.parent_id=? ORDER BY c.id,d.rowid""", (current["parent_id"],)).mappings().all()
    rows=[dict(r,alias=reveal(r["alias"],"alias"),rules=json.loads(r["policy"])) for r in rows]
    app_rows = db.exec_driver_sql("""SELECT d.child_id,a.device_id,a.exe_name,a.sha256,a.original_name,a.renamed,a.last_seen
                                   FROM device_app a JOIN device d ON d.id=a.device_id JOIN child c ON c.id=d.child_id
                                   WHERE c.parent_id=? AND d.refresh_until>0
                                   ORDER BY a.renamed DESC,a.last_seen DESC""", (current["parent_id"],)).mappings().all()
    seen_apps={}
    for item in app_rows:
        bucket=seen_apps.setdefault(item["child_id"],[])
        if len(bucket)<50:
            bucket.append(dict(item))
    waiting=db.exec_driver_sql("SELECT count(*) FROM wipe_receipt WHERE owner=?", (current["parent_id"],)).scalar_one()
    pending_count=db.exec_driver_sql("""SELECT COUNT(*) FROM child_request r JOIN device d ON d.id=r.device_id
                        JOIN child c ON c.id=d.child_id WHERE r.result='pending' AND c.parent_id=?""",(current["parent_id"],)).scalar_one()
    return page(current=current, rows=rows, seen_apps=seen_apps, code=code, waiting=waiting, pending_count=pending_count, server_now=now())


def _is_html_browser_request(request: Request) -> bool:
    return "text/html" in request.headers.get("accept", "") and not request.url.path.startswith(
        ("/enroll", "/policy", "/heartbeat", "/events", "/device/", "/auth/refresh", "/commands/live")
    )


def _render_html_error(status_code: int, title: str, detail: str) -> HTMLResponse:
    import html as _html
    safe_title = _html.escape(title)
    safe_detail = _html.escape(detail or "Không thực hiện được yêu cầu.")
    body = (
        '<!doctype html><html lang="vi"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>OGK • {safe_title}</title>'
        '<style>'
        ':root{color-scheme:light;--ink:#26283c;--sub:#575c70;--teal:#5144a7;--dark:#322972;--paper:#f6f6fa;--line:#dedfea;--red:#943e44;font-family:"Segoe UI Variable Text","Segoe UI",system-ui,sans-serif}'
        '*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);display:grid;place-items:center;min-height:100vh;padding:24px}'
        '.card{background:#fff;border:1px solid var(--line);border-top:5px solid var(--red);border-radius:18px;max-width:480px;width:100%;padding:24px 26px;box-shadow:0 12px 32px -20px #1916344a}'
        'h1{margin:0 0 10px;font-size:1.45rem;color:var(--ink)}p{margin:0 0 14px;line-height:1.55;color:var(--sub)}'
        '.detail{color:var(--ink);background:#fdf3f4;border:1px solid #f0cfd2;border-radius:10px;padding:12px 14px;font-weight:500}'
        '.actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:16px}'
        '.button{display:inline-flex;align-items:center;justify-content:center;min-height:42px;padding:8px 16px;border-radius:10px;background:var(--teal);color:#fff;border:1px solid var(--teal);text-decoration:none;font-weight:600}'
        '.button:hover{background:var(--dark)}.button.secondary{background:#fff;color:var(--teal);border-color:#9b9db1}.button.secondary:hover{background:#efedfb}'
        '</style>'
        '<body><section class="card">'
        f'<h1>{safe_title} ({status_code})</h1>'
        f'<p class="detail">{safe_detail}</p>'
        '<p>Kiểm tra lại thông tin đã nhập rồi thử lưu lại.</p>'
        '<div class="actions"><a class="button" href="javascript:history.back()">Quay lại</a>'
        '<a class="button secondary" href="/">Trang chủ</a></div>'
        '</section></body></html>'
    )
    return HTMLResponse(body, status_code=status_code, headers={"Cache-Control": "no-store"})


@app.exception_handler(HTTPException)
def http_error_page(request: Request, exc: HTTPException):
    if _is_html_browser_request(request):
        return _render_html_error(exc.status_code, "Chưa lưu được", str(exc.detail or "Không thực hiện được yêu cầu."))
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)


@app.exception_handler(RequestValidationError)
def validation_error_page(request: Request, exc: RequestValidationError):
    if _is_html_browser_request(request):
        labels = {
            "weekdays": "Hạn mức ngày thường",
            "weekends": "Hạn mức cuối tuần",
            "study_minutes": "Phút/ngày nhóm Học tập",
            "games_minutes": "Phút/ngày nhóm Trò chơi",
            "study_apps": "Ứng dụng nhóm Học tập",
            "games_apps": "Ứng dụng nhóm Trò chơi",
            "apps": "Danh sách ứng dụng",
            "domains": "Miền chặn",
            "permitted": "Miền cho phép",
        }
        fields = []
        for err in exc.errors():
            loc = err.get("loc") or ()
            key = str(loc[-1]) if loc else ""
            fields.append(labels.get(key, key or "dữ liệu nhập"))
        summary = ", ".join(dict.fromkeys(fields))
        msg = f"Giá trị chưa hợp lệ ở mục: {summary}." if summary else "Dữ liệu biểu mẫu chưa hợp lệ."
        return _render_html_error(422, "Dữ liệu chưa hợp lệ", msg)
    return JSONResponse(jsonable_encoder({"detail": exc.errors()}), status_code=422)


@app.get("/")
def home(request: Request):
    with engine.connect() as db:
        current = session(db, request)
        if current and current["role"]=="admin":
            counts={"device":db.exec_driver_sql("SELECT COUNT(*) FROM device WHERE refresh_until>0").scalar_one(),
                    "wipe_receipt":db.exec_driver_sql("SELECT COUNT(*) FROM wipe_receipt").scalar_one()}
            return HTMLResponse(templates.get_template("admin.html").render(counts=counts,csrf=current["csrf"]))
        if current:
            return panel(db, current)
    csrf = secrets.token_urlsafe(32)
    response = page(login_csrf=csrf)
    response.set_cookie("ogk_login", csrf, max_age=600, **COOKIE)
    return response


@app.post("/auth/login")
def login(request: Request, login: str = Form(max_length=64), password: str = Form(max_length=512),
          csrf: str = Form(max_length=128), second_factor:str=Form(default="",max_length=24)):
    check_csrf(request.cookies.get("ogk_login"), csrf)
    limit(request, "login", 20)
    with engine.begin() as db:
        write_lock(db)
        row = db.exec_driver_sql("SELECT * FROM parent WHERE login=?", (login,)).mappings().first()
        stamp = now()
        if row and row["locked_until"] > stamp:
            raise HTTPException(429, "Tài khoản tạm khóa 15 phút")
        if row:
            matched = verify_password(password, row["salt"], row["verifier"])
        else:
            # Spend the same scrypt work for unknown accounts without storing anything.
            password_hash(password, "00" * 16)
            matched = False
        if row and matched and factor_ok(db,row["id"],second_factor,stamp):
            if legacy_password_verifier(row["verifier"]):
                salt = secrets.token_hex(16)
                db.exec_driver_sql("UPDATE parent SET salt=?,verifier=? WHERE id=?",
                                   (salt, password_hash(password, salt), row["id"]))
            token = secrets.token_urlsafe(32)
            db.exec_driver_sql("DELETE FROM session WHERE expires<=?", (stamp,))
            db.exec_driver_sql("INSERT INTO session VALUES(?,?,?,?)",
                               (digest(token), row["id"], secrets.token_urlsafe(32), stamp+43200))
            db.exec_driver_sql("UPDATE parent SET failures=0,locked_until=0 WHERE id=?", (row["id"],))
            response = RedirectResponse("/", status_code=303)
            response.set_cookie("ogk_sid", token, max_age=43200, **COOKIE)
            response.delete_cookie("ogk_login", **COOKIE)
            return response
        if row:
            failures = row["failures"] + 1
            db.exec_driver_sql("UPDATE parent SET failures=?,locked_until=? WHERE id=?",
                               (0 if failures >= 5 else failures, stamp+900 if failures >= 5 else 0, row["id"]))
            if failures >= 5:
                db.exec_driver_sql(
                    "INSERT INTO audit(at,parent_id,child_id,action,ip,old_value,new_value) VALUES(?,?,NULL,?,?,?,?)",
                    (stamp, row["id"], "login_locked", seal(request.client.host, "ip"), "Đang mở", "Tạm khóa 15 phút do nhập sai 5 lần"),
                )
    raise HTTPException(401, "Sai thông tin đăng nhập. Quay lại và thử lại.")


@app.post("/auth/logout")
def logout(request: Request, csrf: str = Form()):
    with engine.begin() as db:
        current = parent_form(db, request, csrf)
        db.exec_driver_sql("DELETE FROM session WHERE id_hash=?", (current["id_hash"],))
    response = RedirectResponse("/", status_code=303)
    response.delete_cookie("ogk_sid", **COOKIE)
    return response


@app.post("/pair")
def pair(request: Request, child_id: int = Form(), csrf: str = Form(), consent: str = Form()):
    with engine.begin() as db:
        write_lock(db)
        current = parent_form(db, request, csrf)
        if consent != "yes":
            raise HTTPException(400, "Cần xác nhận đồng ý")
        if not db.exec_driver_sql("SELECT 1 FROM child WHERE id=? AND parent_id=?",
                                  (child_id, current["parent_id"])).first():
            raise HTTPException(404, "Không tìm thấy hồ sơ")
        code = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(8))
        stamp = now()
        previous = db.exec_driver_sql("SELECT count(*) FROM pairing WHERE child_id=? AND expires>?", (child_id, stamp)).scalar_one()
        db.exec_driver_sql("DELETE FROM pairing WHERE child_id=? OR expires<=?", (child_id, stamp))
        db.exec_driver_sql("INSERT INTO pairing VALUES(?,?,?)", (digest(code), child_id, stamp+600))
        db.exec_driver_sql("INSERT INTO audit(at,parent_id,child_id,action,ip,old_value,new_value) VALUES(?,?,?,?,?,?,?)",
                           (stamp, current["parent_id"], child_id, "consent_pair", seal(request.client.host,"ip"),
                            f"Mã ghép còn hiệu lực: {previous}", "Đồng ý ghép · 1 mã mới dùng một lần trong 10 phút"))
        return panel(db, current, code)


class Enrollment(BaseModel):
    code: str = Field(min_length=8, max_length=8)
    fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")


class Refresh(BaseModel):
    device_id: str = Field(max_length=64)
    refresh_token: str = Field(max_length=128)


class Heartbeat(BaseModel):
    policy_version: int = Field(ge=0)
    used_sec: int = Field(ge=0)
    status: str = Field(pattern="^online$")


def credentials():
    access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    return {"access_token": access, "refresh_token": refresh, "expires_in": 900}, (
        digest(access), now()+900, digest(refresh), now()+30*86400)


def signing_key():
    return Ed25519PrivateKey.from_private_bytes((DATA/"policy.key").read_bytes())


@app.post("/enroll", status_code=201)
def enroll(request: Request, body: Enrollment):
    limit(request, "enroll", 15)
    with engine.begin() as db:
        write_lock(db)
        child = db.exec_driver_sql("DELETE FROM pairing WHERE code_hash=? AND expires>? RETURNING child_id",
                                   (digest(body.code.upper()), now())).scalar()
        if child is None:
            raise HTTPException(400, "Mã sai, đã dùng hoặc đã hết hạn")
        device_id = str(uuid.uuid4())
        tokens, stored = credentials()
        db.exec_driver_sql("""INSERT INTO device(id,child_id,fingerprint_hash,access_hash,access_until,
                           refresh_hash,refresh_until) VALUES(?,?,?,?,?,?,?)""",
                           (device_id, child, digest(body.fingerprint), *stored))
        parent_id = db.exec_driver_sql("SELECT parent_id FROM child WHERE id=?", (child,)).scalar_one()
        db.exec_driver_sql("INSERT INTO audit(at,parent_id,child_id,action,ip,old_value,new_value) VALUES(?,?,?,?,?,?,?)",
                           (now(), parent_id, child, "device_enrolled", seal(request.client.host,"ip"),
                            "Chưa ghép thiết bị", f"Đã ghép máy {device_id[:8]} · mã đã sử dụng"))
        public = signing_key().public_key().public_bytes_raw()
        return dict(tokens, device_id=device_id, public_key=base64.b64encode(public).decode())


@app.post("/auth/refresh")
def refresh(request: Request, body: Refresh):
    limit(request, "refresh", 60)
    tokens, stored = credentials()
    with engine.begin() as db:
        changed = db.exec_driver_sql("""UPDATE device SET access_hash=?,access_until=?,refresh_hash=?,refresh_until=?
                                     WHERE id=? AND refresh_hash=? AND refresh_until>?""",
                                     (*stored, body.device_id, digest(body.refresh_token), now()))
        if not changed.rowcount:
            raise HTTPException(401, "Refresh token hết hiệu lực")
    return tokens


@app.get("/policy")
def policy(authorization: str = Header(default="")):
    with engine.connect() as db:
        row = device_policy(db, authorization)
        payload = {"device_id": row["id"], "child_id": row["child_id"], "version": row["version"],
                   "rules": json.loads(row["policy"])}
        data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        return {"payload": payload, "signature": base64.b64encode(signing_key().sign(data)).decode()}


@app.post("/heartbeat")
def heartbeat(body: Heartbeat, authorization: str = Header(default="")):
    with engine.begin() as db:
        row = device_policy(db, authorization)
        db.exec_driver_sql("DELETE FROM device_stop WHERE device_id=?",(row["id"],))
        db.exec_driver_sql("UPDATE device SET last_seen=?,reported_version=?,used_sec=? WHERE id=?",
                           (now(), body.policy_version, body.used_sec, row["id"]))
        return {"server_ts": now(), "policy_version": row["version"], "commands": queued(db,row["id"])}


class SeenApp(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=5, max_length=128)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    original_name: str = Field(default="", max_length=128)
    seen_at: int = Field(ge=0, le=2**53)


class SeenAppsBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    apps: list[SeenApp] = Field(max_length=100)


@app.post("/device/apps")
def device_apps(batch: SeenAppsBatch, authorization: str = Header(default="")):
    from agent.usage import app_name
    stored = 0
    with engine.begin() as db:
        write_lock(db)
        dev = device_policy(db, authorization)
        stamp = now()
        for item in batch.apps:
            exe_name = app_name(item.name)
            if not exe_name:
                raise HTTPException(422, "Tên ứng dụng chỉ nhận tệp .exe.")
            orig = "" if item.original_name == "" else app_name(item.original_name)
            if item.original_name and not orig:
                raise HTTPException(422, "Tên gốc ứng dụng chỉ nhận tệp .exe.")
            if item.seen_at < stamp - 90 * 86400 or item.seen_at > stamp + 300:
                continue
            renamed = 1 if (orig and orig != exe_name) else 0
            db.exec_driver_sql(
                """INSERT INTO device_app(device_id,exe_name,sha256,original_name,renamed,first_seen,last_seen)
                   VALUES(?,?,?,?,?,?,?)
                   ON CONFLICT(device_id,exe_name,sha256) DO UPDATE SET
                       original_name=CASE WHEN excluded.original_name<>'' THEN excluded.original_name ELSE device_app.original_name END,
                       renamed=CASE WHEN excluded.original_name<>'' THEN excluded.renamed ELSE device_app.renamed END,
                       first_seen=MIN(device_app.first_seen,excluded.first_seen),
                       last_seen=MAX(device_app.last_seen,excluded.last_seen)""",
                (dev["id"], exe_name, item.sha256, orig, renamed, item.seen_at, item.seen_at),
            )
            stored += 1
        db.exec_driver_sql(
            """DELETE FROM device_app WHERE device_id=? AND rowid NOT IN (
                   SELECT rowid FROM device_app WHERE device_id=? ORDER BY last_seen DESC LIMIT 200
               )""",
            (dev["id"], dev["id"]),
        )
    return {"ok": True, "stored": stored}


@app.post("/device/stopped")
def device_stopped(authorization: str = Header(default="")):
    with engine.begin() as db:
        write_lock(db)
        device = device_policy(db, authorization)
        db.exec_driver_sql("INSERT OR REPLACE INTO device_stop VALUES(?,?)", (device["id"], now()))
    return {"ok": True}


def queued(db, device_id):
    return [dict(row) for row in db.exec_driver_sql(
        "SELECT id,action FROM pending WHERE device_id=? ORDER BY stamp,rowid LIMIT 50", (device_id,)).mappings()]


def _parse_optional_minutes(raw: str) -> int | None:
    text = (raw or "").strip()
    if not text:
        return None
    try:
        value = int(text)
    except ValueError:
        raise HTTPException(422, "Hạn mức phút/ngày phải từ 1 đến 1440 hoặc để trống.") from None
    if not 1 <= value <= 1440:
        raise HTTPException(422, "Hạn mức phút/ngày phải từ 1 đến 1440 hoặc để trống.")
    return value


def _parse_group_entries(raw: str) -> tuple[list[str], list[list[str]]]:
    import re
    from agent.usage import app_name

    names_set = set()
    hash_pairs = {}
    for token in re.split(r"[\r\n,]+", raw or ""):
        item = token.strip()
        if not item:
            continue
        parts = item.lower().rsplit(None, 1)
        if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{64}", parts[1]):
            exe = app_name(parts[0])
            if not exe:
                raise HTTPException(422, "Mỗi ứng dụng trong nhóm cần tên tệp .exe hợp lệ (kèm mã SHA-256 tùy chọn), tối đa 32 ứng dụng mỗi nhóm.")
            names_set.add(exe)
            hash_pairs[(exe, parts[1])] = [exe, parts[1]]
        else:
            exe = app_name(item)
            if not exe:
                raise HTTPException(422, "Mỗi ứng dụng trong nhóm cần tên tệp .exe hợp lệ (kèm mã SHA-256 tùy chọn), tối đa 32 ứng dụng mỗi nhóm.")
            names_set.add(exe)
    names = sorted(names_set)
    hashes = [hash_pairs[key] for key in sorted(hash_pairs)]
    if len(names) > 32 or len(hashes) > 32:
        raise HTTPException(422, "Mỗi ứng dụng trong nhóm cần tên tệp .exe hợp lệ (kèm mã SHA-256 tùy chọn), tối đa 32 ứng dụng mỗi nhóm.")
    return names, hashes


@app.post("/agent-config")
def agent_config(request: Request, csrf: str = Form(), child_id: int = Form(),
                 weekdays: int = Form(ge=1,le=1440), weekends: int = Form(ge=1,le=1440),
                 domains: str = Form(default="",max_length=3000), apps: str = Form(default="",max_length=16000),
                 slots: str = Form(default="",max_length=400), app_mode: str = Form(default="deny"),
                 replace_lists:bool=Form(False), permitted:str=Form(default="",max_length=3000),
                 web_mode:str|None=Form(None), base_version:int|None=Form(None), group_form:bool=Form(False),
                 study_apps:str=Form(default="",max_length=8000),study_minutes:str=Form(default="",max_length=16),
                 games_apps:str=Form(default="",max_length=8000),games_minutes:str=Form(default="",max_length=16),
                 proxy_enabled:bool|None=Form(None), proxy_paths:str|None=Form(None,max_length=16000)):
    import re
    parsed_study_min = _parse_optional_minutes(study_minutes) if group_form else None
    parsed_games_min = _parse_optional_minutes(games_minutes) if group_form else None
    with engine.begin() as db:
        write_lock(db)
        user = parent_form(db,request,csrf)
        old = db.exec_driver_sql("SELECT policy FROM child WHERE id=? AND parent_id=?",
                                 (child_id,user["parent_id"])).scalar()
        if old is None:
            raise HTTPException(404)
        if base_version is not None and base_version!=db.exec_driver_sql("SELECT version FROM child WHERE id=?",(child_id,)).scalar_one():
            raise HTTPException(409,"Luật vừa thay đổi. Tải lại trang trước khi sửa tiếp.")
        rule = json.loads(old)
        rule.update(weekday_minutes=weekdays,weekend_minutes=weekends)
        if web_mode is not None:
            if web_mode not in ("standard","review","study"):
                raise HTTPException(422,"Chế độ lọc web không hợp lệ")
            rule["web_mode"]=web_mode
        if proxy_enabled is not None:
            rule["proxy_enabled"]=proxy_enabled
        if proxy_paths is not None:
            from agent.http_proxy import parse_rules
            try:
                rule["proxy_http_paths"]=parse_rules(proxy_paths)
            except ValueError as exc:
                raise HTTPException(422,str(exc)) from None
        if replace_lists or permitted:
            from server.family import normalize_domain
            rule["permitted_domains"]=[normalize_domain(n) for n in permitted.split(",") if n.strip()]
        if replace_lists or domains.strip():
            from server.family import normalize_domain
            rule["blocked_domains"]=[normalize_domain(n) for n in domains.split(",") if n.strip()]
        if app_mode not in ("allow","deny"):
            raise HTTPException(400)
        if replace_lists or apps.strip():
            from agent.usage import app_name
            parsed = []
            seen_apps = set()
            for line in apps.strip().splitlines():
                if not line.strip():
                    continue
                parts = line.strip().lower().rsplit(None,1)
                exe = app_name(parts[0]) if len(parts)==2 else ""
                if len(parts)!=2 or not exe or not re.fullmatch("[0-9a-f]{64}",parts[1]):
                    raise HTTPException(400,"Mỗi dòng cần tên.exe và SHA-256")
                key = (exe, parts[1])
                if key not in seen_apps:
                    seen_apps.add(key)
                    parsed.append([exe, parts[1]])
            rule["blocked_apps"] = parsed if app_mode=="deny" else []
            rule["allowed_apps"] = parsed if app_mode=="allow" else []
        if group_form:
            groups={}
            assigned_names=set()
            assigned_hashes=set()
            for key,raw,minutes in (("study",study_apps,parsed_study_min),("games",games_apps,parsed_games_min)):
                names, hashes = _parse_group_entries(raw)
                hash_values = {h for _, h in hashes}
                if assigned_names.intersection(names) or assigned_hashes.intersection(hash_values):
                    raise HTTPException(422,"Mỗi ứng dụng chỉ thuộc một nhóm ngân sách.")
                if names:
                    entry = {"apps":names,"minutes":minutes}
                    if hashes:
                        entry["hashes"] = hashes
                    groups[key] = entry
                assigned_names.update(names)
                assigned_hashes.update(hash_values)
            rule["activity_groups"]=groups
        if slots.strip():
            days = slots.split()
            if len(days)!=7 or any(not re.fullmatch("[01]{48}",d) for d in days):
                raise HTTPException(400,"Lịch cần 7 dòng, mỗi dòng 48 số 0 hoặc 1")
            rule["allowed_slots"] = [[v=="1" for v in day] for day in days]
        new = json.dumps(rule)
        db.exec_driver_sql("UPDATE child SET policy=?,version=version+1 WHERE id=?",(new,child_id))
        db.exec_driver_sql("INSERT INTO audit(at,parent_id,child_id,action,ip,old_value,new_value) VALUES(?,?,?,?,?,?,?)",
                           (now(),user["parent_id"],child_id,"policy",seal(request.client.host,"ip"),old,new))
    return RedirectResponse("/",303)


@app.post("/commands")
def command(request: Request, csrf: str = Form(), device_id: str = Form(), action: str = Form()):
    if action not in ("lock","unlock","plus15"):
        raise HTTPException(400)
    with engine.begin() as db:
        write_lock(db)
        user = parent_form(db,request,csrf)
        child = db.exec_driver_sql("SELECT c.id FROM device d JOIN child c ON c.id=d.child_id WHERE d.id=? AND d.refresh_until>0 AND c.parent_id=?",
                                   (device_id,user["parent_id"])).scalar()
        if child is None:
            raise HTTPException(404)
        queue_command(db,request,user["parent_id"],child,device_id,action,str(uuid.uuid4()))
    return RedirectResponse("/",303)


from fastapi import WebSocket, WebSocketDisconnect
import asyncio


@app.websocket("/commands/live")
async def live(ws: WebSocket):
    await ws.accept()
    try:
        while True:
            with engine.connect() as db:
                dev = device_policy(db,ws.headers.get("authorization",""))
                batch = queued(db,dev["id"])
            await ws.send_json({"commands":batch,"version":dev["version"]} if ws.query_params.get("versions")=="1" else batch)
            await asyncio.sleep(1)
    except HTTPException:
        await ws.close(code=1008)
    except (WebSocketDisconnect, OSError):
        pass


class Effect(BaseModel):
    before:int=Field(strict=True,ge=0,le=2**53)
    after:int=Field(strict=True,ge=0,le=2**53)


class Batch(BaseModel):
    effects:dict[str,Effect]=Field(default_factory=dict,max_length=50)
    ack: list[str] = Field(max_length=50)
    events: list[dict] = Field(max_length=100)


@app.post("/events")
def receive(batch: Batch, authorization: str = Header(default="")):
    from re import fullmatch
    with engine.begin() as db:
        write_lock(db)
        dev = device_policy(db,authorization)
        for key in batch.ack:
            row=db.exec_driver_sql("DELETE FROM pending WHERE device_id=? AND id=? RETURNING action",(dev["id"],key)).first()
            if row is None:
                continue
            effect=batch.effects.get(key)
            previous="Chưa có số đọc trước lệnh"
            current="Máy xác nhận đã xử lý"
            if effect:
                if row.action=="plus15":
                    if effect.after<effect.before+15 or effect.after>effect.before+1455:
                        raise HTTPException(422,"Số phút xác nhận không khớp lệnh")
                    previous=f"Thưởng {effect.before} phút"
                    current=f"Thưởng {effect.after} phút"
                else:
                    if effect.before not in (0,1) or effect.after!=int(row.action=="lock"):
                        raise HTTPException(422,"Trạng thái xác nhận không khớp lệnh")
                    labels=["Luật khóa thủ công tắt","Luật khóa thủ công bật"]
                    previous,current=labels[effect.before],labels[effect.after]
            db.exec_driver_sql("UPDATE audit SET old_value=?,new_value=? WHERE command_ref=? AND child_id=?",
                               (previous,current,key,dev["child_id"]))
        for e in batch.events:
            subject = e.get("subject")
            if (set(e)!={"key","type","subject","duration_sec","ts","policy_id"} or
                not isinstance(e["type"],str) or e["type"] not in {"domain_query","blocked_domain","blocked_app","quota_warning","locked","override_granted","app_start","app_stop","unlock_request","clock_drift"}
                or not isinstance(subject,str) or not fullmatch(r"[\w.+() -]{0,128}",subject)
                or not isinstance(e["key"],str) or len(e["key"])>64
                or any(type(e[k])!=int or not 0<=e[k]<2**53 for k in ("duration_sec","ts","policy_id"))):
                raise HTTPException(422,"Sự kiện không hợp lệ")
            kind=e["type"]
            if kind in ("app_start","app_stop","blocked_app"):
                from agent.usage import app_name
                if not app_name(subject):
                    raise HTTPException(422,"Sự kiện ứng dụng chỉ nhận tên tệp .exe.")
            elif kind in ("blocked_domain","domain_query"):
                from server.family import normalize_domain
                subject=normalize_domain(subject)
                from server.common import registrable
                registered=registrable(subject).top_domain_under_public_suffix
                if not registered:
                    raise HTTPException(422,"Không thể xác định miền đăng ký")
                subject=registered
            elif subject:
                raise HTTPException(422,"Sự kiện trạng thái không cần trường mô tả")
            if e["duration_sec"]>86400 or (kind!="app_stop" and e["duration_sec"]):
                raise HTTPException(422,"Thời lượng không hợp lệ")
            if e["ts"] < now()-90*86400 or e["ts"]>now()+300:
                continue
            from server.event_store import store
            store(db,dev["id"],dev["child_id"],e["key"],kind,subject,e["duration_sec"],e["ts"],e["policy_id"])
    return {"ok":True}


from server.family import router as family_router, lifecycle
app.include_router(family_router)
app.include_router(mfa_router)
app.router.lifespan_context = lifecycle
