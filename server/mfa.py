"""Optional local authenticator codes (RFC 6238) and single-use recovery codes."""
import base64
import hashlib
import hmac
import json
import re
import secrets
import struct
from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from server.common import digest,limit,now,parent_form,session,templates,write_lock
from server.db import engine,password_hash,verify_password
from server.privacy import reveal,seal

router=APIRouter()


def totp(secret,step):
    key=base64.b32decode(secret)
    mac=hmac.new(key,struct.pack(">Q",step),hashlib.sha1).digest()
    offset=mac[-1]&15
    val=struct.unpack(">I",mac[offset:offset+4])[0]&0x7fffffff
    return f"{val%1000000:06d}"


def matching_step(secret,code,last_step,stamp):
    if not re.fullmatch(r"[0-9]{6}",code): return None
    base=stamp//30
    for step in (base,base-1,base+1):
        if step>last_step and hmac.compare_digest(totp(secret,step),code):
            return step
    return None


def factor_ok(db,user_id,code,stamp):
    row=db.exec_driver_sql("SELECT * FROM two_factor WHERE parent_id=? AND enabled=1",(user_id,)).mappings().first()
    if not row: return True
    code=code.strip().replace("-","").upper()
    step=matching_step(reveal(row["secret"],"totp"),code,row["last_step"],stamp)
    if step is not None:
        db.exec_driver_sql("UPDATE two_factor SET last_step=? WHERE parent_id=?",(step,user_id))
        return True
    codes=json.loads(row["recovery"])
    candidate=digest(code)
    match=next((item for item in codes if hmac.compare_digest(item,candidate)),None)
    if match is None: return False
    codes.remove(match)
    db.exec_driver_sql("UPDATE two_factor SET recovery=? WHERE parent_id=?",(json.dumps(codes),user_id))
    return True


def account_audit(db,request,user,action,old,new):
    db.exec_driver_sql("INSERT INTO audit(at,parent_id,child_id,action,ip,old_value,new_value) VALUES(?,?,NULL,?,?,?,?)",
                       (now(),user["parent_id"],action,seal(request.client.host,"ip"),old,new))


def security_page(db,user,secret=None,recovery=None,audit_page=1,notice=""):
    row=db.exec_driver_sql("SELECT enabled FROM two_factor WHERE parent_id=?",(user["parent_id"],)).first()
    if not 1 <= audit_page <= 100000:
        raise HTTPException(400,"Số trang không hợp lệ")
    rows=db.exec_driver_sql("""SELECT a.*,p.login FROM audit a JOIN parent p ON p.id=a.parent_id
                WHERE a.parent_id=? AND a.child_id IS NULL ORDER BY a.at DESC,a.id DESC LIMIT 13 OFFSET ?""",
                (user["parent_id"],(audit_page-1)*12)).mappings().all()
    audit=[dict(a,ip=reveal(a["ip"],"ip")) for a in rows[:12]]
    return HTMLResponse(templates.get_template("security.html").render(account=True,csrf=user["csrf"],
                        enabled=bool(row and row[0]),secret=secret,recovery=recovery or [],
                        account_audit=audit,audit_page=audit_page,more_audit=len(rows)>12,notice=notice),
                        headers={"Cache-Control":"no-store","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer"})


def reauthenticate(db,user,password):
    row=db.exec_driver_sql("SELECT salt,verifier FROM parent WHERE id=?",(user["parent_id"],)).mappings().one()
    if not verify_password(password,row["salt"],row["verifier"]):
        raise HTTPException(403,"Không xác nhận được mật khẩu")


@router.get("/tai-khoan")
def settings(request:Request,audit_page:int=1,password_changed:int=0):
    with engine.connect() as db:
        user=session(db,request)
        if not user or user["role"]!="parent": raise HTTPException(403)
        notice="Đã đổi mật khẩu thành công và đăng xuất các phiên khác." if password_changed else ""
        return security_page(db,user,audit_page=audit_page,notice=notice)


@router.post("/tai-khoan/password")
def change_password(request:Request,csrf:str=Form(),current_password:str=Form(max_length=512),
                    new_password:str=Form(max_length=512),confirm_password:str=Form(max_length=512)):
    limit(request,"change-password",8)
    if len(new_password)<10:
        raise HTTPException(422,"Mật khẩu mới phải có ít nhất 10 ký tự.")
    if new_password!=confirm_password:
        raise HTTPException(422,"Mật khẩu xác nhận không khớp.")
    if new_password==current_password:
        raise HTTPException(422,"Mật khẩu mới phải khác mật khẩu hiện tại.")
    with engine.begin() as db:
        write_lock(db);user=parent_form(db,request,csrf);uid=user["parent_id"];reauthenticate(db,user,current_password)
        salt=secrets.token_hex(16)
        db.exec_driver_sql("UPDATE parent SET salt=?,verifier=?,failures=0,locked_until=0 WHERE id=?",
                           (salt,password_hash(new_password,salt),uid))
        db.exec_driver_sql("DELETE FROM session WHERE parent_id=? AND id_hash<>?",(uid,user["id_hash"]))
        account_audit(db,request,user,"password_changed","Mật khẩu cũ","Đã đổi mật khẩu trên Dashboard và đăng xuất các phiên khác")
    return RedirectResponse("/tai-khoan?password_changed=1",303)


@router.post("/tai-khoan/totp/setup")
def start(request:Request,csrf:str=Form(),password:str=Form(max_length=512)):
    limit(request,"totp-setup",5)
    with engine.begin() as db:
        write_lock(db);user=parent_form(db,request,csrf);reauthenticate(db,user,password)
        current=db.exec_driver_sql("SELECT enabled FROM two_factor WHERE parent_id=?",(user["parent_id"],)).first()
        if current and current[0]: raise HTTPException(409,"Xác thực hai bước đã bật")
        secret=base64.b32encode(secrets.token_bytes(20)).decode()
        db.exec_driver_sql("INSERT OR REPLACE INTO two_factor VALUES(?,?,0,?,?, -1,'[]')",
                           (user["parent_id"],seal(secret,"totp"),user["id_hash"],now()+600))
        account_audit(db,request,user,"totp_setup","Thiết lập chưa bật" if current else "Chưa thiết lập","Đang chờ xác nhận TOTP")
        return security_page(db,user,secret=secret)


@router.post("/tai-khoan/totp/confirm")
def confirm(request:Request,csrf:str=Form(),code:str=Form(max_length=16)):
    limit(request,"totp-confirm",8)
    with engine.begin() as db:
        write_lock(db);user=parent_form(db,request,csrf);uid=user["parent_id"]
        row=db.exec_driver_sql("SELECT secret FROM two_factor WHERE parent_id=? AND enabled=0 AND setup_session=? AND expires>?",
                               (uid,user["id_hash"],now())).first()
        if not row: raise HTTPException(409,"Hãy thiết lập lại mã xác thực")
        step=matching_step(reveal(row[0],"totp"),code.strip(),-1,now())
        if step is None: raise HTTPException(422,"Mã chưa khớp, kiểm tra đồng hồ trong ứng dụng xác thực.")
        codes=[secrets.token_hex(8).upper() for _ in range(6)]
        db.exec_driver_sql("UPDATE two_factor SET enabled=1,setup_session=NULL,expires=0,last_step=?,recovery=? WHERE parent_id=?",
                           (step,json.dumps([digest(c) for c in codes]),uid))
        db.exec_driver_sql("DELETE FROM session WHERE parent_id=? AND id_hash<>?",(uid,user["id_hash"]))
        account_audit(db,request,user,"totp_enabled","Đang chờ xác nhận TOTP","Đã bật TOTP")
        return security_page(db,user,recovery=["-".join(c[i:i+4] for i in range(0,16,4)) for c in codes])


@router.post("/tai-khoan/totp/disable")
def disable(request:Request,csrf:str=Form(),password:str=Form(max_length=512),code:str=Form(max_length=24)):
    limit(request,"totp-disable",5)
    with engine.begin() as db:
        write_lock(db);user=parent_form(db,request,csrf);uid=user["parent_id"];reauthenticate(db,user,password)
        if not db.exec_driver_sql("SELECT 1 FROM two_factor WHERE parent_id=? AND enabled=1",(uid,)).first():
            raise HTTPException(409,"Xác thực hai bước chưa bật")
        if not factor_ok(db,uid,code,now()): raise HTTPException(403,"Mã xác thực không hợp lệ")
        db.exec_driver_sql("DELETE FROM two_factor WHERE parent_id=?",(uid,))
        db.exec_driver_sql("DELETE FROM session WHERE parent_id=? AND id_hash<>?",(uid,user["id_hash"]))
        account_audit(db,request,user,"totp_disabled","Đã bật TOTP","Đã tắt TOTP")
    return RedirectResponse("/tai-khoan",303)
