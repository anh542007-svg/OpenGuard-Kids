"""Agent state and authenticated communication; the service never executes commands from the tray."""
import hashlib
import hmac
import ipaddress
import json
import math
import os
import secrets
import sqlite3
import threading
import time
import uuid
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import tldextract
from websockets.sync.client import connect
from websockets.exceptions import ConnectionClosed
from agent.usage import Usage, app_name
from agent import dns, http_proxy
from agent.catalog import Catalog
from datetime import datetime
from agent.engine import VN, tick
from agent.groups import group_blocked_hashes, group_status
from agent.sessions import NO_ACTIVE_SESSION, active_console_session_id, notify_session_message, process_session_id, resolve_tray_session
from agent.timebase import boot_marker, restore_anchor, observe_wall
from agent.watchdog import session_tray_lost, tray_lost, TRAY_STALE_SECONDS
from agent.probe import LabClient, verify

HOME = Path(os.environ.get("PROGRAMDATA","."))/"OGK-Lab3"
PORT = 18743
extract = tldextract.TLDExtract(suffix_list_urls=(),cache_dir=None)


def protect(data):
    import win32crypt
    return win32crypt.CryptProtectData(json.dumps(data).encode(),"OGK",None,None,None,4)


def unprotect(data):
    import win32crypt
    return json.loads(win32crypt.CryptUnprotectData(data,None,None,None,0)[1])


class Cache:
    def __init__(self, path):
        self.db = sqlite3.connect(path,check_same_thread=False)
        self.db.executescript("""
            PRAGMA journal_mode=WAL;
            PRAGMA secure_delete=ON;
            CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY,v TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS queue(k TEXT PRIMARY KEY,v TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS applied(id TEXT PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS receipt(id TEXT PRIMARY KEY, before INTEGER, after INTEGER);
        """)

    def get(self,k,default=None):
        row = self.db.execute("SELECT v FROM kv WHERE k=?",(k,)).fetchone()
        return json.loads(row[0]) if row else default

    def put(self,k,v):
        self.db.execute("INSERT OR REPLACE INTO kv VALUES(?,?)",(k,json.dumps(v)))


def initialize(directory, code, cert, upstream, host="127.0.0.1", port=8443):
    import shutil
    addr = ipaddress.ip_address(upstream)
    if addr.is_loopback or addr.is_multicast or addr.is_unspecified:
        raise ValueError("DNS chuyển tiếp phải khác loopback")
    directory.mkdir(exist_ok=True,parents=True)
    cfg = directory/"identity.bin"
    if cfg.exists():
        raise ValueError("Đã ghép thiết bị tại "+str(directory))
    client = LabClient(cert, port, host)
    identity = client.request("/enroll",{"code":code.strip().upper(),"fingerprint":hashlib.sha256(os.urandom(32)).hexdigest()})
    policy = client.request("/policy",token=identity["access_token"])
    verify(policy,identity)
    shutil.copyfile(cert,directory/"tls.pem")
    (directory/"tray.token").write_text(secrets.token_urlsafe(32))
    beat=client.request("/heartbeat",dict(status="online",used_sec=0,policy_version=policy["payload"]["version"]),identity["access_token"])
    from contextlib import closing
    cache=Cache(directory/"cache.db")
    with closing(cache.db),cache.db:
        cache.put("policy",policy)
        cache.put("last_sync",beat["server_ts"])
    identity.update(upstream=str(addr), server_host=host, server_port=port)
    cfg.write_bytes(protect(identity))
    print("Đã ghép agent",identity["device_id"][:8])


class Runtime:
    def __init__(self,directory,stop,dns_port):
        self.directory,self.stop,self.port = directory,stop,dns_port
        self.lock = threading.RLock()
        self.identity = unprotect((directory/"identity.bin").read_bytes())
        if os.name == "nt":
            from agent.upstream import select
            reachable = select(self.identity["upstream"])
            if reachable:
                self.identity["upstream"] = reachable
                print("DNS nguồn đã kiểm tra:", reachable, flush=True)
            else:
                print("Chưa tìm thấy DNS nguồn trả lời. Kiểm tra mạng rồi khởi động lại agent.", flush=True)
        self.client = LabClient(directory/"tls.pem", self.identity.get("server_port",8443),
                                self.identity.get("server_host","127.0.0.1"))
        self.token = (directory/"tray.token").read_text()
        self.cache = Cache(directory/"cache.db")
        self.policy = verify(self.cache.get("policy"),self.identity)
        self.state = self.cache.get("state",{})
        self.last_sync = self.cache.get("last_sync",0)
        self.boot=boot_marker()
        self.base=time.monotonic()
        self.anchor,self.uncertain_boot=restore_anchor(self.state,self.last_sync,self.base,time.time(),self.boot)
        tick(self.state,self.policy["rules"],self.anchor,0,False,300)
        self.catalog = Catalog()
        self.last_ui = 0.
        self.active,self.idle = False,300
        self.messages = deque(maxlen=15)
        self.left,self.reason,self.online = 0,"",False
        self.last_drift = False
        self.next_prune=0.
        self.listeners = []
        self.system_listeners = []
        self.http_proxy = None
        self.proxy_retry_at = 0.
        self.foreground=""
        self.foreground_hash=""
        self.wts_ready=False
        self.lock_observed=0.
        self.usage=Usage()
        self.erasing=False
        self.wake_sync=threading.Event()
        self.enforce_session_match=(os.name=="nt")
        self._active_session_fn=active_console_session_id
        self._pid_session_fn=process_session_id
        self._notify_session_fn=notify_session_message
        self._require_tray_pid=(os.name=="nt" and self._pid_session_fn(os.getpid())==0)
        self._stop_notice=""
        self.tray_pid=0
        self.tray_session_id=None
        self.active_session_id=self._active_session_fn() if self.enforce_session_match else None
        self.session_mismatch=False
        self.session_wait_since=0.0
        self.startup_notified=False
        loaded_apps=self.cache.get("seen_apps",{})
        self.seen_apps=loaded_apps if isinstance(loaded_apps,dict) else {}
        self.last_app_wake=0.0

    def stamp(self):
        return self.anchor+time.monotonic()-self.base

    def event(self,kind,subject="",duration=0):
        key = str(uuid.uuid4())
        data = dict(key=key,type=kind,subject=subject,duration_sec=duration,
                    ts=int(self.stamp()),policy_id=self.policy["version"])
        self.cache.db.execute("INSERT INTO queue VALUES(?,?)",(key,json.dumps(data)))

    def _sync_active_session(self, mono=None):
        if not getattr(self, "enforce_session_match", False):
            return None
        if mono is None:
            mono = time.monotonic()
        active_fn = getattr(self, "_active_session_fn", active_console_session_id)
        active_sid = active_fn()
        active_sid = None if active_sid in (None, NO_ACTIVE_SESSION, 0) else int(active_sid)
        prev_active = getattr(self, "active_session_id", None)
        self.active_session_id = active_sid
        tray_sid = getattr(self, "tray_session_id", None)
        if getattr(self, "last_ui", 0) > 0:
            if active_sid is None or (tray_sid is not None and tray_sid != active_sid):
                if not getattr(self, "session_mismatch", False) or prev_active != active_sid:
                    self.session_mismatch = True
                    self.session_wait_since = mono
                    self.active = False
                    self.foreground = ""
                    self.foreground_hash = ""
                    print(
                        f"OGK CORE: Đổi phiên Windows (phiên hoạt động: {active_sid}); "
                        "tạm dừng kiểm soát và chờ khay OGK hiển thị ở phiên này.",
                        flush=True,
                    )
        return active_sid

    def classify(self,name,path=None,record=True):
        with self.lock,self.cache.db:
            if time.monotonic()-self.last_ui>5 or getattr(self,"session_mismatch",False) or (self.uncertain_boot or self.stamp()-self.last_sync>3*86400):
                return "allow"
            rules=self.policy["rules"]
            decision,reason=(self.catalog.explain(name,rules) if path is None else http_proxy.explain(self.catalog,name,path,rules))
            if rules.get("pause_until",0)>self.stamp():
                decision = "temporary_allow" if decision != "allow" else "allow"
            if not record:
                return decision
            subject = extract(name).top_domain_under_public_suffix
            if subject and subject.isascii() and len(subject)<=128:
                self.event("blocked_domain" if decision=="block" else "domain_query",subject)
            if decision=="block":
                notice=name[:128]+" • "+reason
                if notice not in self.messages:
                    self.messages.append(notice)
            return decision

    def classify_proxy(self,name,path,record=True):
        # Stop serving new connections during teardown or when disabled.
        with self.lock:
            if self.stop.is_set() or not self.policy["rules"].get("proxy_enabled",False):
                return "unavailable"
            if time.monotonic()-self.last_ui>5 or getattr(self,"session_mismatch",False):
                return "unavailable"
            return self.classify(name,path,record)

    def apply(self,commands):
        with self.lock,self.cache.db:
            for item in commands:
                if not self.cache.db.execute("INSERT OR IGNORE INTO applied VALUES(?)",(item["id"],)).rowcount:
                    continue
                if item["action"]=="plus15":
                    before=self.state.get("bonus",0)
                    deficit_min=0
                    policy=getattr(self,"policy",None)
                    stamp_fn=getattr(self,"stamp",None)
                    if policy and callable(stamp_fn):
                        local=datetime.fromtimestamp(stamp_fn(),VN)
                        day=local.date().isoformat()
                        if day<=self.state.get("day",day):
                            rules=policy["rules"]
                            budget=rules["weekend_minutes" if local.weekday()>=5 else "weekday_minutes"]
                            deficit_sec=float(self.state.get("used",0))-(budget+before)*60
                            if deficit_sec>0:
                                deficit_min=math.ceil(deficit_sec/60)
                    after=before+deficit_min+15
                    self.state["bonus"]=after
                    self.state["grace"]=0.
                    self.event("override_granted")
                elif item["action"] in ("lock","unlock"):
                    before=int(self.state.get("manual",False))
                    after=int(item["action"]=="lock")
                    self.state["manual"]=bool(after)
                else:
                    continue
                self.cache.db.execute("INSERT INTO receipt VALUES(?,?,?)",(item["id"],before,after))
                self.messages.append({"plus15":"Phụ huynh đã thêm 15 phút.","lock":"Phụ huynh yêu cầu tạm khóa.","unlock":"Phụ huynh đã bỏ lệnh khóa."}.get(item["action"],"Đã nhận lệnh của phụ huynh."))
            self.cache.put("state",self.state)
        return [x["id"] for x in commands]

    def send_events(self,batch,ack):
        effects={}
        with self.lock:
            for key in ack:
                row=self.cache.db.execute("SELECT before,after FROM receipt WHERE id=?",(key,)).fetchone()
                if row is not None:
                    effects[key]={"before":row[0],"after":row[1]}
        self.request("/events",dict(events=batch,ack=ack,effects=effects))
        with self.lock,self.cache.db:
            self.cache.db.executemany("DELETE FROM receipt WHERE id=?",[(key,) for key in ack])

    def request(self,path,body=None):
        return self.client.request(path,body,self.identity["access_token"])

    def sync(self):
        try:
            beat=self.request("/heartbeat",dict(status="online",policy_version=self.policy["version"],
                                               used_sec=int(self.state.get("used",0))))
        except ValueError as exc:
            if "HTTP 401:" not in str(exc):
                raise
            if self.client.request("/device/wipe-status",{},self.identity["refresh_token"])["wipe"]:
                # Durable signal first. On restart the cache is erased before it can be opened.
                temp=self.directory/"wipe.tmp"
                temp.write_bytes((self.directory/"identity.bin").read_bytes())
                temp.replace(self.directory/"wipe.bin")
                self.erasing=True
                self.stop.set()
                return
            renewed=self.client.request("/auth/refresh",{k:self.identity[k] for k in ("device_id","refresh_token")})
            self.identity.update(renewed)
            temp=self.directory/"new.bin"
            temp.write_bytes(protect(self.identity))
            temp.replace(self.directory/"identity.bin")
            return self.sync()
        with self.lock,self.cache.db:
            self.anchor = beat["server_ts"] if self.uncertain_boot else max(self.stamp(),beat["server_ts"])
            self.base=time.monotonic()
            self.uncertain_boot = False
            self.last_sync = self.anchor
            self.cache.put("last_sync",self.last_sync)
            self._prune_local_cache(int(self.last_sync)-90*86400)
        self.update_policy(beat["policy_version"])
        ack=self.apply(beat["commands"])
        while not self.stop.is_set():
            with self.lock:
                batch=[json.loads(r[0]) for r in self.cache.db.execute("SELECT v FROM queue ORDER BY rowid LIMIT 100")]
            if not batch and not ack:
                break
            self.send_events(batch,ack)
            ack=[]
            with self.lock,self.cache.db:
                self.cache.db.executemany("DELETE FROM queue WHERE k=?",[(e["key"],) for e in batch])
        self.sync_seen_apps()

    def update_policy(self, advertised):
        if advertised <= self.policy["version"]:
            return
        envelope = self.request("/policy")
        policy = verify(envelope, self.identity)
        with self.lock, self.cache.db:
            if policy["version"] >= advertised and policy["version"] > self.policy["version"]:
                self.cache.put("policy", envelope)
                self.policy = policy
                self.wake_sync.set()

    def network(self):
        while not self.stop.is_set():
            if time.monotonic()-self.last_ui>5:
                self.stop.wait(1)
                continue
            try:
                self.sync()
                self.online=True
            except Exception as exc:
                self.online=False
                print("Đồng bộ:",str(exc),flush=True)
            self.wake_sync.wait(55 if self.online else 5)
            self.wake_sync.clear()

    def live(self):
        reconnecting=False
        while not self.stop.is_set():
            if not self.online:
                self.stop.wait(1)
                continue
            try:
                with connect(f"wss://{self.client.host}:{self.client.port}/commands/live?versions=1",ssl=self.client.context,
                             additional_headers={"Authorization":"Bearer "+self.identity["access_token"]},
                             open_timeout=4,close_timeout=1) as ws:
                    if hashlib.sha256(ws.socket.getpeercert(binary_form=True)).digest()!=self.client.pin:
                        raise ValueError("Sai chứng chỉ")
                    if reconnecting:
                        self.wake_sync.set()
                        reconnecting=False
                    while not self.stop.is_set():
                        message=json.loads(ws.recv(timeout=5))
                        if isinstance(message, dict):
                            self.update_policy(message["version"])
                            commands=message["commands"]
                        else:
                            commands=message
                        if commands:
                            self.send_events([],self.apply(commands))
            except ConnectionClosed:
                reconnecting=True
                self.wake_sync.set()
                self.stop.wait(2)
            except Exception:
                reconnecting=True
                self.stop.wait(2)

    def pulse(self,data):
        import re
        with self.lock,self.cache.db:
            mono=time.monotonic()
            tray_pid=int(data.get("tray_pid",0))
            session_connected=data.get("session_connected",True) is not False
            startup_notified=bool(data.get("startup_notified",False))
            rules=self.policy["rules"]
            expired=(self.uncertain_boot or self.stamp()-self.last_sync>3*86400)
            paused=rules.get("pause_until",0)>self.stamp()
            groups,blocked_groups=group_status(self.state,rules)
            blocked_group_hashes=group_blocked_hashes(self.state,rules)
            weekend=datetime.fromtimestamp(self.stamp(),VN).weekday()>=5
            daily=(rules["weekend_minutes" if weekend else "weekday_minutes"]+self.state.get("bonus",0))*60
            if getattr(self,"enforce_session_match",False) and (tray_pid>0 or getattr(self,"_require_tray_pid",False) or not session_connected):
                active_sid=self._sync_active_session(mono)
                pid_fn=getattr(self,"_pid_session_fn",process_session_id)
                tray_sid=resolve_tray_session(tray_pid,pid_session_fn=pid_fn)
                if not session_connected or active_sid is None or tray_sid is None or tray_sid!=active_sid or self._sync_active_session(mono)!=active_sid:
                    if getattr(self,"last_ui",0)>0 and not getattr(self,"session_mismatch",False):
                        self.session_mismatch=True
                        self.session_wait_since=mono
                        self.active=False
                        self.foreground=""
                        self.foreground_hash=""
                    return dict(left=self.left,used_sec=int(self.state.get("used",0)),quota_sec=daily,reason="",messages=[],
                                apps=[],allow_apps=[],paused=paused,groups=groups,blocked_groups={},blocked_group_hashes={},
                                online=self.online,version=self.policy["version"],device=self.identity["device_id"][:8],
                                dns=self.port if self.listeners else 0,expired=expired,
                                system_dns_ready=bool(self.system_listeners or (self.port==53 and self.listeners)),
                                session_mismatch=True,active_session=False)
                self.tray_session_id=tray_sid
                self.session_mismatch=False
                self.session_wait_since=0.0
                self.startup_notified=startup_notified
            self.last_ui=mono
            self.tray_pid=tray_pid
            self.wts_ready=data.get("wts_ready") is True
            self.lock_observed=float(data.get("lock_observed",0))
            self.foreground=app_name(data.get("foreground",""))
            raw_fg_hash=data.get("foreground_hash","")
            self.foreground_hash=raw_fg_hash.lower() if isinstance(raw_fg_hash,str) and re.fullmatch(r"[0-9a-f]{64}",raw_fg_hash,re.IGNORECASE) else ""
            self.active=data.get("active") is True
            self.idle=max(0,float(data.get("idle",300)))
            blocked=app_name(data.get("blocked",""))
            if blocked:
                self.event("blocked_app",blocked)
            self._record_seen_apps(data.get("seen_apps"))
            messages=list(self.messages)
            self.messages.clear()
            suspended=expired or paused
            return dict(left=self.left,used_sec=int(self.state.get("used",0)),quota_sec=daily,reason="" if suspended else self.reason,messages=messages,
                        apps=[] if suspended else rules.get("blocked_apps",[]),
                        allow_apps=[] if suspended else rules.get("allowed_apps",[]),
                        paused=paused,groups=groups,blocked_groups={} if suspended else blocked_groups,
                        blocked_group_hashes={} if suspended else blocked_group_hashes,
                        online=self.online,version=self.policy["version"],device=self.identity["device_id"][:8],
                        dns=self.port if self.listeners else 0,expired=expired,
                        system_dns_ready=bool(self.system_listeners or (self.port == 53 and self.listeners)),
                        proxy_ready=getattr(self,"http_proxy",None) is not None,
                        session_mismatch=False,active_session=True)

    def _record_seen_apps(self, incoming):
        """Validate and buffer seen executable metadata for parent app-blocking suggestions."""
        import re
        if not hasattr(self, "seen_apps") or not isinstance(self.seen_apps, dict):
            self.seen_apps = {}
        if not hasattr(self, "last_app_wake"):
            self.last_app_wake = 0.0
        if not isinstance(incoming, list):
            return
        stamp = int(self.stamp())
        changed = False
        has_new = False
        for item in incoming[:20]:
            if not isinstance(item, dict):
                continue
            name = app_name(item.get("name", ""))
            sha = item.get("sha256", "")
            orig_raw = item.get("original_name", "")
            orig = "" if orig_raw == "" else app_name(orig_raw)
            if not name or not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha) or (orig_raw and not orig):
                continue
            key = f"{name}|{sha}"
            prev = self.seen_apps.get(key)
            if prev is None:
                self.seen_apps[key] = {"name": name, "sha256": sha, "original_name": orig, "seen_at": stamp, "dirty": True}
                changed = True
                has_new = True
            elif (orig and orig != prev.get("original_name", "")) or (stamp - int(prev.get("seen_at", 0)) >= 300):
                prev["original_name"] = orig or prev.get("original_name", "")
                prev["seen_at"] = stamp
                prev["dirty"] = True
                changed = True
        if changed:
            if len(self.seen_apps) > 100:
                keep = sorted(self.seen_apps.items(), key=lambda kv: int(kv[1].get("seen_at", 0)), reverse=True)[:100]
                self.seen_apps = dict(keep)
            self.cache.put("seen_apps", self.seen_apps)
        if has_new and hasattr(self, "wake_sync") and (time.monotonic() - self.last_app_wake) >= 10:
            self.last_app_wake = time.monotonic()
            self.wake_sync.set()

    def _prune_seen_apps(self, cutoff):
        seen_apps = getattr(self, "seen_apps", None)
        if not isinstance(seen_apps, dict) or not seen_apps:
            return False
        stale = [k for k, v in seen_apps.items() if int(v.get("seen_at", 0)) < cutoff]
        if stale:
            for k in stale:
                seen_apps.pop(k, None)
            self.cache.put("seen_apps", seen_apps)
            return True
        return False

    def _prune_local_cache(self, cutoff):
        cur = self.cache.db.execute("DELETE FROM queue WHERE json_extract(v,'$.ts')<?", (cutoff,))
        apps_pruned = self._prune_seen_apps(cutoff)
        if cur.rowcount or apps_pruned:
            try:
                self.cache.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.OperationalError:
                pass

    def sync_seen_apps(self):
        seen_apps = getattr(self, "seen_apps", None)
        if not isinstance(seen_apps, dict) or not seen_apps:
            return
        with self.lock:
            dirty = [(k, dict(v)) for k, v in seen_apps.items() if v.get("dirty")][:50]
        if not dirty:
            return
        payload = [{"name": v["name"], "sha256": v["sha256"], "original_name": v.get("original_name", ""), "seen_at": int(v["seen_at"])}
                   for _, v in dirty]
        try:
            self.request("/device/apps", {"apps": payload})
        except ValueError as exc:
            if "HTTP 404:" in str(exc):
                return
            raise
        with self.lock, self.cache.db:
            for k, sent in dirty:
                cur = self.seen_apps.get(k)
                if cur and cur.get("seen_at") == sent.get("seen_at") and cur.get("original_name", "") == sent.get("original_name", ""):
                    cur["dirty"] = False
            self.cache.put("seen_apps", self.seen_apps)

    def run(self):
        outer=self
        class IPC(BaseHTTPRequestHandler):
            def do_POST(self):
                if self.path not in ("/pulse","/open-report","/time-request","/metrics","/stop-tray") or not hmac.compare_digest(self.headers.get("Authorization",""),"Bearer "+outer.token):
                    self.send_error(403)
                    return
                try:
                    size=int(self.headers.get("Content-Length",0))
                    if not 0<size<8192:
                        raise ValueError()
                    self.connection.settimeout(2)
                    payload=json.loads(self.rfile.read(size))
                    if self.path=="/metrics":
                        with outer.lock:
                            result=dict(system_dns_ready=bool(outer.system_listeners or (outer.port == 53 and outer.listeners)),
                                        web_mode=outer.policy["rules"].get("web_mode", "standard"),
                                        version=outer.policy["version"],device=outer.identity["device_id"],
                                        child=outer.policy["child_id"],upstream=outer.identity["upstream"],
                                        port=outer.port,server_url=outer.client.base_url,core_pid=os.getpid(),
                                        tray_pid=getattr(outer,"tray_pid",0),used_sec=int(outer.state.get("used",0)),
                                        tray_session_id=getattr(outer,"tray_session_id",None),
                                        active_session_id=getattr(outer,"active_session_id",None),
                                        session_mismatch=getattr(outer,"session_mismatch",False),
                                        startup_notified=getattr(outer,"startup_notified",False),
                                        online=outer.online,last_sync=int(outer.last_sync),remaining_sec=outer.left,
                                        wts_ready=outer.wts_ready,lock_observed=outer.lock_observed,
                                        manual=bool(outer.state.get("manual")),restricted=bool(outer.reason),
                                        paused=outer.policy["rules"].get("pause_until",0)>outer.stamp(),
                                        clock_warning=outer.cache.get("last_clock_warning"),clock_offset_sec=outer.cache.get("clock_offset_sec"))
                    elif self.path=="/stop-tray":
                        caller_pid=int(payload.get("tray_pid",0)) if isinstance(payload,dict) else 0
                        with outer.lock:
                            if getattr(outer,"enforce_session_match",False):
                                active_sid=outer._sync_active_session(time.monotonic())
                                caller_sid=outer._pid_session_fn(caller_pid)
                                if active_sid is None or caller_sid!=active_sid:
                                    result={"ok":False,"ignored":True}
                                else:
                                    outer.stop.set()
                                    result={"ok":True}
                            else:
                                outer.stop.set()
                                result={"ok":True}
                    elif self.path=="/time-request":
                        try:
                            result=outer.request("/device/time-request",{})
                        except (OSError,ValueError):
                            self.send_error(503)
                            return
                    elif self.path=="/open-report":
                        try:
                            result=outer.request("/child-ticket",{})
                            result["url"]=outer.client.base_url+"/child/open"
                        except (OSError,ValueError):
                            self.send_error(503)
                            return
                    else:
                        result=outer.pulse(payload)
                except (ValueError,TypeError,AttributeError):
                    self.send_error(400)
                    return
                body=json.dumps(result).encode()
                self.send_response(200)
                self.send_header("Content-Length",str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self,*args):
                pass
        class IPCServer(ThreadingHTTPServer):
            daemon_threads=True
            allow_reuse_address=True
        http=IPCServer(("127.0.0.1",PORT),IPC)
        workers=[threading.Thread(target=target,daemon=True) for target in (http.serve_forever,self.network,self.live)]
        for worker in workers:
            worker.start()
        begin=last=time.monotonic()
        warned_ui_gap=False
        try:
            while not self.stop.wait(.5):
                mono=time.monotonic()
                with self.lock:
                    self._sync_active_session(mono)
                    if session_tray_lost(mono,getattr(self,"session_wait_since",0.0)):
                        self._stop_notice=(
                            f"Dịch vụ OGK đã tự tắt vì không có khay OGK hoạt động ở phiên Windows hiện tại (phiên {self.active_session_id})."
                        )
                        print(
                            f"OGK CORE: Tự dừng vì không có khay OGK hiển thị ở phiên Windows đang hoạt động (phiên {self.active_session_id}).",
                            flush=True,
                        )
                        break
                # A short pause of Tk/Windows messages does not mean the visible
                # tray vanished.  The old 5-second stop silently killed the
                # core while Windows was adjusting its clock.
                ui_gap = mono-self.last_ui if self.last_ui else mono-begin
                if tray_lost(mono,self.last_ui,begin):
                    reason = (f"khay không gửi tín hiệu {ui_gap:.1f} giây"
                              if self.last_ui else "khay chưa kết nối sau 60 giây")
                    self._stop_notice="Dịch vụ OGK đã tự tắt vì " + reason + "."
                    print("OGK CORE: Tự dừng vì " + reason + ".",flush=True)
                    break
                if self.last_ui and ui_gap>TRAY_STALE_SECONDS:
                    if not warned_ui_gap:
                        print(f"OGK CORE: Tạm gián đoạn tín hiệu khay ({ui_gap:.1f}s); "
                              "chờ khay hoạt động lại, chưa dừng Agent.",flush=True)
                        warned_ui_gap=True
                    last=mono
                    continue
                if warned_ui_gap:
                    print("OGK CORE: Kết nối khay đã phục hồi.",flush=True)
                    warned_ui_gap=False
                if not self.last_ui:
                    last=mono
                    continue
                if not self.listeners:
                    self.listeners=dns.start(self.classify,self.identity["upstream"],self.port)
                    if os.name == "nt" and self.port == 1053:
                        try:
                            self.system_listeners = dns.start(self.classify, self.identity["upstream"], 53)
                        except OSError:
                            self.messages.append("Cổng DNS 53 đang bận. Chế độ thử 1053 vẫn hoạt động.")
                proxy_enabled=self.policy["rules"].get("proxy_enabled",False)
                if proxy_enabled and not self.http_proxy and mono>=self.proxy_retry_at and not self.session_mismatch:
                    try:
                        self.http_proxy=http_proxy.start(self.classify_proxy,check=lambda host,path:self.classify_proxy(host,path,False))
                        self.messages.append("Proxy HTTP(S) cục bộ sẵn sàng; chỉ dùng khi cấu hình trình duyệt.")
                    except OSError:
                        self.proxy_retry_at=mono+30
                        self.messages.append("Cổng proxy 18744 đang bận; DNS vẫn hoạt động.")
                elif (not proxy_enabled or self.session_mismatch) and self.http_proxy:
                    http_proxy.stop(self.http_proxy)
                    self.http_proxy=None
                with self.lock,self.cache.db:
                    stamp=self.stamp()
                    self.state.update(stamp=stamp,mono=mono,boot=self.boot)
                    if not self.uncertain_boot and mono>=self.next_prune:
                        self._prune_local_cache(int(stamp)-90*86400)
                        self.next_prune=mono+3600
                    drift=observe_wall(self.cache,stamp,time.time(),self.last_drift)
                    if drift and not self.last_drift:
                        self.event("clock_drift")
                        self.wake_sync.set()
                        self.messages.append("Giờ máy lệch hơn 2 phút. Hạn mức theo giờ máy chủ.")
                        print(f"OGK CORE: Phát hiện đồng hồ Windows lệch "
                              f"{time.time()-stamp:+.0f} giây; tiếp tục dùng giờ tin cậy.",flush=True)
                    self.last_drift=drift
                    session_ok=not getattr(self,"session_mismatch",False)
                    self.usage.sample(self.foreground if session_ok and self.active and self.idle<300 else "",mono-last,self.event)
                    old=self.reason
                    self.left,self.reason,msg=tick(self.state,self.policy["rules"],stamp,mono-last,self.active and session_ok,self.idle,self.foreground if session_ok else "",self.foreground_hash if session_ok else "")
                    for m in msg:
                        self.messages.append(m)
                        self.event("quota_warning")
                    if self.reason and self.reason!=old:
                        self.event("locked")
                    self.cache.put("state",self.state)
                last=mono
        finally:
            self.stop.set()
            self.wake_sync.set()
            http_proxy.stop(self.http_proxy)
            dns.stop(self.system_listeners)
            dns.stop(self.listeners)
            http.shutdown()
            http.server_close()
            for worker in workers:
                worker.join()
            with self.lock,self.cache.db:
                self.usage.flush(self.event)
            if not self.erasing:
                try:
                    self.request("/device/stopped",{})
                except (OSError,ValueError):
                    pass
            self.cache.db.close()
            if getattr(self,"_stop_notice","") and getattr(self,"enforce_session_match",False):
                getattr(self,"_notify_session_fn",notify_session_message)("OGK đã dừng",self._stop_notice)
            if self.erasing:
                from agent.erase import finish
                try:
                    finish(self.directory)
                except (OSError,ValueError) as exc:
                    print("OGK CORE: Đã xóa dữ liệu cục bộ và giữ wipe.bin để xác nhận lại với máy chủ:",str(exc),flush=True)
