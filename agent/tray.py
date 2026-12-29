import ctypes
import hashlib
import http.client
import json
import os
from pathlib import Path
import threading
import sys
import time
import tkinter as tk
from queue import Empty, SimpleQueue
from tkinter import ttk
import winsound
import webbrowser
from functools import lru_cache

import psutil
import win32api
import win32event
import win32gui

from agent.probe import ROOT
from agent.runtime import HOME, PORT
from agent.app_scan import candidate_pids, extract_original_filename, positive_pid, should_catalog_app, window_app_pid
from agent.sessions import active_console_session_id, current_session_id, notify_session_message
from agent.usage import app_name
from agent.session_guard import active_console_pid
from agent.web_route import windows_route_ok
from agent.win_tray import WindowsTrayIcon
from agent.heartbeat_fallback import HeartbeatFallback


class InputInfo(ctypes.Structure):
    _fields_ = [("size",ctypes.c_uint32),("last",ctypes.c_uint32)]


def activity():
    info=InputInfo()
    info.size=ctypes.sizeof(info)
    ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info))
    idle=((ctypes.windll.kernel32.GetTickCount()-info.last)&0xffffffff)/1000
    # The input desktop is unavailable to an ordinary app on the secure lock screen.
    import ctypes.wintypes as wt
    api=ctypes.windll.user32
    api.OpenInputDesktop.restype=wt.HANDLE
    handle=api.OpenInputDesktop(0,False,1)
    active=False
    if handle:
        name=ctypes.create_unicode_buffer(256)
        size=wt.DWORD()
        try:
            ok=api.GetUserObjectInformationW(wt.HANDLE(handle),2,name,ctypes.sizeof(name),ctypes.byref(size))
            active=bool(ok and name.value.lower()=="default")
        finally:
            api.CloseDesktop(wt.HANDLE(handle))
    return active,idle


@lru_cache(maxsize=128)
def executable_hash(path,size,mtime):
    with open(path,"rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()


def resolved_window_pid(hwnd):
    from win32process import GetWindowThreadProcessId

    def children(parent):
        handles=[]
        def collect(child,_):
            handles.append(child)
            return True
        win32gui.EnumChildWindows(parent,collect,None)
        return handles

    try:
        return window_app_pid(hwnd,
            owner_pid=lambda handle: GetWindowThreadProcessId(handle)[1],
            process_name=lambda pid: psutil.Process(pid).name(),
            child_windows=children, class_name=win32gui.GetClassName,
            is_visible=win32gui.IsWindowVisible)
    except (psutil.Error,OSError,win32gui.error,ValueError):
        return None


def foreground_app_name():
    try:
        hwnd=win32gui.GetForegroundWindow()
        pid=resolved_window_pid(hwnd)
        if positive_pid(pid) and hwnd==win32gui.GetForegroundWindow():
            return psutil.Process(pid).name()
    except (psutil.Error,OSError,win32gui.error,ValueError):
        pass
    return ""


def _resolve_uwp_child_pids(hwnd, owner_pid):
    pid=resolved_window_pid(hwnd)
    return [pid] if positive_pid(pid) else []


def enforce_apps(entries, allowed, blocked_groups=None, *, blocked_group_hashes=None, only_pid=None, details=None):
    blocked_groups=blocked_groups or {}
    blocked_group_hashes=blocked_group_hashes or {}
    if not active_console_pid(os.getpid()):
        return ""
    if not entries and not allowed and not blocked_groups and not blocked_group_hashes:
        return ""
    from win32process import GetWindowThreadProcessId
    seen=set()
    def collect(hwnd,_):
        if win32gui.IsWindowVisible(hwnd):
            pid = GetWindowThreadProcessId(hwnd)[1]
            for resolved_pid in _resolve_uwp_child_pids(hwnd, pid):
                seen.add(resolved_pid)
    win32gui.EnumWindows(collect,None)
    # Modern Windows apps can put their top-level window in an app-frame host.
    # Supplement the visible window PIDs with processes explicitly named in
    # the parent deny list or exhausted groups. Do NOT apply allow-list or
    # unhashed group-budget checks to unrelated background services.
    if entries or blocked_groups:
        def named_processes():
            for candidate in psutil.process_iter(["pid", "name"]):
                try:
                    yield candidate.pid, candidate.info.get("name", "")
                except (psutil.Error, OSError, AttributeError):
                    continue
        seen=candidate_pids(seen,entries,named_processes(),extra_names=blocked_groups.keys())
    # Leave Windows shell and system host processes available.
    exempt={"explorer.exe","taskmgr.exe","applicationframehost.exe",
            "shellexperiencehost.exe","startmenuexperiencehost.exe","systemsettings.exe","logonui.exe",
            "ogkagent.exe","ogkservice.exe","ogk-service.exe"}
    denied={h.lower() for _,h in entries}
    blocked_hashes={h.lower():title for h,title in blocked_group_hashes.items()}
    permitted={tuple(item) for item in allowed}
    if only_pid is not None:
        seen.intersection_update({only_pid})
    first_blocked=""
    for pid in seen-{os.getpid(),0}:
        if not positive_pid(pid) or not active_console_pid(pid):
            continue
        try:
            proc=psutil.Process(pid)
            name=proc.name().lower()
            if name in exempt or (not entries and not allowed and not blocked_hashes and name not in blocked_groups):
                continue
            path=proc.exe()
            protected = Path(path).is_relative_to(Path(os.environ.get("WINDIR", r"C:\Windows"))) or name in {"python.exe","pythonw.exe","windowsterminal.exe","cmd.exe","conhost.exe","powershell.exe"}
            group_title=blocked_groups.get(name)
            fingerprint=""
            if denied or blocked_hashes or (permitted and not protected):
                try:
                    st=os.stat(path)
                    fingerprint=executable_hash(path,st.st_size,st.st_mtime_ns)
                except (OSError,ValueError):
                    if not group_title:
                        continue
            is_denied=fingerprint in denied
            group_title=blocked_hashes.get(fingerprint) or group_title
            is_disallowed=bool(permitted and not protected and (name,fingerprint) not in permitted)
            if is_denied or group_title or is_disallowed:
                proc.terminate()
                if not first_blocked:
                    first_blocked=name
                    if isinstance(details,dict):
                        details["app"]=name
                        details["group"]=group_title or ""
                        details["reason"]="deny" if is_denied else ("group" if group_title else "allow")
        except (psutil.Error,OSError,ValueError):
            continue
    return first_blocked


def collect_visible_apps(reported_cache, now_mono, *, max_new=10, refresh_interval=300.0):
    """Collect visible window app metadata off the Tk thread without reading private paths/titles."""
    from win32process import GetWindowThreadProcessId
    pids = set()
    def collect(hwnd, _):
        if win32gui.IsWindowVisible(hwnd):
            pid = GetWindowThreadProcessId(hwnd)[1]
            for resolved_pid in _resolve_uwp_child_pids(hwnd, pid):
                pids.add(resolved_pid)
    win32gui.EnumWindows(collect, None)
    try:
        fg_hwnd = win32gui.GetForegroundWindow()
        _, fg_pid = GetWindowThreadProcessId(fg_hwnd)
        for resolved_pid in _resolve_uwp_child_pids(fg_hwnd, fg_pid):
            pids.add(resolved_pid)
    except (OSError, win32gui.error, ValueError):
        pass
    results = []
    for pid in pids - {os.getpid(), 0}:
        try:
            proc = psutil.Process(pid)
            name = app_name(proc.name())
            if not should_catalog_app(name):
                continue
            path = proc.exe()
            st = os.stat(path)
            key = (name, path, st.st_size, st.st_mtime_ns)
            prev = reported_cache.get(key)
            if prev is not None and (now_mono - prev[2]) < refresh_interval:
                continue
            fp = executable_hash(path, st.st_size, st.st_mtime_ns)
            orig = extract_original_filename(path, st.st_size, st.st_mtime_ns)
            reported_cache[key] = (fp, orig, now_mono)
            results.append({"name": name, "sha256": fp, "original_name": orig})
            if len(results) >= max_new:
                break
        except (psutil.Error, OSError, ValueError):
            continue
    if len(reported_cache) > 256:
        for old_key, _ in sorted(reported_cache.items(), key=lambda kv: kv[1][2])[:len(reported_cache) - 256]:
            reported_cache.pop(old_key, None)
    return results


class Tray:
    def __init__(self,directory):
        self.auto_web_pending = directory != HOME
        self.web_launch = None
        self.web_error = ""
        # Proxy ready != Windows DNS routed. Verify outside the Tk UI thread.
        self.web_route_ok = False
        self.web_route_checked = False
        self.web_route_next = 0.0
        self.web_route_worker = None
        self.directory=directory
        self.token=(directory/"tray.token").read_text()
        self.root=tk.Tk()
        self.root.title("OGK • Đồng hành cùng em")
        self.root.configure(background="#f6f6fa")
        self.root.minsize(min(500,self.root.winfo_screenwidth()-32), 1)
        self.root.protocol("WM_DELETE_WINDOW", self.root.withdraw if self.directory == HOME else self.close)
        style=ttk.Style(self.root)
        style.configure("OGK.Horizontal.TProgressbar",thickness=8,background="#6952ad",troughcolor="#eeebf6")
        style.configure("OGK.TButton",padding=(12,7),font=("Segoe UI",10))
        style.configure("Report.OGK.TButton",padding=(12,9),font=("Segoe UI",11,"bold"))

        banner=tk.Frame(self.root,bg="#282743",padx=20,pady=12)
        banner.pack(fill="x")
        tk.Label(banner,text="OGK",bg="#282743",fg="white",
                 font=("Segoe UI",15,"bold")).pack(side="left")
        tk.Label(banner,text="Đồng hành cùng em",bg="#282743",fg="#e8e5fb",
                 font=("Segoe UI",11)).pack(side="left",padx=14)

        surface=tk.Frame(self.root,bg="white",padx=18,pady=16,
                         highlightbackground="#dedfea",highlightthickness=1)
        surface.pack(fill="both",expand=True,padx=14,pady=14)
        tk.Label(surface,text="Thời gian còn lại",bg="white",fg="#575c70",
                 anchor="w",font=("Segoe UI",11)).pack(fill="x")
        self.clock=tk.StringVar(value="—")
        tk.Label(surface,textvariable=self.clock,bg="white",fg="#322972",
                 anchor="w",font=("Segoe UI",26,"bold")).pack(fill="x")
        self.progress=ttk.Progressbar(surface,maximum=100,style="OGK.Horizontal.TProgressbar")
        self.progress.pack(fill="x",pady=(5,1))
        self.used_label=tk.StringVar(value="")
        tk.Label(surface,textvariable=self.used_label,bg="white",fg="#575c70",anchor="w",font=("Segoe UI",10)).pack(fill="x",pady=(0,8))
        self.status=tk.StringVar(value="Đang kết nối agent…")
        status_label=tk.Label(surface,textvariable=self.status,bg="white",fg="#5144a7",
                              justify="left",anchor="w",wraplength=420,font=("Segoe UI",13,"bold"))
        status_label.pack(fill="x")
        ttk.Separator(surface).pack(fill="x",pady=12)
        tk.Label(surface,text="Ứng dụng này ghi nhận gì về em?",bg="white",fg="#26283c",
                 anchor="w",font=("Segoe UI",11,"bold")).pack(fill="x")
        privacy=tk.Label(surface,text="OGK đếm thời gian em dùng ứng dụng và ghi tên miền theo quy tắc của gia đình. Nội dung em gõ và hình ảnh màn hình là riêng tư.",
                         bg="white",fg="#53566b",font=("Segoe UI",10),anchor="w",
                         justify="left",wraplength=420)
        privacy.pack(fill="x",pady=(3,10))
        self.group_note=tk.StringVar(value="")
        tk.Label(surface,textvariable=self.group_note,bg="white",fg="#534574",
                 justify="left",anchor="w",wraplength=420,font=("Segoe UI",10)).pack(fill="x")
        self.eye_reminder=tk.BooleanVar(value=False)
        self.eye_active=0.
        self.eye_last=time.monotonic()
        ttk.Checkbutton(surface,text="Nhắc em nghỉ mắt sau 20 phút dùng máy",variable=self.eye_reminder).pack(anchor="w")
        self.note=tk.StringVar(value="OGK vừa khởi động. Em có thể mở lại cửa sổ từ biểu tượng ở khay hệ thống.")
        notice=tk.Label(surface,textvariable=self.note,bg="#ebe9f9",fg="#433878",
                        padx=10,pady=7,justify="left",anchor="w",wraplength=394,font=("Segoe UI",10))
        notice.pack(fill="x")
        ttk.Button(surface,text="Hôm nay em đã dùng gì? · Xin thêm giờ",command=self.open_report,
                   style="Report.OGK.TButton").pack(fill="x",pady=(12,6))
        buttons=tk.Frame(surface,bg="white")
        buttons.pack(fill="x")
        ttk.Button(buttons,text="Thu vào khay",command=self.root.withdraw,
                   style="OGK.TButton").pack(side="left")
        ttk.Button(buttons,text="Bật lọc web…",command=self.start_web_session,
                   style="OGK.TButton").pack(side="left",padx=5)
        if self.directory != HOME:
            ttk.Button(buttons,text="Dừng buổi thử",command=self.close,
                       style="OGK.TButton").pack(side="right")

        def resize_text(event):
            width=max(180,event.width-40)
            status_label.configure(wraplength=width)
            privacy.configure(wraplength=width)
            notice.configure(wraplength=max(160,width-20))
        surface.bind("<Configure>",resize_text)
        self.screen=None
        self.scan=None
        self.scan_result=""
        self.scan_details={}
        self.pending=""
        self.pending_details={}
        self.fg_hash_cache={}
        self.fg_hash_inflight=set()
        self.fg_hash_lock=threading.Lock()
        self.session_id=current_session_id()
        self.reported_apps={}
        self.pending_apps={}
        self.apps_lock=threading.Lock()
        self.next_app_scan=0.0
        self.closed=False
        self.started=time.monotonic()
        self.connected=False
        self.last_gui_pulse_ok=0.0
        # Tcl/Tk root.after timers may wait for hours when Windows wall clock
        # is moved back. Track ONLY real timer callbacks using monotonic time.
        self.last_after_timer_tick=time.monotonic()
        # One dedicated Win32 message pump owns the notification HWND.  No
        # Python WndProc callback can now run inside Tcl/Tk's mainloop.
        self.tray_events=SimpleQueue()
        base_data=Path(getattr(sys,"_MEIPASS",Path(__file__).resolve().parents[1]))
        icon_file=base_data/"agent"/"data"/"ogk.ico"
        if not icon_file.exists():
            icon_file=Path(__file__).resolve().parent/"data"/"ogk.ico"
        self.root.iconbitmap(str(icon_file))
        self.tray_icon=WindowsTrayIcon(icon_file,self.tray_events)
        self.tray_icon_failures=0
        self.wts_ready=self.tray_icon.wts_ready
        self.lock_observed=0.
        self.root.bind("<<OGK-MonotonicWake>>", self.wake_gui)
        self.root.after(100,self.process_tray_events)
        self.root.after(750,self.timer_tick)
        # Tk's timer can pause during a Windows clock change. This independent
        # worker sends liveness + real activity only while the visible Win32
        # tray icon still exists. It never invokes Tcl/Tk from another thread.
        self.backup_heartbeat = HeartbeatFallback(
            icon_ok=self._backup_icon_ok,
            collect=self.backup_pulse_payload,
            send=self.send_backup_pulse,
            gui_pulse=lambda: self.last_after_timer_tick,
            # event_generate posts an event to the Tk-owning thread. All widget
            # changes still happen exclusively in that thread, not in worker.
            wake_ui=lambda: self.root.event_generate("<<OGK-MonotonicWake>>", when="tail"),
            log=lambda message: print(message, flush=True),
        )
        self.backup_heartbeat.start()

    def _is_session_connected(self):
        if self.tray_icon.session_disconnected.is_set():
            return False
        if self.session_id is None or self.session_id<=0:
            return False
        return active_console_pid(os.getpid()) and active_console_session_id()==self.session_id

    def _backup_icon_ok(self):
        return self._is_session_connected() and self.tray_icon.refresh()

    def backup_pulse_payload(self):
        # This method is intentionally free of all tkinter calls. Reading
        # self.screen's reference does not interact with the Tk interpreter.
        active,idle=activity()
        if self.tray_icon.session_locked.is_set():
            active=False
        foreground=""
        fg_hash=""
        if active and idle<300 and self.screen is None:
            hwnd=win32gui.GetForegroundWindow()
            pid=resolved_window_pid(hwnd)
            if positive_pid(pid) and hwnd==win32gui.GetForegroundWindow():
                try:
                    foreground=psutil.Process(pid).name()
                    fg_hash=self._lookup_fg_hash(pid)
                except (psutil.Error,OSError,ValueError):
                    pass
        return dict(active=active and self.screen is None, idle=idle, blocked="",
                    foreground=foreground, foreground_hash=fg_hash, tray_pid=os.getpid(),
                    session_id=self.session_id,
                    session_connected=self._is_session_connected(),
                    startup_notified=bool(getattr(self.tray_icon,"startup_notified",False)),
                    wts_ready=self.wts_ready, lock_observed=self.lock_observed)

    def send_backup_pulse(self, payload):
        # Local, authenticated IPC. No GUI state is read or written here.
        conn=http.client.HTTPConnection("127.0.0.1",PORT,timeout=2)
        try:
            conn.request("POST","/pulse",json.dumps(payload),
                         {"Authorization":"Bearer "+self.token,
                          "Content-Type":"application/json"})
            response=conn.getresponse()
            response.read()
            if response.status!=200:
                raise ValueError("IPC " + str(response.status))
        finally:
            conn.close()

    def process_tray_events(self, reschedule=True):
        # Always called by Tk's UI thread; the Win32 WndProc only queues data.
        if self.closed:
            return
        while True:
            try:
                kind,detail=self.tray_events.get_nowait()
            except Empty:
                break
            if kind=="show":
                self.root.deiconify()
                self.root.lift()
            elif kind=="locked":
                self.lock_observed=time.monotonic()
            elif kind=="session_disconnect":
                self.rest("")
                self.note.set("Phiên Windows này đang tạm tách khỏi màn hình chính; OGK tạm dừng ở phiên này.")
            elif kind=="session_connect":
                self.tray_icon.refresh()
                self.tray_icon.notify("OGK đang hoạt động", "Biểu tượng OGK đang hiển thị trên khay hệ thống ở phiên này.")
            elif kind=="fatal":
                print("Biểu tượng khay OGK gặp lỗi:",detail,file=sys.stderr,flush=True)
                self.close()
                return
        if reschedule:
            self.root.after(100,self.process_tray_events)

    def wake_gui(self, _event=None):
        """Recover visible UI when Tcl's wall-clock-based after timer stalls.

        This callback is *dispatched on the Tk thread*, even though the
        triggering event was generated from the fallback worker. Do not add a
        new .after timer here: the old scheduled timers are already pending.
        """
        if self.closed:
            return
        self.process_tray_events(reschedule=False)
        if self.closed:
            return
        self.last_after_timer_tick=time.monotonic()
        try:
            self.pulse()
        except Exception as exc:
            print("OGK TRAY: Lỗi cập nhật đồng hồ dự phòng:", repr(exc),
                  file=sys.stderr, flush=True)

    def timer_tick(self):
        # Only Tk root.after drives the GUI.  Win32 WM_TIMER callbacks must not
        # call Tk while its Tcl mainloop temporarily releases the GIL.
        if self.closed:
            return
        try:
            self.pulse()
        except Exception as exc:
            # Keep the GUI alive on transient failures and make errors visible.
            print("Lỗi cập nhật khay OGK:",repr(exc),file=sys.stderr,flush=True)
        if not self.closed:
            self.root.after(750,self.timer_tick)

    def rest(self,reason):
        if not reason:
            if self.screen:
                self.screen.destroy()
                self.screen=None
            return
        if self.screen:
            self.rest_reason.set(reason)
            return
        self.screen=tk.Toplevel(self.root)
        self.screen.title("OGK • Đến giờ nghỉ")
        self.screen.attributes("-fullscreen",True)
        self.screen.attributes("-topmost",True)
        self.screen.protocol("WM_DELETE_WINDOW",lambda:None)
        if self.directory == HOME:
            ctypes.windll.user32.LockWorkStation()
        self.rest_reason=tk.StringVar(value=reason)
        self.screen.configure(background="#f6f6fa")
        card=tk.Frame(self.screen,bg="white",padx=20,pady=18,
                      highlightthickness=1,highlightbackground="#dedfea")
        card.pack(expand=True,padx=10,pady=8,anchor="center")
        width=max(220,min(self.screen.winfo_screenwidth()-84,600))
        tk.Label(card,text="Đến giờ nghỉ",bg="white",fg="#5144a7",
                 font=("Segoe UI",18,"bold")).pack(pady=(0,6))
        tk.Label(card,textvariable=self.rest_reason,font=("Segoe UI",13),justify="center",
                 fg="#26283c",bg="white",wraplength=width).pack()
        tk.Label(card,text="Trợ giúp trẻ em: 111   •   Cấp cứu: 115   •   Cứu hỏa: 114",
                 font=("Segoe UI",11,"bold"),wraplength=width,bg="#ebe9f9",fg="#433878",
                 padx=8,pady=7).pack(fill="x",pady=10)
        ttk.Button(card,text="Xin thêm 15 phút",style="Report.OGK.TButton",
                   command=self.request_time).pack(fill="x",pady=3)
        self.request_status=tk.StringVar()
        tk.Label(card,textvariable=self.request_status,wraplength=width,bg="white").pack()
        for label,url in [("Tổng đài 111","https://tongdai111.vn"),("Cổng giáo dục","https://moet.gov.vn")]:
            ttk.Button(card,text=label,command=lambda u=url:self.help(u),style="OGK.TButton").pack(fill="x",pady=3)
        ttk.Button(card,text="Khóa phiên Windows",command=ctypes.windll.user32.LockWorkStation,
                   style="OGK.TButton").pack(fill="x",pady=3)
        if self.directory != HOME:
            ttk.Button(card,text="Dừng buổi thử trên máy này",command=self.close,
                       style="OGK.TButton").pack(fill="x",pady=3)

    def help(self,url):
        from urllib.parse import urlsplit
        from agent.help_reader import read_help_page
        from tkinter.scrolledtext import ScrolledText
        domain=urlsplit(url).hostname
        win=tk.Toplevel(self.screen)
        win.title("Trợ giúp · "+domain)
        win.transient(self.screen)
        win.attributes("-topmost",True)
        win.geometry("700x520")
        ttk.Label(win,text="Bảo vệ trẻ em 111   ·   Cấp cứu 115   ·   Cứu hỏa 114").pack(pady=8)
        ttk.Button(win,text="Về màn hình nghỉ",command=win.destroy).pack()
        body=ScrolledText(win,wrap="word",font=("Segoe UI",11))
        body.pack(expand=True,fill="both",padx=12,pady=10)
        def load(address):
            body.configure(state="normal")
            body.delete("1.0","end")
            body.insert("end","Đang tải "+address)
            body.configure(state="disabled")
            # Tk updates run only on its UI thread, even when the system time changes.
            from queue import SimpleQueue
            result=SimpleQueue()
            def fetch():
                try:
                    result.put(read_help_page(address,domain))
                except Exception:
                    result.put(("Chưa đọc được trang này. Các số trợ giúp ở trên luôn có sẵn.", []))
            def render():
                if result.empty():
                    win.after(150,render)
                    return
                content,links=result.get()
                body.configure(state="normal")
                body.delete("1.0","end")
                body.insert("end",content)
                for index,(target,label) in enumerate(links):
                    tag="link"+str(index)
                    body.insert("end","\n"+label,tag)
                    body.tag_config(tag,foreground="#443887",underline=True)
                    body.tag_bind(tag,"<Button-1>",lambda event,href=target:load(href))
                body.configure(state="disabled")
                body.see("1.0")
            threading.Thread(target=fetch,daemon=True).start()
            render()
        load(url)

    def start_web_session(self):
        self.auto_web_pending = False
        if self.web_launch and self.web_launch.is_alive():
            return
        self.note.set("Đang mở bộ lọc web. Hãy xác nhận khi Windows hỏi quyền quản trị.")
        launcher = ROOT / "13-loc-web.cmd"
        if not launcher.is_file():
            for candidate in (
                Path(self.directory) / "13-loc-web.cmd",
                Path(getattr(sys, "_MEIPASS", ROOT)) / "13-loc-web.cmd",
            ):
                if candidate.is_file():
                    launcher = candidate
                    break

        def launch():
            try:
                os.startfile(str(launcher), "runas")
            except OSError as error:
                self.web_error = f"Chưa bật lọc web (Windows {error.winerror}). Bấm Bật lọc web… để thử lại."

        self.web_launch = threading.Thread(target=launch, daemon=True)
        self.web_launch.start()

    def check_web_route(self):
        # Win32 resolver calls can block; never do them on the Tk event loop.
        if self.web_route_worker and self.web_route_worker.is_alive():
            return
        self.web_route_next = time.monotonic() + 15

        def lookup():
            self.web_route_ok = windows_route_ok()
            self.web_route_checked = True

        self.web_route_worker = threading.Thread(target=lookup, daemon=True)
        self.web_route_worker.start()

    def request_time(self):
        # Never stall the visible tray heartbeat while the server is offline.
        if getattr(self,"asking",False):
            return
        self.asking=True
        self.ask_result=None
        self.request_status.set("Đang gửi yêu cầu…")
        def send():
            conn=http.client.HTTPConnection("127.0.0.1",PORT,timeout=12)
            try:
                conn.request("POST","/time-request","{}",{"Authorization":"Bearer "+self.token})
                reply=conn.getresponse()
                self.ask_result=("Đã gửi yêu cầu. Chờ phụ huynh phản hồi." if reply.status==200
                                 else "Chưa gửi được. Em có thể thử lại.")
            except (OSError,http.client.HTTPException):
                self.ask_result="Chưa liên lạc được máy chủ. Em có thể thử lại."
            finally:
                conn.close()
        threading.Thread(target=send,daemon=True).start()

    def open_report(self):
        if self.screen:
            self.request_time()
            return
        conn=http.client.HTTPConnection("127.0.0.1",PORT,timeout=4)
        try:
            conn.request("POST","/open-report","{}",{"Authorization":"Bearer "+self.token})
            response=conn.getresponse()
            if response.status!=200:
                raise ValueError("Không kết nối được máy chủ.")
            page=json.loads(response.read())
            webbrowser.open(page.get("url","https://127.0.0.1:8443/child/open")+"#"+page["ticket"])
        except (OSError,ValueError,http.client.HTTPException):
            self.note.set("Chưa mở được báo cáo. Em hãy thử lại khi agent đã kết nối.")
        finally:
            conn.close()

    def _lookup_fg_hash(self,pid):
        if not positive_pid(pid):
            return ""
        try:
            proc=psutil.Process(pid)
            path=proc.exe()
            st=os.stat(path)
            key=(path,st.st_size,st.st_mtime_ns)
        except (psutil.Error,OSError,ValueError):
            return ""
        with self.fg_hash_lock:
            cached=self.fg_hash_cache.get(key)
            if cached is not None:
                return cached
            if key in self.fg_hash_inflight:
                return ""
            self.fg_hash_inflight.add(key)
        def worker():
            try:
                digest=executable_hash(*key)
                with self.fg_hash_lock:
                    self.fg_hash_cache[key]=digest
                    if len(self.fg_hash_cache)>256:
                        self.fg_hash_cache.pop(next(iter(self.fg_hash_cache)))
            except (OSError,ValueError):
                pass
            finally:
                with self.fg_hash_lock:
                    self.fg_hash_inflight.discard(key)
        threading.Thread(target=worker,daemon=True).start()
        return ""

    def pulse(self):
        if not self._is_session_connected():
            self.rest("")
            self.status.set("Phiên Windows khác đang hoạt động • tạm dừng ở phiên này")
            return
        if not self.tray_icon.refresh():
            failures = getattr(self, "tray_icon_failures", 0) + 1
            self.tray_icon_failures = failures
            if failures == 1:
                print("OGK TRAY: Tạm mất kết nối biểu tượng khay, đang thử khôi phục.", file=sys.stderr, flush=True)
            if failures >= 10:
                self.close()
            return
        self.tray_icon_failures = 0
        active,idle=activity()
        if self.tray_icon.session_locked.is_set():
            active=False
        name=""
        fg_hash=""
        if active and idle<300 and not self.screen:
            from win32process import GetWindowThreadProcessId
            try:
                fg_hwnd=win32gui.GetForegroundWindow()
                _,pid=GetWindowThreadProcessId(fg_hwnd)
                fg_pid=resolved_window_pid(fg_hwnd)
                if positive_pid(fg_pid) and fg_hwnd==win32gui.GetForegroundWindow():
                    name=psutil.Process(fg_pid).name()
                    fg_hash=self._lookup_fg_hash(fg_pid)
            except (psutil.Error,OSError,win32gui.error,ValueError):
                pass
        conn=http.client.HTTPConnection("127.0.0.1",PORT,timeout=2)
        seen_batch=[]
        try:
            with self.apps_lock:
                seen_batch=list(self.pending_apps.values())[:5]
            payload=dict(active=active and not self.screen,idle=idle,blocked=self.pending,foreground=name,foreground_hash=fg_hash,tray_pid=os.getpid(),session_id=self.session_id,session_connected=True,startup_notified=bool(getattr(self.tray_icon,"startup_notified",False)),wts_ready=self.wts_ready,lock_observed=self.lock_observed)
            if seen_batch:
                payload["seen_apps"]=seen_batch
            conn.request("POST","/pulse",json.dumps(payload),
                         {"Authorization":"Bearer "+self.token,"Content-Type":"application/json"})
            response=conn.getresponse()
            if response.status!=200:
                raise ValueError("IPC "+str(response.status))
            data=json.loads(response.read())
            if seen_batch:
                with self.apps_lock:
                    for item in seen_batch:
                        self.pending_apps.pop((item["name"],item["sha256"]),None)
            self.last_gui_pulse_ok=time.monotonic()
            self.connected=True
            self.pending=""
            self.pending_details={}
            if data.get("session_mismatch"):
                self.rest("")
                self.status.set("Đang chờ xác nhận phiên Windows đang hoạt động")
                return
            left=data["left"]
            mode="đã kết nối" if data["online"] else "ngoại tuyến"
            self.clock.set(f"{left//60:02d}:{left%60:02d}")
            if data.get("system_dns_ready") and time.monotonic() >= self.web_route_next:
                self.check_web_route()
            if not data.get("system_dns_ready"):
                route_label = "DNS 53 chưa chạy"
                self.web_route_checked = False
                self.web_route_ok = False
            elif not self.web_route_checked:
                route_label = "đang kiểm tra tuyến DNS Windows"
            elif self.web_route_ok:
                route_label = "DNS Windows → OGK: OK"
            else:
                route_label = "DNS Windows CHƯA qua OGK (bấm Bật lọc web…)"
            proxy_label = " · Proxy 18744 sẵn sàng (tùy chọn)" if data.get("proxy_ready") else ""
            self.status.set(f"Thiết bị {data['device']} • {mode} • chính sách {data['version']} · {route_label}{proxy_label}")
            used=data.get("used_sec",0)
            daily=data.get("quota_sec",0)
            self.progress["value"]=min(100,100*used/daily) if daily else 0
            self.used_label.set(f"Hôm nay em đã dùng {used//60} trong {daily//60} phút." if daily else "")
            groups=[]
            for group in data.get("groups",[]):
                budget=f"/{group['minutes']:02d}:00" if group["minutes"] else ""
                groups.append(f"{group['title']}: {group['seconds']//60:02d}:{group['seconds']%60:02d}{budget}")
            self.group_note.set(" · ".join(groups))
            mono=time.monotonic()
            if not self.eye_reminder.get():
                self.eye_active=0
            elif active and not self.screen and idle<300:
                self.eye_active+=min(2,max(0,mono-self.eye_last))
            self.eye_last=mono
            if self.eye_active>=1200:
                self.eye_active=0
                self.note.set("Em có thể nhìn ra xa khoảng 6 mét trong 20 giây để nghỉ mắt.")
                self.root.deiconify()
            if data.get("paused"):
                self.status.set(self.status.get()+" · Phụ huynh đang tạm nghỉ kiểm soát")
            if data["expired"]:
                self.note.set("Đang chờ xác nhận lại giờ và chính sách từ máy chủ. Các giới hạn tạm dừng.")
            if data["messages"]:
                self.note.set("\n".join(data["messages"][-3:]))
                winsound.MessageBeep()
                self.root.deiconify()
            if self.auto_web_pending and data.get("system_dns_ready") and not data["expired"] and not data["paused"]:
                self.start_web_session()
            if self.web_error:
                self.note.set(self.web_error)
                self.web_error = ""
            self.rest(data["reason"])
            if getattr(self,"asking",False) and self.ask_result is not None:
                self.asking=False
                if self.screen:
                    self.request_status.set(self.ask_result)
            if active:
                if self.scan is None or not self.scan.is_alive():
                    self.pending,self.scan_result=self.scan_result,""
                    self.pending_details,self.scan_details=self.scan_details,{}
                    def scan():
                        details={}
                        self.scan_result=enforce_apps(data["apps"],data["allow_apps"],data.get("blocked_groups"),blocked_group_hashes=data.get("blocked_group_hashes"),details=details)
                        self.scan_details=details
                        now_mono=time.monotonic()
                        if now_mono>=self.next_app_scan:
                            self.next_app_scan=now_mono+3.0
                            discovered=collect_visible_apps(self.reported_apps,now_mono)
                            if discovered:
                                with self.apps_lock:
                                    for item in discovered:
                                        self.pending_apps[(item["name"],item["sha256"])]=item
                                    while len(self.pending_apps)>50:
                                        self.pending_apps.pop(next(iter(self.pending_apps)))
                    self.scan=threading.Thread(target=scan,daemon=True)
                    self.scan.start()
                if self.pending:
                    group=self.pending_details.get("group") or data.get("blocked_groups",{}).get(self.pending)
                    reason=f"đã hết ngân sách {group} do phụ huynh đặt" if group else ("chưa thuộc danh sách ứng dụng được phụ huynh cho phép" if data["allow_apps"] else "khớp mã SHA-256 trong danh sách chặn của phụ huynh")
                    self.note.set(f"{self.pending}: {reason}.")
                    self.root.deiconify()
        except (OSError,ValueError,http.client.HTTPException) as exc:
            self.progress["value"]=0
            self.used_label.set("")
            self.clock.set("—")
            if _path_missing(self.directory/"tray.token") and _path_missing(self.directory/"identity.bin"):
                self.rest("")
                self.status.set("Thiết bị đã ngắt ghép và xóa dữ liệu cục bộ.")
                self.note.set("Dữ liệu cục bộ trên máy này đã được xóa theo yêu cầu của phụ huynh. Cửa sổ OGK sẽ đóng.")
                self.root.deiconify()
                self.root.after(1500,self.close)
                return
            self.status.set("Đang chờ dịch vụ OGK: "+str(exc))
            if self.connected or time.monotonic()-self.started>45:
                if not self.screen:
                    self.root.deiconify()
                self.status.set("Đang chờ agent kết nối lại. Em có thể dừng buổi thử tại đây.")
        finally:
            conn.close()


    def close(self):
        if not self.closed:
            self.closed=True
            # Stop the backup worker BEFORE revoking the visible tray session.
            if hasattr(self, "backup_heartbeat"):
                self.backup_heartbeat.close()
            conn=http.client.HTTPConnection("127.0.0.1",PORT,timeout=1)
            try:
                conn.request("POST","/stop-tray",json.dumps({"tray_pid":os.getpid()}),{"Authorization":"Bearer "+self.token,"Content-Type":"application/json"})
                conn.getresponse().read()
            except (OSError,http.client.HTTPException):
                pass
            finally:
                conn.close()
            try:
                self.tray_icon.close()  # WndProc exits before Python teardown.
            finally:
                try:
                    self.root.destroy()
                except tk.TclError:
                    pass  # Tk may already be destroyed on normal shutdown.


def _hide_owned_console():
    if not getattr(sys,"frozen",False) or os.name!="nt":
        return
    try:
        from win32process import GetWindowThreadProcessId
        hwnd=ctypes.windll.kernel32.GetConsoleWindow()
        if hwnd and GetWindowThreadProcessId(hwnd)[1]==os.getpid():
            win32gui.ShowWindow(hwnd,0)
    except (OSError,AttributeError,win32gui.error,ValueError):
        pass


def _path_missing(path):
    try:
        Path(path).stat()
        return False
    except FileNotFoundError:
        return True
    except OSError:
        return False


def _show_user_error(title, msg):
    if os.name != "nt":
        return False
    try:
        ctypes.windll.user32.MessageBoxW(0, str(msg), str(title), 0x00000030)
        return True
    except (OSError, AttributeError):
        return notify_session_message(title, msg)


def main(directory):
    token_file=Path(directory)/"tray.token"
    try:
        token_file.read_text(encoding="utf-8")
    except FileNotFoundError:
        msg="Chưa thấy tray.token hoặc thiết bị chưa ghép cặp. Hãy chạy 1-CAI-HOAC-CAP-NHAT.cmd (Run as administrator)."
        print("OGK TRAY:",msg,file=sys.stderr,flush=True)
        if getattr(sys,"frozen",False) and os.name=="nt":
            _show_user_error("OGK chưa sẵn sàng",msg)
        return
    except OSError as exc:
        msg="Không đọc được tray.token ("+str(exc)+"). Hãy chạy lại 1-CAI-HOAC-CAP-NHAT.cmd bằng quyền Administrator."
        print("OGK TRAY:",msg,file=sys.stderr,flush=True)
        if getattr(sys,"frozen",False) and os.name=="nt":
            _show_user_error("OGK chưa sẵn sàng",msg)
        return
    # Keep one tray per desktop.
    mutex=win32event.CreateMutex(None,False,"Local\\OGKLabTray3")
    if win32api.GetLastError()==183:
        print("Khay OGK đang chạy",flush=True)
        win32api.CloseHandle(mutex)
        return
    _hide_owned_console()
    app = None
    try:
        app = Tray(directory)
        app.root.mainloop()
    except (FileNotFoundError,PermissionError,OSError) as exc:
        msg="Không khởi động được khay OGK: "+str(exc)
        print("OGK TRAY:",msg,file=sys.stderr,flush=True)
        if getattr(sys,"frozen",False) and os.name=="nt":
            _show_user_error("OGK chưa sẵn sàng",msg)
    finally:
        if app is not None:
            app.close()
        win32api.CloseHandle(mutex)
