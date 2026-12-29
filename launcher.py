import ctypes
import argparse
import hashlib
import hmac
import ipaddress
import json
import multiprocessing
import os
import socket
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk


DISCOVERY_PORT = 18745
DISCOVERY_REQUEST = b"OGK-DISCOVER-V1"
DISCOVERY_MAGIC = "OGK-SERVER-V1"


def hmac_compare_fingerprint(left, right):
    return hmac.compare_digest(left.lower(), right.lower())


def default_data_directory():
    local_app_data = os.environ.get(
        "LOCALAPPDATA", os.path.expanduser("~/AppData/Local")
    )
    return os.path.join(local_app_data, "OGK-Step3")


def _is_usable_lan_ipv4(text):
    try:
        addr = ipaddress.ip_address(str(text).strip())
    except ValueError:
        return False
    return (
        addr.version == 4
        and addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_unspecified
    )


def list_lan_ipv4_candidates():
    primary_ip = ""
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("8.8.8.8", 80))
            cand = probe.getsockname()[0]
            if _is_usable_lan_ipv4(cand):
                primary_ip = cand
        finally:
            probe.close()
    except OSError:
        pass

    entries = []
    seen = set()

    try:
        import psutil
        stats = psutil.net_if_stats()
        for iface, addrs in psutil.net_if_addrs().items():
            st = stats.get(iface)
            is_up = True if st is None else bool(st.isup)
            for snic in addrs:
                if snic.family != socket.AF_INET:
                    continue
                ip_text = str(snic.address or "").strip()
                if not _is_usable_lan_ipv4(ip_text) or ip_text in seen:
                    continue
                bcast = ""
                mask = str(snic.netmask or "").strip()
                if mask:
                    try:
                        net = ipaddress.IPv4Interface(f"{ip_text}/{mask}").network
                        if net.num_addresses > 2:
                            bcast = str(net.broadcast_address)
                    except ValueError:
                        bcast = ""
                seen.add(ip_text)
                entries.append({
                    "ip": ip_text,
                    "iface": iface,
                    "is_up": is_up,
                    "broadcast": bcast,
                    "label": f"{ip_text}  ({iface})",
                })
    except Exception:
        pass

    if primary_ip and primary_ip not in seen:
        seen.add(primary_ip)
        entries.append({
            "ip": primary_ip,
            "iface": "LAN",
            "is_up": True,
            "broadcast": "",
            "label": f"{primary_ip}  (LAN)",
        })

    try:
        for item in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip_text = item[4][0]
            if _is_usable_lan_ipv4(ip_text) and ip_text not in seen:
                seen.add(ip_text)
                entries.append({
                    "ip": ip_text,
                    "iface": "Host",
                    "is_up": True,
                    "broadcast": "",
                    "label": f"{ip_text}  (Host)",
                })
    except OSError:
        pass

    def sort_key(item):
        ip_text = item["ip"]
        is_primary = 0 if ip_text == primary_ip else 1
        up_rank = 0 if item["is_up"] else 1
        virtual_hint = 1 if any(
            k in item["iface"].lower()
            for k in ("vethernet", "wsl", "docker", "loopback", "vmware")
        ) else 0
        return (is_primary, up_rank, virtual_hint, ip_text)

    entries.sort(key=sort_key)
    return entries


def build_discovery_payload(host, port, sha256, hostname=None):
    clean_sha = "".join(c for c in str(sha256).strip().lower() if c not in " :-")
    if not _is_usable_lan_ipv4(host) or int(port) != 8444 or len(clean_sha) != 64:
        raise ValueError("Thông tin phát sóng LAN không hợp lệ")
    if any(c not in "0123456789abcdef" for c in clean_sha):
        raise ValueError("SHA-256 phát sóng LAN không hợp lệ")
    host_label = (hostname or socket.gethostname() or "May-Phu-Huynh").strip()[:48]
    return json.dumps(
        {
            "magic": DISCOVERY_MAGIC,
            "host": str(ipaddress.ip_address(host)),
            "port": 8444,
            "sha256": clean_sha,
            "hostname": host_label,
        },
        ensure_ascii=False,
    ).encode("utf-8")


def parse_discovery_payload(raw_bytes):
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
        return None
    if not isinstance(data, dict) or data.get("magic") != DISCOVERY_MAGIC:
        return None
    host = str(data.get("host", "")).strip()
    if not _is_usable_lan_ipv4(host):
        return None
    try:
        port = int(data.get("port", 0))
    except (TypeError, ValueError):
        return None
    if port != 8444:
        return None
    sha = "".join(c for c in str(data.get("sha256", "")).strip().lower() if c not in " :-")
    if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
        return None
    hostname = str(data.get("hostname", "") or "May-Phu-Huynh").strip()[:48]
    short_sha = f"{sha[:8]}…{sha[-8:]}"
    return {
        "host": str(ipaddress.ip_address(host)),
        "port": port,
        "sha256": sha,
        "hostname": hostname,
        "short_sha": short_sha,
        "label": f"{hostname} • {host}:{port} • SHA-256: {short_sha}",
    }


class LanDiscoveryResponder:
    """UDP responder giúp máy con tự tìm máy chủ phụ huynh trong mạng LAN."""

    def __init__(self):
        self._stop = threading.Event()
        self._thread = None
        self._sock = None
        self.bound_port = 0

    def start(self, host, port, sha256, port_udp=DISCOVERY_PORT, hostname=None):
        self.stop()
        payload = build_discovery_payload(host, port, sha256, hostname=hostname)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        except OSError:
            pass
        sock.bind(("0.0.0.0", int(port_udp)))
        sock.settimeout(0.25)
        self.bound_port = sock.getsockname()[1]
        self._sock = sock
        self._stop.clear()

        def serve():
            while not self._stop.is_set():
                try:
                    data, peer = sock.recvfrom(256)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if data and data.strip() == DISCOVERY_REQUEST:
                    try:
                        sock.sendto(payload, peer)
                    except OSError:
                        pass

        self._thread = threading.Thread(target=serve, daemon=True, name="OGK-LAN-Discovery")
        self._thread.start()
        return self.bound_port

    def stop(self):
        self._stop.set()
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        thread = self._thread
        self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=1.0)
        self.bound_port = 0


def discover_lan_servers(timeout=1.2, port_udp=DISCOVERY_PORT, direct_hosts=()):
    targets = [("127.0.0.1", int(port_udp))]
    seen_targets = {"127.0.0.1"}

    def add_target(addr):
        addr = str(addr or "").strip()
        if addr and addr not in seen_targets:
            seen_targets.add(addr)
            targets.append((addr, int(port_udp)))

    for h in direct_hosts or ():
        if _is_usable_lan_ipv4(h) or h == "127.0.0.1":
            add_target(h)

    for item in list_lan_ipv4_candidates():
        add_target(item["ip"])
        if item.get("broadcast"):
            add_target(item["broadcast"])

    add_target("255.255.255.255")

    found = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        except OSError:
            pass
        sock.settimeout(0.15)
        deadline = time.monotonic() + max(0.25, float(timeout))
        sends_left = 2
        next_send = 0.0
        while time.monotonic() < deadline:
            now_mono = time.monotonic()
            if sends_left > 0 and now_mono >= next_send:
                for target in targets:
                    try:
                        sock.sendto(DISCOVERY_REQUEST, target)
                    except OSError:
                        pass
                sends_left -= 1
                next_send = now_mono + 0.35
            try:
                raw, _ = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            parsed = parse_discovery_payload(raw)
            if parsed is not None:
                key = (parsed["host"], parsed["port"])
                found[key] = parsed
    finally:
        try:
            sock.close()
        except OSError:
            pass

    return list(found.values())


def probe_server_tls_fingerprint(host, port=8444, timeout=3.0):
    if not _is_usable_lan_ipv4(host) or int(port) != 8444:
        raise ValueError("Chỉ hỗ trợ thăm dò máy chủ IPv4 LAN cổng 8444.")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection((str(host), int(port)), timeout=timeout) as raw_sock:
        with context.wrap_socket(raw_sock, server_hostname=str(host)) as tls_sock:
            der_cert = tls_sock.getpeercert(binary_form=True)
    if not der_cert:
        raise ValueError("Máy chủ không trả về chứng chỉ TLS.")
    return hashlib.sha256(der_cert).hexdigest()


def ensure_web_filter_scripts(data_directory):
    target_root = Path(data_directory).expanduser().resolve()
    target_root.mkdir(parents=True, exist_ok=True)
    search_roots = []
    if hasattr(sys, "_MEIPASS"):
        search_roots.append(Path(sys._MEIPASS))
    search_roots.append(Path(__file__).resolve().parent)

    required = ("13-loc-web.cmd", "14-khoi-phuc-dns.cmd", "lab/web-session.ps1")
    written = {}
    for rel in required:
        source_file = None
        for root in search_roots:
            cand = root / Path(rel)
            if cand.is_file():
                source_file = cand
                break
        if source_file is None:
            raise FileNotFoundError(f"Thiếu tệp hỗ trợ lọc web: {rel}")
        dest = target_root / Path(rel)
        dest.parent.mkdir(parents=True, exist_ok=True)
        raw = source_file.read_bytes()
        if not dest.is_file() or dest.read_bytes() != raw:
            dest.write_bytes(raw)
        written[rel] = dest
    return written


def read_paired_identity_summary(data_directory):
    try:
        data_path = Path(data_directory).expanduser().resolve()
    except OSError:
        return {"paired": False}
    id_file = data_path / "identity.bin"
    tls_file = data_path / "tls.pem"
    if not id_file.is_file() or not tls_file.is_file():
        return {"paired": False}
    try:
        from agent.runtime import unprotect
        info = unprotect(id_file.read_bytes())
        return {
            "paired": True,
            "device": str(info.get("device_id", ""))[:8] or "đã ghép",
            "host": str(info.get("server_host", "")),
            "port": int(info.get("server_port", 8444)),
        }
    except Exception:
        return {"paired": True, "device": "đã ghép", "host": "", "port": 8444}


class Palette:
    """Bảng màu đồng bộ với khay hệ thống OGK (agent/tray.py)."""

    BG = "#f6f6fa"
    SURFACE = "#ffffff"
    SUBTLE = "#f1f0f8"
    BORDER = "#dedfea"
    BORDER_FOCUS = "#5144a7"

    BANNER = "#282743"
    BANNER_SUB = "#e8e5fb"
    BANNER_BADGE = "#3a3860"

    PRIMARY = "#5144a7"
    PRIMARY_HOVER = "#423691"
    PRIMARY_SOFT = "#ebe9f9"
    PRIMARY_DARK = "#322972"

    TEAL = "#0f766e"
    TEAL_HOVER = "#0c5f58"
    TEAL_SOFT = "#e6f4f2"
    TEAL_DARK = "#134e4a"

    DANGER = "#b91c1c"
    DANGER_HOVER = "#991b1b"
    DANGER_SOFT = "#fef2f2"
    DANGER_BORDER = "#fecaca"

    NEUTRAL_BTN = "#eeedf5"
    NEUTRAL_BTN_HOVER = "#e2e0ee"

    TEXT = "#26283c"
    TEXT_MUTED = "#575c70"
    TEXT_FAINT = "#7a7f96"

    LOG_BG = "#1b1a2e"
    LOG_HEADER = "#25243b"
    LOG_TEXT = "#e6e4f4"
    LOG_TIME = "#8d89ab"
    LOG_OK = "#6ee7b7"
    LOG_WARN = "#fcd34d"
    LOG_ERR = "#fca5a5"


def enable_dpi_awareness():
    if os.name == "nt":
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except (AttributeError, OSError):
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except (AttributeError, OSError):
                pass


def find_icon_path():
    base_dir = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    candidates = (
        base_dir / "agent" / "data" / "ogk.ico",
        Path(__file__).resolve().parent / "agent" / "data" / "ogk.ico",
    )
    for path in candidates:
        if path.exists():
            return path
    return None


class OGKLauncher:
    def __init__(self, root):
        self.root = root
        self.root.title("OpenGuard Kids — Trình khởi chạy")
        self.root.configure(bg=Palette.BG)

        self.scale = max(1.0, min(1.75, self.root.winfo_fpixels("1i") / 96.0))
        self._apply_window_geometry(860, 700, 760, 610)
        self._load_window_icon()
        self._configure_ttk_styles()

        self.data_directory = tk.StringVar(value=default_data_directory())
        self.header_status = tk.StringVar(value="●  Sẵn sàng")
        self.parent_status = tk.StringVar(value="Chưa khởi động")
        self.child_status = tk.StringVar(value="Chưa kết nối")
        self.uninstall_status = tk.StringVar(value="Chưa thực hiện")
        self.log_visible = True
        self.parent_process = None
        self.lan_candidates = []
        self.parent_ip_choice = tk.StringVar(value="")
        self.parent_ip_combo = None
        self.discovery_responder = LanDiscoveryResponder()
        self.parent_ip = tk.StringVar(value="")
        self.parent_url = tk.StringVar(value="")
        self.parent_sha256 = tk.StringVar(value="")
        self.parent_start_button = None
        self.parent_stop_button = None
        self.parent_dashboard_button = None
        self.discovered_servers = []
        self.discovered_choice = tk.StringVar(value="")
        self.discovered_combo = None
        self.scan_lan_button = None
        self.is_scanning_lan = False
        self.child_pair_info = tk.StringVar(value="Chưa ghép thiết bị trong thư mục dữ liệu này.")
        self.child_host = tk.StringVar(value="")
        self.child_port = tk.StringVar(value="8444")
        self.child_sha256 = tk.StringVar(value="")
        self.child_certificate = tk.StringVar(value="")
        self.child_pair_code = tk.StringVar(value="")
        self.child_stop_event = threading.Event()
        self.child_connect_button = None
        self.child_stop_button = None
        self.child_dns_test_button = None
        self.child_tray_process = None
        self.child_core_thread = None
        self.uninstall_button = None
        self.is_uninstalling = False

        self.pages = {}
        self.current_page = None

        self._build_header()

        # Vùng nội dung chính (chuyển trang mượt trong cùng 1 cửa sổ)
        self.content = tk.Frame(self.root, bg=Palette.BG)
        self.content.pack(fill="both", expand=True, padx=self._px(22), pady=(self._px(16), self._px(10)))

        self._build_home_page()
        self._build_parent_page()
        self._build_child_page()
        self._build_uninstall_page()

        # Khung nhật ký tối màu có thể thu gọn
        self._build_log_drawer()

        self.show_page("home")
        self.append_log("Trình khởi chạy OpenGuard Kids đã sẵn sàng.", "ok")
        self.append_log(f"Thư mục dữ liệu hiện tại: {self.data_directory.get()}", "info")
        self.root.protocol("WM_DELETE_WINDOW", self.on_launcher_close)

    # ------------------------------------------------------------------
    # Tiện ích bố cục & giao diện
    # ------------------------------------------------------------------
    def _px(self, value):
        return int(round(value * self.scale))

    def _apply_window_geometry(self, width, height, min_w, min_h):
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        w = min(self._px(width), max(600, sw - 48))
        h = min(self._px(height), max(480, sh - 64))
        mw = min(self._px(min_w), w)
        mh = min(self._px(min_h), h)
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2)
        self.root.geometry(f"{w}x{h}+{x}+{y}")
        self.root.minsize(mw, mh)
        self.root.resizable(True, True)

    def _load_window_icon(self):
        icon = find_icon_path()
        if icon:
            try:
                self.root.iconbitmap(str(icon))
            except tk.TclError:
                pass

    def _configure_ttk_styles(self):
        style = ttk.Style(self.root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure(
            "OGKLog.Vertical.TScrollbar",
            background="#3c3a5e",
            troughcolor=Palette.LOG_BG,
            bordercolor=Palette.LOG_BG,
            arrowcolor="#bab6d4",
            lightcolor="#3c3a5e",
            darkcolor="#3c3a5e",
            relief="flat",
        )
        style.map(
            "OGKLog.Vertical.TScrollbar",
            background=[("active", "#555280"), ("pressed", "#68649c")],
        )
        style.configure(
            "OGK.TCombobox",
            fieldbackground="#f8f8fc",
            background=Palette.NEUTRAL_BTN,
            foreground=Palette.TEXT,
            bordercolor=Palette.BORDER,
            lightcolor=Palette.BORDER,
            darkcolor=Palette.BORDER,
            arrowcolor=Palette.TEXT,
            padding=4,
        )
        style.map(
            "OGK.TCombobox",
            fieldbackground=[("readonly", "#f8f8fc"), ("disabled", Palette.SUBTLE)],
            foreground=[("readonly", Palette.TEXT), ("disabled", Palette.TEXT_FAINT)],
        )

    def _make_card(self, parent, bg=Palette.SURFACE, border=Palette.BORDER, pad_x=18, pad_y=15):
        outer = tk.Frame(parent, bg=border, padx=1, pady=1)
        inner = tk.Frame(outer, bg=bg, padx=self._px(pad_x), pady=self._px(pad_y))
        inner.pack(fill="both", expand=True)
        return outer, inner

    def _make_button(
        self,
        parent,
        text,
        command,
        bg=Palette.PRIMARY,
        hover_bg=Palette.PRIMARY_HOVER,
        fg="white",
        font_size=10,
        bold=True,
        pad_x=16,
        pad_y=9,
        border_color=None,
    ):
        weight = "bold" if bold else "normal"
        holder = None
        container = parent
        if border_color:
            holder = tk.Frame(parent, bg=border_color, padx=1, pady=1)
            container = holder
        btn = tk.Button(
            container,
            text=text,
            command=command,
            bg=bg,
            fg=fg,
            activebackground=hover_bg,
            activeforeground=fg,
            disabledforeground="#a8abbe",
            font=("Segoe UI", font_size, weight),
            relief="flat",
            bd=0,
            highlightthickness=0,
            cursor="hand2",
            padx=self._px(pad_x),
            pady=self._px(pad_y),
        )
        if holder:
            btn.pack(fill="both", expand=True)

        def on_enter(_):
            if str(btn["state"]) != "disabled":
                btn.configure(bg=hover_bg)

        def on_leave(_):
            if str(btn["state"]) != "disabled":
                btn.configure(bg=bg)

        btn.bind("<Enter>", on_enter)
        btn.bind("<Leave>", on_leave)
        return holder if holder else btn, btn

    def _make_badge(self, parent, text, bg, fg, textvariable=None):
        kwargs = {
            "bg": bg,
            "fg": fg,
            "font": ("Segoe UI", 8, "bold"),
            "padx": self._px(9),
            "pady": self._px(3),
        }
        if textvariable is not None:
            kwargs["textvariable"] = textvariable
        else:
            kwargs["text"] = text
        return tk.Label(parent, **kwargs)

    # ------------------------------------------------------------------
    # Biểu tượng vẽ vector (không phụ thuộc emoji hay file ảnh rời)
    # ------------------------------------------------------------------
    def _draw_shield_logo(self, parent):
        size = self._px(42)
        c = tk.Canvas(
            parent, width=size, height=size, bg=Palette.BANNER, highlightthickness=0, bd=0
        )
        s = size / 42.0
        pts = [21 * s, 3 * s, 36 * s, 9 * s, 35 * s, 23 * s, 21 * s, 39 * s, 7 * s, 23 * s, 6 * s, 9 * s]
        c.create_polygon(pts, fill=Palette.PRIMARY, outline="#8c7ae6", width=1.5)
        c.create_line(
            14 * s, 21 * s, 19 * s, 26 * s, 29 * s, 15 * s,
            fill="white", width=max(2, int(round(2.8 * s))), capstyle="round", joinstyle="round",
        )
        return c

    def _draw_server_icon(self, parent, bg=Palette.PRIMARY_SOFT):
        size = self._px(44)
        c = tk.Canvas(parent, width=size, height=size, bg=bg, highlightthickness=0, bd=0)
        s = size / 44.0
        c.create_rectangle(3 * s, 3 * s, 41 * s, 41 * s, fill=bg, outline="")
        for y in (10, 23):
            c.create_rectangle(
                8 * s, y * s, 36 * s, (y + 9) * s,
                fill=Palette.PRIMARY, outline="",
            )
            c.create_oval(
                12 * s, (y + 3) * s, 16 * s, (y + 7) * s,
                fill="#a5f3fc", outline="",
            )
            c.create_line(
                20 * s, (y + 4.5) * s, 32 * s, (y + 4.5) * s,
                fill="#dcd8f8", width=max(1.5, 1.8 * s), capstyle="round",
            )
        return c

    def _draw_device_icon(self, parent, bg=Palette.TEAL_SOFT):
        size = self._px(44)
        c = tk.Canvas(parent, width=size, height=size, bg=bg, highlightthickness=0, bd=0)
        s = size / 44.0
        c.create_rectangle(9 * s, 10 * s, 35 * s, 27 * s, fill=Palette.TEAL, outline="")
        c.create_rectangle(12 * s, 13 * s, 32 * s, 24 * s, fill="#ccf2ed", outline="")
        c.create_line(
            18 * s, 18.5 * s, 21 * s, 21.5 * s, 27 * s, 15.5 * s,
            fill=Palette.TEAL_DARK, width=max(1.5, 2.0 * s), capstyle="round", joinstyle="round",
        )
        c.create_polygon(
            6 * s, 29 * s, 38 * s, 29 * s, 35 * s, 33 * s, 9 * s, 33 * s,
            fill=Palette.TEAL, outline="",
        )
        return c

    # ------------------------------------------------------------------
    # Thanh tiêu đề (Banner)
    # ------------------------------------------------------------------
    def _build_header(self):
        banner = tk.Frame(
            self.root, bg=Palette.BANNER, padx=self._px(22), pady=self._px(14)
        )
        banner.pack(fill="x")

        left = tk.Frame(banner, bg=Palette.BANNER)
        left.pack(side="left", fill="y")

        logo = self._draw_shield_logo(left)
        logo.pack(side="left", padx=(0, self._px(12)))

        titles = tk.Frame(left, bg=Palette.BANNER)
        titles.pack(side="left")

        tk.Label(
            titles,
            text="OpenGuard Kids",
            bg=Palette.BANNER,
            fg="white",
            font=("Segoe UI", 16, "bold"),
            anchor="w",
        ).pack(anchor="w")
        tk.Label(
            titles,
            text="Trình khởi chạy hợp nhất • Đồng hành cùng gia đình",
            bg=Palette.BANNER,
            fg=Palette.BANNER_SUB,
            font=("Segoe UI", 9),
            anchor="w",
        ).pack(anchor="w")

        status_pill = tk.Label(
            banner,
            textvariable=self.header_status,
            bg=Palette.BANNER_BADGE,
            fg="#a7f3d0",
            font=("Segoe UI", 9, "bold"),
            padx=self._px(12),
            pady=self._px(5),
        )
        status_pill.pack(side="right", anchor="center")

        # Đường nhấn mỏng phía dưới banner
        tk.Frame(self.root, bg=Palette.PRIMARY, height=self._px(3)).pack(fill="x")

    # ------------------------------------------------------------------
    # Trang chủ (Chọn vai trò + Thư mục dữ liệu + Gỡ cài đặt)
    # ------------------------------------------------------------------
    def _build_home_page(self):
        page = tk.Frame(self.content, bg=Palette.BG)
        self.pages["home"] = page

        # Tiêu đề gợi ý ngắn gọn
        intro = tk.Frame(page, bg=Palette.BG)
        intro.pack(fill="x", pady=(0, self._px(12)))
        tk.Label(
            intro,
            text="Chọn vai trò cho máy tính này",
            bg=Palette.BG,
            fg=Palette.TEXT,
            font=("Segoe UI", 13, "bold"),
            anchor="w",
        ).pack(anchor="w")
        tk.Label(
            intro,
            text="Chỉ cần một tệp thực thi duy nhất — không yêu cầu cài Python hay chạy lệnh CMD.",
            bg=Palette.BG,
            fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 9),
            anchor="w",
        ).pack(anchor="w", pady=(self._px(2), 0))

        # 2 thẻ vai trò song song 50/50
        role_row = tk.Frame(page, bg=Palette.BG)
        role_row.pack(fill="x", pady=(0, self._px(14)))
        role_row.grid_columnconfigure(0, weight=1, uniform="role")
        role_row.grid_columnconfigure(1, weight=1, uniform="role")

        # Thẻ Phụ huynh
        p_outer, p_card = self._make_card(role_row, pad_x=20, pad_y=18)
        p_outer.grid(row=0, column=0, sticky="nsew", padx=(0, self._px(8)))

        p_top = tk.Frame(p_card, bg=Palette.SURFACE)
        p_top.pack(fill="x")
        self._draw_server_icon(p_top).pack(side="left")
        self._make_badge(
            p_top, "MÁY CHỦ • CỔNG 8444", Palette.PRIMARY_SOFT, Palette.PRIMARY_DARK
        ).pack(side="right", anchor="n")

        tk.Label(
            p_card,
            text="Tôi là Phụ huynh",
            bg=Palette.SURFACE,
            fg=Palette.PRIMARY_DARK,
            font=("Segoe UI", 14, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(self._px(12), self._px(4)))

        p_desc = tk.Label(
            p_card,
            text="Mở máy chủ LAN ngay trên máy này, lấy địa chỉ IP, mã SHA-256 và mở bảng điều khiển quản lý.",
            bg=Palette.SURFACE,
            fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 9),
            justify="left",
            anchor="w",
            wraplength=self._px(300),
        )
        p_desc.pack(fill="x", pady=(0, self._px(16)))
        p_card.bind(
            "<Configure>",
            lambda e: p_desc.configure(wraplength=max(180, e.width - self._px(10))),
        )

        p_btn_wrap, _ = self._make_button(
            p_card,
            text="Mở máy chủ LAN  →",
            command=lambda: self.show_page("parent"),
            bg=Palette.PRIMARY,
            hover_bg=Palette.PRIMARY_HOVER,
            pad_y=10,
        )
        p_btn_wrap.pack(fill="x", side="bottom")

        # Thẻ Con em
        c_outer, c_card = self._make_card(role_row, pad_x=20, pad_y=18)
        c_outer.grid(row=0, column=1, sticky="nsew", padx=(self._px(8), 0))

        c_top = tk.Frame(c_card, bg=Palette.SURFACE)
        c_top.pack(fill="x")
        self._draw_device_icon(c_top).pack(side="left")
        self._make_badge(
            c_top, "THIẾT BỊ CON • GHÉP ĐÔI", Palette.TEAL_SOFT, Palette.TEAL_DARK
        ).pack(side="right", anchor="n")

        tk.Label(
            c_card,
            text="Tôi là Con em",
            bg=Palette.SURFACE,
            fg=Palette.TEAL_DARK,
            font=("Segoe UI", 14, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(self._px(12), self._px(4)))

        c_desc = tk.Label(
            c_card,
            text="Nhập địa chỉ IP máy chủ và mã ghép 8 ký tự từ phụ huynh để kết nối và hiển thị biểu tượng khay.",
            bg=Palette.SURFACE,
            fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 9),
            justify="left",
            anchor="w",
            wraplength=self._px(300),
        )
        c_desc.pack(fill="x", pady=(0, self._px(16)))
        c_card.bind(
            "<Configure>",
            lambda e: c_desc.configure(wraplength=max(180, e.width - self._px(10))),
        )

        c_btn_wrap, _ = self._make_button(
            c_card,
            text="Kết nối thiết bị  →",
            command=lambda: self.show_page("child"),
            bg=Palette.TEAL,
            hover_bg=Palette.TEAL_HOVER,
            pad_y=10,
        )
        c_btn_wrap.pack(fill="x", side="bottom")

        # Thẻ Thư mục lưu dữ liệu
        f_outer, f_card = self._make_card(page, pad_x=18, pad_y=12)
        f_outer.pack(fill="x", pady=(0, self._px(12)))

        f_head = tk.Frame(f_card, bg=Palette.SURFACE)
        f_head.pack(fill="x", pady=(0, self._px(6)))
        tk.Label(
            f_head,
            text="Thư mục lưu dữ liệu cục bộ",
            bg=Palette.SURFACE,
            fg=Palette.TEXT,
            font=("Segoe UI", 10, "bold"),
        ).pack(side="left")
        tk.Label(
            f_head,
            text="Mọi tệp cơ sở dữ liệu, chứng chỉ và token đều nằm gọn tại đây",
            bg=Palette.SURFACE,
            fg=Palette.TEXT_FAINT,
            font=("Segoe UI", 8),
        ).pack(side="right")

        f_row = tk.Frame(f_card, bg=Palette.SURFACE)
        f_row.pack(fill="x")

        entry_border = tk.Frame(f_row, bg=Palette.BORDER, padx=1, pady=1)
        entry_border.pack(side="left", fill="x", expand=True, padx=(0, self._px(8)))
        entry_pad = tk.Frame(entry_border, bg=Palette.SUBTLE, padx=self._px(10), pady=self._px(6))
        entry_pad.pack(fill="both", expand=True)

        folder_entry = tk.Entry(
            entry_pad,
            textvariable=self.data_directory,
            bg=Palette.SUBTLE,
            fg=Palette.TEXT,
            insertbackground=Palette.PRIMARY,
            font=("Segoe UI", 10),
            relief="flat",
            bd=0,
            highlightthickness=0,
        )
        folder_entry.pack(fill="x")
        folder_entry.bind("<FocusIn>", lambda _: entry_border.configure(bg=Palette.BORDER_FOCUS))
        folder_entry.bind("<FocusOut>", lambda _: entry_border.configure(bg=Palette.BORDER))

        open_btn, _ = self._make_button(
            f_row,
            text="Mở",
            command=self.open_data_directory,
            bg=Palette.NEUTRAL_BTN,
            hover_bg=Palette.NEUTRAL_BTN_HOVER,
            fg=Palette.TEXT,
            font_size=9,
            bold=False,
            pad_x=12,
            pad_y=7,
        )
        open_btn.pack(side="right")

        choose_btn, _ = self._make_button(
            f_row,
            text="Chọn thư mục…",
            command=self.choose_data_directory,
            bg=Palette.PRIMARY_SOFT,
            hover_bg="#dfdcf5",
            fg=Palette.PRIMARY_DARK,
            font_size=9,
            bold=True,
            pad_x=14,
            pad_y=7,
        )
        choose_btn.pack(side="right", padx=(0, self._px(6)))

        # Thanh gỡ cài đặt tinh gọn (không tranh sự chú ý với 2 vai trò chính)
        u_outer, u_card = self._make_card(
            page,
            bg=Palette.DANGER_SOFT,
            border=Palette.DANGER_BORDER,
            pad_x=18,
            pad_y=10,
        )
        u_outer.pack(fill="x")

        u_left = tk.Frame(u_card, bg=Palette.DANGER_SOFT)
        u_left.pack(side="left", fill="x", expand=True)
        tk.Label(
            u_left,
            text="Gỡ cài đặt / Xóa dữ liệu cục bộ",
            bg=Palette.DANGER_SOFT,
            fg=Palette.DANGER,
            font=("Segoe UI", 10, "bold"),
            anchor="w",
        ).pack(anchor="w")
        tk.Label(
            u_left,
            text="Dừng dịch vụ và dọn sạch thư mục dữ liệu đã chọn, chỉ giữ lại tệp .exe ban đầu.",
            bg=Palette.DANGER_SOFT,
            fg="#7f1d1d",
            font=("Segoe UI", 8),
            anchor="w",
        ).pack(anchor="w")

        u_btn, _ = self._make_button(
            u_card,
            text="Gỡ cài đặt…",
            command=lambda: self.show_page("uninstall"),
            bg=Palette.SURFACE,
            hover_bg="#fee2e2",
            fg=Palette.DANGER,
            font_size=9,
            pad_x=14,
            pad_y=6,
            border_color=Palette.DANGER_BORDER,
        )
        u_btn.pack(side="right", padx=(self._px(12), 0))

    # ------------------------------------------------------------------
    # Khung dùng chung cho các trang chức năng con (dễ nối Bước 2, 3, 4)
    # ------------------------------------------------------------------
    def _build_subpage_shell(self, page_key, badge_text, badge_bg, badge_fg, title, subtitle):
        page = tk.Frame(self.content, bg=Palette.BG)
        self.pages[page_key] = page

        top_bar = tk.Frame(page, bg=Palette.BG)
        top_bar.pack(fill="x", pady=(0, self._px(12)))

        back_btn, _ = self._make_button(
            top_bar,
            text="← Quay lại",
            command=lambda: self.show_page("home"),
            bg=Palette.NEUTRAL_BTN,
            hover_bg=Palette.NEUTRAL_BTN_HOVER,
            fg=Palette.TEXT,
            font_size=9,
            bold=True,
            pad_x=12,
            pad_y=6,
        )
        back_btn.pack(side="left", padx=(0, self._px(12)))

        self._make_badge(top_bar, badge_text, badge_bg, badge_fg).pack(side="left")

        outer, card = self._make_card(page, pad_x=22, pad_y=18)
        outer.pack(fill="both", expand=True)

        tk.Label(
            card,
            text=title,
            bg=Palette.SURFACE,
            fg=Palette.TEXT,
            font=("Segoe UI", 14, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            card,
            text=subtitle,
            bg=Palette.SURFACE,
            fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 9),
            anchor="w",
        ).pack(fill="x", pady=(self._px(2), self._px(12)))

        # Hiển thị thư mục dữ liệu đang chọn
        path_strip = tk.Frame(
            card, bg=Palette.SUBTLE, padx=self._px(12), pady=self._px(8)
        )
        path_strip.pack(fill="x", pady=(0, self._px(14)))
        tk.Label(
            path_strip,
            text="Thư mục dữ liệu:",
            bg=Palette.SUBTLE,
            fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left", padx=(0, self._px(6)))
        tk.Label(
            path_strip,
            textvariable=self.data_directory,
            bg=Palette.SUBTLE,
            fg=Palette.TEXT,
            font=("Consolas", 9),
            anchor="w",
        ).pack(side="left", fill="x", expand=True)

        body_slot = tk.Frame(card, bg=Palette.SURFACE)
        body_slot.pack(fill="both", expand=True)

        footer = tk.Frame(card, bg=Palette.SURFACE)
        footer.pack(fill="x", pady=(self._px(14), 0))

        return body_slot, footer

    def _build_parent_page(self):
        body, footer = self._build_subpage_shell(
            "parent",
            "PHỤ HUYNH • MÁY CHỦ LAN",
            Palette.PRIMARY_SOFT,
            Palette.PRIMARY_DARK,
            "Mở máy chủ OpenGuard Kids",
            "Khởi chạy máy chủ HTTPS/LAN cổng 8444 để tạo hồ sơ trẻ và cấp mã ghép 8 ký tự.",
        )
        self.parent_body = body

        status_row = tk.Frame(body, bg=Palette.SURFACE)
        status_row.pack(fill="x", pady=(0, self._px(8)))
        tk.Label(
            status_row, text="Trạng thái:", bg=Palette.SURFACE, fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left", padx=(0, self._px(8)))
        self._make_badge(
            status_row, "", Palette.PRIMARY_SOFT, Palette.PRIMARY_DARK,
            textvariable=self.parent_status,
        ).pack(side="left")

        endpoint_card, endpoint_inner = self._make_card(
            body, bg=Palette.SURFACE, border=Palette.BORDER, pad_x=12, pad_y=10
        )
        endpoint_card.pack(fill="x", pady=(0, self._px(10)))

        nic_row = tk.Frame(endpoint_inner, bg=Palette.SURFACE)
        nic_row.pack(fill="x", pady=(0, self._px(7)))
        tk.Label(
            nic_row, text="Card mạng LAN:", bg=Palette.SURFACE, fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 9, "bold"), width=16, anchor="w",
        ).pack(side="left")
        self.parent_ip_combo = ttk.Combobox(
            nic_row,
            textvariable=self.parent_ip_choice,
            state="readonly",
            style="OGK.TCombobox",
            font=("Segoe UI", 9),
        )
        self.parent_ip_combo.pack(side="left", fill="x", expand=True)
        refresh_ip_wrap, _ = self._make_button(
            nic_row, "Làm mới IP", self.refresh_parent_lan_ips,
            bg=Palette.NEUTRAL_BTN, hover_bg=Palette.NEUTRAL_BTN_HOVER,
            fg=Palette.TEXT, font_size=8, pad_x=8, pad_y=4,
            border_color=Palette.BORDER,
        )
        refresh_ip_wrap.pack(side="right", padx=(self._px(8), 0))

        url_row = tk.Frame(endpoint_inner, bg=Palette.SURFACE)
        url_row.pack(fill="x", pady=(0, self._px(7)))
        tk.Label(
            url_row, text="URL Dashboard:", bg=Palette.SURFACE, fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 9, "bold"), width=16, anchor="w",
        ).pack(side="left")
        tk.Entry(
            url_row, textvariable=self.parent_url, state="readonly", readonlybackground="#f8f8fc",
            relief="flat", fg=Palette.TEXT, font=("Segoe UI", 9),
        ).pack(side="left", fill="x", expand=True)

        ip_row = tk.Frame(endpoint_inner, bg=Palette.SURFACE)
        ip_row.pack(fill="x", pady=(0, self._px(7)))
        tk.Label(
            ip_row, text="Địa chỉ IPv4 LAN:", bg=Palette.SURFACE, fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 9, "bold"), width=16, anchor="w",
        ).pack(side="left")
        tk.Entry(
            ip_row, textvariable=self.parent_ip, state="readonly", readonlybackground="#f8f8fc",
            relief="flat", fg=Palette.TEXT, font=("Segoe UI", 9),
        ).pack(side="left", fill="x", expand=True)
        copy_ip_wrapper, _ = self._make_button(
            ip_row, "Copy IP", lambda: self.copy_to_clipboard(self.parent_ip.get(), "địa chỉ IPv4"),
            bg=Palette.NEUTRAL_BTN, hover_bg=Palette.NEUTRAL_BTN_HOVER,
            fg=Palette.TEXT, font_size=8, pad_x=8, pad_y=4,
            border_color=Palette.BORDER,
        )
        copy_ip_wrapper.pack(side="right", padx=(self._px(8), 0))

        sha_row = tk.Frame(endpoint_inner, bg=Palette.SURFACE)
        sha_row.pack(fill="x")
        tk.Label(
            sha_row, text="SHA-256:", bg=Palette.SURFACE, fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 9, "bold"), width=16, anchor="w",
        ).pack(side="left")
        tk.Entry(
            sha_row, textvariable=self.parent_sha256, state="readonly", readonlybackground="#f8f8fc",
            relief="flat", fg=Palette.TEXT, font=("Segoe UI", 8),
        ).pack(side="left", fill="x", expand=True)
        copy_sha_wrapper, _ = self._make_button(
            sha_row, "Copy SHA-256",
            lambda: self.copy_to_clipboard(self.parent_sha256.get(), "SHA-256"),
            bg=Palette.NEUTRAL_BTN, hover_bg=Palette.NEUTRAL_BTN_HOVER,
            fg=Palette.TEXT, font_size=8, pad_x=8, pad_y=4,
            border_color=Palette.BORDER,
        )
        copy_sha_wrapper.pack(side="right", padx=(self._px(8), 0))

        tools_card, tools_inner = self._make_card(
            body, bg=Palette.SUBTLE, border=Palette.BORDER, pad_x=12, pad_y=9
        )
        tools_card.pack(fill="x")
        tools_top = tk.Frame(tools_inner, bg=Palette.SUBTLE)
        tools_top.pack(fill="x")
        tk.Label(
            tools_top,
            text="Công cụ dữ liệu & kiểm thử nhanh:",
            bg=Palette.SUBTLE,
            fg=Palette.TEXT,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left")
        seed_btn_wrap, _ = self._make_button(
            tools_top,
            "Nạp dữ liệu mẫu (7 ngày)…",
            self.open_seed_dialog,
            bg=Palette.PRIMARY_SOFT,
            hover_bg="#dfdcf5",
            fg=Palette.PRIMARY_DARK,
            font_size=8,
            pad_x=10,
            pad_y=5,
            border_color=Palette.BORDER,
        )
        seed_btn_wrap.pack(side="left", padx=(self._px(10), 0))
        reset_pw_wrap, _ = self._make_button(
            tools_top,
            "Đặt lại mật khẩu PH…",
            self.open_reset_password_dialog,
            bg=Palette.SURFACE,
            hover_bg=Palette.NEUTRAL_BTN_HOVER,
            fg=Palette.TEXT,
            font_size=8,
            pad_x=10,
            pad_y=5,
            border_color=Palette.BORDER,
        )
        reset_pw_wrap.pack(side="left", padx=(self._px(6), 0))

        self.refresh_parent_lan_ips(quiet=True)

        start_wrapper, self.parent_start_button = self._make_button(
            footer,
            text="Bắt đầu máy chủ",
            command=self.start_parent_server,
            bg=Palette.PRIMARY,
            hover_bg=Palette.PRIMARY_HOVER,
            pad_x=18,
            pad_y=9,
        )
        start_wrapper.pack(side="left")

        dashboard_wrapper, self.parent_dashboard_button = self._make_button(
            footer,
            text="Mở Dashboard",
            command=self.open_parent_dashboard,
            bg=Palette.TEAL,
            hover_bg=Palette.TEAL_HOVER,
            pad_x=14,
            pad_y=9,
        )
        dashboard_wrapper.pack(side="left", padx=(self._px(8), 0))
        self.parent_dashboard_button.configure(state="disabled")

        stop_wrapper, self.parent_stop_button = self._make_button(
            footer,
            text="Dừng máy chủ",
            command=self.stop_parent_server,
            bg=Palette.DANGER,
            hover_bg=Palette.DANGER_HOVER,
            pad_x=14,
            pad_y=9,
        )
        stop_wrapper.pack(side="right")
        self.parent_stop_button.configure(state="disabled")

    def _build_child_page(self):
        body, footer = self._build_subpage_shell(
            "child",
            "CON EM • KẾT NỐI THIẾT BỊ",
            Palette.TEAL_SOFT,
            Palette.TEAL_DARK,
            "Kết nối thiết bị của con em",
            "Tự nhận diện máy chủ phụ huynh trong LAN, đối chiếu SHA-256 và bật khay minh bạch.",
        )
        self.child_body = body

        status_row = tk.Frame(body, bg=Palette.SURFACE)
        status_row.pack(fill="x", pady=(0, self._px(6)))
        tk.Label(
            status_row, text="Trạng thái:", bg=Palette.SURFACE, fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left", padx=(0, self._px(8)))
        self._make_badge(
            status_row, "", Palette.TEAL_SOFT, Palette.TEAL_DARK,
            textvariable=self.child_status,
        ).pack(side="left")
        tk.Label(
            status_row,
            textvariable=self.child_pair_info,
            bg=Palette.SURFACE,
            fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 8),
            anchor="e",
        ).pack(side="right")

        scan_strip = tk.Frame(body, bg=Palette.TEAL_SOFT, padx=self._px(10), pady=self._px(6))
        scan_strip.pack(fill="x", pady=(0, self._px(8)))
        tk.Label(
            scan_strip,
            text="Tự tìm máy chủ LAN:",
            bg=Palette.TEAL_SOFT,
            fg=Palette.TEAL_DARK,
            font=("Segoe UI", 9, "bold"),
            width=19,
            anchor="w",
        ).pack(side="left")
        self.discovered_combo = ttk.Combobox(
            scan_strip,
            textvariable=self.discovered_choice,
            state="readonly",
            style="OGK.TCombobox",
            font=("Segoe UI", 9),
        )
        self.discovered_combo.pack(side="left", fill="x", expand=True)
        self.discovered_combo.bind("<<ComboboxSelected>>", self.on_discovered_server_selected)
        scan_btn_wrap, self.scan_lan_button = self._make_button(
            scan_strip,
            "Quét LAN",
            lambda: self.scan_lan_servers(auto=False),
            bg=Palette.TEAL,
            hover_bg=Palette.TEAL_HOVER,
            fg="white",
            font_size=8,
            pad_x=10,
            pad_y=4,
        )
        scan_btn_wrap.pack(side="right", padx=(self._px(8), 0))

        form = tk.Frame(body, bg=Palette.SURFACE)
        form.pack(fill="x")

        def add_field(label_text, variable, width=220, show=None):
            row = tk.Frame(form, bg=Palette.SURFACE)
            row.pack(fill="x", pady=(0, self._px(6)))
            tk.Label(
                row,
                text=label_text,
                bg=Palette.SURFACE,
                fg=Palette.TEXT_MUTED,
                font=("Segoe UI", 9, "bold"),
                width=22,
                anchor="w",
            ).pack(side="left")
            entry = tk.Entry(
                row,
                textvariable=variable,
                bg="#f8f8fc",
                fg=Palette.TEXT,
                relief="flat",
                font=("Segoe UI", 9),
                width=width,
                show=show,
            )
            entry.pack(side="left", fill="x", expand=True)
            return entry

        host_port_row = tk.Frame(form, bg=Palette.SURFACE)
        host_port_row.pack(fill="x", pady=(0, self._px(6)))
        tk.Label(
            host_port_row,
            text="Địa chỉ IP máy chủ",
            bg=Palette.SURFACE,
            fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 9, "bold"),
            width=22,
            anchor="w",
        ).pack(side="left")
        tk.Entry(
            host_port_row,
            textvariable=self.child_host,
            bg="#f8f8fc",
            fg=Palette.TEXT,
            relief="flat",
            font=("Segoe UI", 9),
        ).pack(side="left", fill="x", expand=True)
        tk.Label(
            host_port_row,
            text="Cổng:",
            bg=Palette.SURFACE,
            fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left", padx=(self._px(10), self._px(6)))
        tk.Entry(
            host_port_row,
            textvariable=self.child_port,
            bg="#f8f8fc",
            fg=Palette.TEXT,
            relief="flat",
            font=("Segoe UI", 9),
            width=8,
        ).pack(side="left")

        sha_row = tk.Frame(form, bg=Palette.SURFACE)
        sha_row.pack(fill="x", pady=(0, self._px(6)))
        tk.Label(
            sha_row,
            text="Mã SHA-256 máy chủ",
            bg=Palette.SURFACE,
            fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 9, "bold"),
            width=22,
            anchor="w",
        ).pack(side="left")
        tk.Entry(
            sha_row,
            textvariable=self.child_sha256,
            bg="#f8f8fc",
            fg=Palette.TEXT,
            relief="flat",
            font=("Segoe UI", 8),
        ).pack(side="left", fill="x", expand=True)

        cert_row = tk.Frame(form, bg=Palette.SURFACE)
        cert_row.pack(fill="x", pady=(0, self._px(6)))
        tk.Label(
            cert_row,
            text="Chứng chỉ may-chu.pem",
            bg=Palette.SURFACE,
            fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 9, "bold"),
            width=22,
            anchor="w",
        ).pack(side="left")
        tk.Entry(
            cert_row,
            textvariable=self.child_certificate,
            bg="#f8f8fc",
            fg=Palette.TEXT,
            relief="flat",
            font=("Segoe UI", 9),
            state="readonly",
        ).pack(side="left", fill="x", expand=True)
        choose_cert_wrapper, _ = self._make_button(
            cert_row,
            "Chọn...",
            self.choose_child_certificate,
            bg=Palette.NEUTRAL_BTN,
            hover_bg=Palette.NEUTRAL_BTN_HOVER,
            fg=Palette.TEXT,
            font_size=8,
            pad_x=8,
            pad_y=4,
            border_color=Palette.BORDER,
        )
        choose_cert_wrapper.pack(side="right", padx=(self._px(8), 0))

        add_field("Mã ghép 8 ký tự", self.child_pair_code)

        child_tools = tk.Frame(body, bg=Palette.SUBTLE, padx=self._px(10), pady=self._px(6))
        child_tools.pack(fill="x", pady=(self._px(2), 0))
        tk.Label(
            child_tools,
            text="Kiểm thử lọc mạng:",
            bg=Palette.SUBTLE,
            fg=Palette.TEXT,
            font=("Segoe UI", 8, "bold"),
        ).pack(side="left")
        web_on_wrap, _ = self._make_button(
            child_tools,
            "Bật lọc web (DNS 53)",
            self.launch_child_web_filter,
            bg=Palette.PRIMARY_SOFT,
            hover_bg="#dfdcf5",
            fg=Palette.PRIMARY_DARK,
            font_size=8,
            pad_x=9,
            pad_y=4,
            border_color=Palette.BORDER,
        )
        web_on_wrap.pack(side="left", padx=(self._px(8), 0))
        web_off_wrap, _ = self._make_button(
            child_tools,
            "Khôi phục DNS",
            self.restore_child_dns,
            bg=Palette.SURFACE,
            hover_bg=Palette.NEUTRAL_BTN_HOVER,
            fg=Palette.TEXT,
            font_size=8,
            pad_x=9,
            pad_y=4,
            border_color=Palette.BORDER,
        )
        web_off_wrap.pack(side="left", padx=(self._px(6), 0))
        dns70_wrap, self.child_dns_test_button = self._make_button(
            child_tools,
            "Test 70 tên miền",
            self.run_child_dns_test,
            bg=Palette.SURFACE,
            hover_bg=Palette.NEUTRAL_BTN_HOVER,
            fg=Palette.TEAL_DARK,
            font_size=8,
            pad_x=9,
            pad_y=4,
            border_color=Palette.BORDER,
        )
        dns70_wrap.pack(side="right")

        connect_wrapper, self.child_connect_button = self._make_button(
            footer,
            text="Kết nối & Bật bảo vệ",
            command=self.start_child_agent,
            bg=Palette.TEAL,
            hover_bg=Palette.TEAL_HOVER,
            pad_x=18,
            pad_y=9,
        )
        connect_wrapper.pack(side="left")

        stop_child_wrap, self.child_stop_button = self._make_button(
            footer,
            text="Dừng bảo vệ",
            command=self.stop_child_agent,
            bg=Palette.DANGER,
            hover_bg=Palette.DANGER_HOVER,
            pad_x=14,
            pad_y=9,
        )
        stop_child_wrap.pack(side="left", padx=(self._px(8), 0))
        self.child_stop_button.configure(state="disabled")

    def _build_uninstall_page(self):
        body, footer = self._build_subpage_shell(
            "uninstall",
            "QUẢN TRỊ • GỠ CÀI ĐẶT",
            Palette.DANGER_SOFT,
            Palette.DANGER,
            "Gỡ cài đặt / Xóa dữ liệu cục bộ",
            "Dừng các tiến trình do trình khởi chạy mở và xóa toàn bộ dữ liệu trong thư mục đã chọn.",
        )
        self.uninstall_body = body

        status_row = tk.Frame(body, bg=Palette.SURFACE)
        status_row.pack(fill="x", pady=(0, self._px(10)))
        tk.Label(
            status_row, text="Trạng thái:", bg=Palette.SURFACE, fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left", padx=(0, self._px(8)))
        self._make_badge(
            status_row, "", Palette.DANGER_SOFT, Palette.DANGER,
            textvariable=self.uninstall_status,
        ).pack(side="left")

        warn_box = tk.Frame(
            body, bg=Palette.DANGER_SOFT, padx=self._px(14), pady=self._px(10),
            highlightbackground=Palette.DANGER_BORDER, highlightthickness=1,
        )
        warn_box.pack(fill="x")
        tk.Label(
            warn_box,
            text="Lưu ý: Sau khi hoàn tất bước này, toàn bộ cơ sở dữ liệu, chứng chỉ TLS và token trong thư mục dữ liệu sẽ bị xóa. Tệp .exe ban đầu vẫn được giữ nguyên.",
            bg=Palette.DANGER_SOFT,
            fg="#7f1d1d",
            font=("Segoe UI", 9),
            justify="left",
            anchor="w",
            wraplength=self._px(620),
        ).pack(fill="x")

        remove_wrapper, self.uninstall_button = self._make_button(
            footer,
            text="Xác nhận gỡ cài đặt",
            command=self.run_uninstall,
            bg=Palette.DANGER,
            hover_bg=Palette.DANGER_HOVER,
            pad_x=20,
            pad_y=9,
        )
        remove_wrapper.pack(side="left")

    # ------------------------------------------------------------------
    # Khu vực Nhật ký (Log Console tối màu, có thể thu gọn)
    # ------------------------------------------------------------------
    def _build_log_drawer(self):
        self.log_container = tk.Frame(self.root, bg=Palette.LOG_HEADER)
        self.log_container.pack(fill="x", side="bottom")

        header = tk.Frame(
            self.log_container,
            bg=Palette.LOG_HEADER,
            padx=self._px(16),
            pady=self._px(6),
        )
        header.pack(fill="x")

        tk.Label(
            header,
            text="●  NHẬT KÝ HOẠT ĐỘNG",
            bg=Palette.LOG_HEADER,
            fg="#c9c5e6",
            font=("Segoe UI", 8, "bold"),
        ).pack(side="left")

        _, self.toggle_log_btn = self._make_button(
            header,
            text="Thu gọn",
            command=self.toggle_log,
            bg=Palette.LOG_HEADER,
            hover_bg="#353354",
            fg="#c9c5e6",
            font_size=8,
            bold=False,
            pad_x=8,
            pad_y=2,
        )
        self.toggle_log_btn.pack(side="right")

        clear_btn, _ = self._make_button(
            header,
            text="Xóa log",
            command=self.clear_log,
            bg=Palette.LOG_HEADER,
            hover_bg="#353354",
            fg="#a6a2c4",
            font_size=8,
            bold=False,
            pad_x=8,
            pad_y=2,
        )
        clear_btn.pack(side="right", padx=(0, self._px(4)))

        self.log_body = tk.Frame(self.log_container, bg=Palette.LOG_BG)
        self.log_body.pack(fill="x")

        self.log_text = tk.Text(
            self.log_body,
            height=5,
            wrap="word",
            state="disabled",
            bg=Palette.LOG_BG,
            fg=Palette.LOG_TEXT,
            insertbackground=Palette.LOG_TEXT,
            selectbackground=Palette.PRIMARY,
            font=("Consolas", 9),
            relief="flat",
            bd=0,
            padx=self._px(14),
            pady=self._px(8),
        )
        self.log_text.pack(side="left", fill="both", expand=True)

        scroll = ttk.Scrollbar(
            self.log_body,
            orient="vertical",
            command=self.log_text.yview,
            style="OGKLog.Vertical.TScrollbar",
        )
        scroll.pack(side="right", fill="y", padx=(0, self._px(2)), pady=self._px(4))
        self.log_text.configure(yscrollcommand=scroll.set)

        self.log_text.tag_config("time", foreground=Palette.LOG_TIME)
        self.log_text.tag_config("info", foreground=Palette.LOG_TEXT)
        self.log_text.tag_config("ok", foreground=Palette.LOG_OK)
        self.log_text.tag_config("warn", foreground=Palette.LOG_WARN)
        self.log_text.tag_config("error", foreground=Palette.LOG_ERR)

    # ------------------------------------------------------------------
    # Điều hướng & hàm hỗ trợ
    # ------------------------------------------------------------------
    def show_page(self, page_key):
        if self.current_page and self.current_page in self.pages:
            self.pages[self.current_page].pack_forget()
        self.pages[page_key].pack(fill="both", expand=True)
        self.current_page = page_key
        if page_key == "parent":
            if not self.lan_candidates:
                self.refresh_parent_lan_ips(quiet=True)
        elif page_key == "child":
            paired = self.refresh_child_pairing_state()
            if not paired and not self.child_host.get().strip() and not self.is_scanning_lan:
                self.root.after(120, lambda: self.scan_lan_servers(auto=True))

    def toggle_log(self):
        if self.log_visible:
            self.log_body.pack_forget()
            self.toggle_log_btn.configure(text="Mở rộng")
            self.log_visible = False
        else:
            self.log_body.pack(fill="x")
            self.toggle_log_btn.configure(text="Thu gọn")
            self.log_visible = True

    def clear_log(self):
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    def append_log(self, message, level="info"):
        timestamp = datetime.now().strftime("%H:%M:%S")
        tag = level if level in ("info", "ok", "warn", "error") else "info"
        self.log_text.configure(state="normal")
        self.log_text.insert("end", f"[{timestamp}] ", "time")
        self.log_text.insert("end", f"{message}\n", tag)
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def choose_data_directory(self):
        initial = self.data_directory.get().strip() or os.path.expanduser("~")
        if not os.path.isdir(initial):
            initial = os.path.dirname(initial) or os.path.expanduser("~")
        selected = filedialog.askdirectory(
            parent=self.root,
            initialdir=initial,
            title="Chọn thư mục lưu dữ liệu OpenGuard Kids",
        )
        if selected:
            self.data_directory.set(os.path.normpath(selected))
            self.append_log(f"Đã chọn thư mục dữ liệu: {self.data_directory.get()}", "ok")
            self.refresh_child_pairing_state()

    def open_data_directory(self):
        target = self.data_directory.get().strip()
        if not target:
            messagebox.showwarning("Thiếu thư mục", "Vui lòng chọn thư mục lưu dữ liệu.")
            return
        if not os.path.isdir(target):
            self.append_log(f"Thư mục chưa tồn tại (sẽ tự tạo khi chạy): {target}", "warn")
            return
        if os.name == "nt":
            try:
                os.startfile(target)
            except OSError as exc:
                self.append_log(f"Không mở được thư mục: {exc}", "error")
        else:
            self.append_log(f"Đường dẫn thư mục: {target}", "info")

    # ------------------------------------------------------------------
    # Các hàm thao tác chính của trình khởi chạy
    # ------------------------------------------------------------------
    def _require_data_directory(self):
        data_directory = self.data_directory.get().strip()
        if not data_directory:
            messagebox.showwarning(
                "Thiếu thư mục",
                "Vui lòng chọn thư mục lưu dữ liệu trước khi tiếp tục.",
            )
            return None
        return data_directory

    def copy_to_clipboard(self, value, label):
        if not value:
            messagebox.showinfo("Chưa có dữ liệu", f"Chưa có {label} để sao chép.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.append_log(f"Đã sao chép {label} vào clipboard.", "ok")

    def on_launcher_close(self):
        self.discovery_responder.stop()
        if self.parent_process and self.parent_process.poll() is None:
            try:
                self.parent_process.terminate()
                try:
                    self.parent_process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.parent_process.kill()
            except OSError:
                pass
        self.child_stop_event.set()
        if self.child_tray_process and self.child_tray_process.poll() is None:
            try:
                self.child_tray_process.terminate()
                try:
                    self.child_tray_process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.child_tray_process.kill()
            except OSError:
                pass
        self.root.destroy()

    def refresh_parent_lan_ips(self, quiet=False):
        self.lan_candidates = list_lan_ipv4_candidates()
        labels = [c["label"] for c in self.lan_candidates]
        if self.parent_ip_combo is not None:
            self.parent_ip_combo["values"] = labels
        current = self.parent_ip_choice.get()
        if current in labels:
            selected = current
        elif labels:
            selected = labels[0]
        else:
            selected = ""
        self.parent_ip_choice.set(selected)
        if not quiet:
            if labels:
                self.append_log(f"Đã tìm thấy {len(labels)} địa chỉ IPv4 LAN.", "ok")
            else:
                self.append_log("Chưa tìm thấy địa chỉ IPv4 LAN khả dụng.", "warn")

    def get_lan_ipv4(self):
        chosen_label = self.parent_ip_choice.get().strip()
        for item in self.lan_candidates:
            if item["label"] == chosen_label or item["ip"] == chosen_label:
                return item["ip"]
        candidates = list_lan_ipv4_candidates()
        return candidates[0]["ip"] if candidates else ""

    def find_python_executable(self):
        project_root = Path(__file__).resolve().parent
        virtual_python = project_root / ".venv" / "Scripts" / "python.exe"
        if virtual_python.exists():
            return str(virtual_python)
        virtual_python = project_root / ".venv" / "bin" / "python"
        if virtual_python.exists():
            return str(virtual_python)
        return sys.executable

    def launcher_command(self, *args):
        if getattr(sys, "frozen", False):
            return [sys.executable, *args]
        return [self.find_python_executable(), str(Path(__file__).resolve()), *args]

    def initialize_server_database(self, data_directory, password):
        try:
            environment = os.environ.copy()
            environment["OGK_DATA"] = str(Path(data_directory).resolve())
            environment["PYTHONUTF8"] = "1"
            environment["PYTHONIOENCODING"] = "utf-8"
            environment["PYTHONUNBUFFERED"] = "1"
            creationflags = (
                subprocess.CREATE_NO_WINDOW
                if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW")
                else 0
            )
            process = subprocess.Popen(
                self.launcher_command(
                    "--role", "init-db",
                    "--data", str(Path(data_directory).resolve()),
                ),
                cwd=str(Path(data_directory).resolve()) if getattr(sys, "frozen", False) else str(Path(__file__).resolve().parent),
                env=environment,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=creationflags,
            )
            output, _ = process.communicate(input=password + "\n")
            return_code = process.returncode
            if output:
                for line in output.rstrip().splitlines():
                    self.root.after(0, lambda value=line: self.append_log(value, "info"))
            if return_code == 0:
                self.root.after(0, lambda: self.launch_parent_process(data_directory))
            else:
                error = output.strip() or f"Tiến trình init-db kết thúc với mã {return_code}"
                self.root.after(
                    0,
                    lambda message=error: messagebox.showerror("Không tạo được dữ liệu", message),
                )
                self.root.after(
                    0,
                    lambda: (
                        self.parent_status.set("Khởi tạo thất bại"),
                        self.header_status.set("●  Khởi tạo máy chủ thất bại"),
                    ),
                )
        except Exception as error:
            self.root.after(
                0,
                lambda message=str(error): messagebox.showerror("Lỗi khởi tạo", message),
            )
            self.root.after(
                0,
                lambda: (
                    self.parent_status.set("Khởi tạo thất bại"),
                    self.header_status.set("●  Khởi tạo máy chủ thất bại"),
                ),
            )

    def start_parent_server(self):
        data_directory = self._require_data_directory()
        if not data_directory:
            return
        self.is_uninstalling = False
        if self.parent_process and self.parent_process.poll() is None:
            messagebox.showinfo("Máy chủ đang chạy", "Máy chủ LAN hiện đã đang chạy.")
            return

        data_path = Path(data_directory).expanduser().resolve()
        try:
            data_path.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            messagebox.showerror("Không thể tạo thư mục", str(exc))
            return

        database_path = data_path / "server.sqlite3"
        if not database_path.exists():
            password = simpledialog.askstring(
                "Tạo tài khoản phụ huynh",
                "Nhập mật khẩu phụ huynh mới (ít nhất 10 ký tự):",
                show="*",
                parent=self.root,
            )
            if password is None:
                self.append_log("Đã hủy khởi tạo cơ sở dữ liệu máy chủ.", "info")
                return
            if len(password) < 10:
                messagebox.showwarning("Mật khẩu không hợp lệ", "Mật khẩu phải có ít nhất 10 ký tự.")
                return
            self.parent_status.set("Đang khởi tạo dữ liệu")
            self.header_status.set("●  Đang khởi tạo máy chủ")
            self.append_log(f"Đang khởi tạo cơ sở dữ liệu trong: {data_path}", "info")
            threading.Thread(
                target=self.initialize_server_database,
                args=(str(data_path), password),
                daemon=True,
            ).start()
            return

        if not (data_path / "policy.key").exists():
            messagebox.showerror(
                "Thiếu khóa chính sách máy chủ",
                "Cơ sở dữ liệu server.sqlite3 đã tồn tại nhưng thiếu policy.key.\n"
                "Launcher đã dừng mở máy chủ để tránh tạo khóa mới âm thầm "
                "hoặc làm hỏng thiết bị đã ghép.\n"
                "Hãy khôi phục policy.key từ bản sao dữ liệu trước khi tiếp tục.",
            )
            self.parent_status.set("Thiếu policy.key")
            self.header_status.set("●  Không thể mở máy chủ LAN")
            self.append_log(
                "Từ chối mở máy chủ LAN: server.sqlite3 tồn tại nhưng thiếu policy.key.",
                "error",
            )
            return

        self.launch_parent_process(str(data_path))

    def launch_parent_process(self, data_directory):
        ip_address = self.get_lan_ipv4()
        if not ip_address:
            messagebox.showerror(
                "Không tìm thấy IPv4 LAN",
                "Không tìm thấy địa chỉ IPv4 LAN trên máy. Hãy kiểm tra kết nối mạng.",
            )
            self.parent_status.set("Thiếu IPv4 LAN")
            return

        url = f"https://{ip_address}:8444"
        self.parent_ip.set(ip_address)
        self.parent_url.set(url)
        self.parent_sha256.set("")
        self.parent_status.set("Đang khởi động")
        self.header_status.set("●  Đang khởi động máy chủ LAN")
        self.append_log(f"Địa chỉ máy chủ: {url}", "info")

        project_root = Path(__file__).resolve().parent
        environment = os.environ.copy()
        environment["OGK_DATA"] = str(Path(data_directory).resolve())
        environment["PYTHONUTF8"] = "1"
        environment["PYTHONIOENCODING"] = "utf-8"
        environment["PYTHONUNBUFFERED"] = "1"

        try:
            creationflags = (
                subprocess.CREATE_NO_WINDOW
                if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW")
                else 0
            )
            self.parent_process = subprocess.Popen(
                self.launcher_command(
                    "--role", "server-lan",
                    "--data", str(Path(data_directory).resolve()),
                    "--host", ip_address,
                ),
                cwd=(
                    str(Path(data_directory).resolve())
                    if getattr(sys, "frozen", False)
                    else str(project_root)
                ),
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                creationflags=creationflags,
            )
        except OSError as exc:
            messagebox.showerror("Không thể khởi động máy chủ", str(exc))
            self.parent_status.set("Khởi động thất bại")
            self.header_status.set("●  Máy chủ LAN không chạy")
            return

        self.parent_start_button.configure(state="disabled")
        self.parent_stop_button.configure(state="normal")
        self.parent_status.set("Đang khởi động...")
        threading.Thread(
            target=self.read_parent_output,
            args=(self.parent_process,),
            daemon=True,
        ).start()
        threading.Thread(
            target=self.wait_for_parent_certificate,
            args=(data_directory, ip_address),
            daemon=True,
        ).start()

    def read_parent_output(self, process):
        if process.stdout is None:
            return
        for line in iter(process.stdout.readline, ""):
            text = line.rstrip()
            if text:
                self.root.after(0, lambda value=text: self.append_log(value, "info"))
        return_code = process.wait()
        self.root.after(0, lambda code=return_code: self.on_parent_process_exit(code))

    def on_parent_process_exit(self, return_code):
        self.discovery_responder.stop()
        if self.parent_process is not None and self.parent_process.poll() is not None:
            self.parent_process = None
        if not self.is_uninstalling:
            self.parent_status.set(
                "Đã dừng" if return_code == 0 else f"Đã thoát (mã {return_code})"
            )
            self.header_status.set("●  Máy chủ LAN đã dừng")
        self.parent_start_button.configure(state="normal")
        self.parent_stop_button.configure(state="disabled")
        self.parent_dashboard_button.configure(state="disabled")
        self.append_log(f"Tiến trình máy chủ LAN đã kết thúc (mã {return_code}).", "warn")

    def wait_for_parent_certificate(self, data_directory, ip_address):
        certificate = Path(data_directory).resolve() / f"lan-{ip_address}.pem"
        for _ in range(300):
            if self.parent_process is None or self.parent_process.poll() is not None:
                return
            if certificate.exists():
                try:
                    pem_data = certificate.read_bytes()
                    try:
                        import ssl
                        der_data = ssl.PEM_cert_to_DER_cert(pem_data.decode("ascii"))
                        fingerprint = hashlib.sha256(der_data).hexdigest()
                    except Exception:
                        from cryptography import x509
                        from cryptography.hazmat.primitives import hashes
                        cert = x509.load_pem_x509_certificate(pem_data)
                        fingerprint = cert.fingerprint(hashes.SHA256()).hex()
                    self.root.after(
                        0,
                        lambda value=fingerprint: self.on_parent_certificate_ready(value),
                    )
                except Exception as exc:
                    self.root.after(
                        0,
                        lambda error=exc: self.append_log(
                            f"Không đọc được chứng chỉ TLS: {error}", "error"
                        ),
                    )
                return
            threading.Event().wait(0.1)
        self.root.after(
            0,
            lambda: self.append_log(
                "Cảnh báo: sau 30 giây vẫn chưa thấy tệp chứng chỉ LAN "
                f"{certificate}. Hãy kiểm tra nhật ký máy chủ.",
                "warn",
            ),
        )

    def on_parent_certificate_ready(self, fingerprint):
        self.parent_sha256.set(fingerprint)
        self.parent_status.set("Đang chạy")
        self.header_status.set("●  Máy chủ LAN đang chạy")
        self.parent_dashboard_button.configure(state="normal")
        self.append_log("Máy chủ LAN đã sẵn sàng.", "ok")
        self.append_log(f"SHA-256: {fingerprint}", "ok")
        host_ip = self.parent_ip.get().strip()
        if host_ip:
            try:
                udp_port = self.discovery_responder.start(host_ip, 8444, fingerprint)
                self.append_log(
                    f"Đã bật phát sóng tự nhận diện LAN (UDP {udp_port}) cho thiết bị con.",
                    "ok",
                )
            except OSError as exc:
                self.append_log(
                    f"Không mở được cổng tự nhận diện UDP {DISCOVERY_PORT} ({exc}); máy con vẫn kết nối được qua IP.",
                    "warn",
                )

    def open_parent_dashboard(self):
        url = self.parent_url.get()
        if not url:
            messagebox.showinfo("Chưa sẵn sàng", "Máy chủ LAN chưa có địa chỉ Dashboard.")
            return
        webbrowser.open(url)
        self.append_log(f"Đã mở Dashboard: {url}", "info")

    def stop_parent_server(self):
        self.discovery_responder.stop()
        if not self.parent_process or self.parent_process.poll() is not None:
            self.parent_status.set("Đã dừng")
            self.parent_start_button.configure(state="normal")
            self.parent_stop_button.configure(state="disabled")
            self.parent_dashboard_button.configure(state="disabled")
            return
        self.append_log("Đang dừng máy chủ LAN...", "warn")
        try:
            self.parent_process.terminate()
            try:
                self.parent_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.parent_process.kill()
                self.parent_process.wait(timeout=5)
        except OSError as exc:
            messagebox.showerror("Không thể dừng máy chủ", str(exc))

    def _run_short_cli(self, data_directory, cli_args, stdin_text=""):
        environment = os.environ.copy()
        resolved = str(Path(data_directory).expanduser().resolve())
        environment["OGK_DATA"] = resolved
        environment["PYTHONUTF8"] = "1"
        environment["PYTHONIOENCODING"] = "utf-8"
        environment["PYTHONUNBUFFERED"] = "1"
        creationflags = (
            subprocess.CREATE_NO_WINDOW
            if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW")
            else 0
        )
        proc = subprocess.Popen(
            self.launcher_command("--role", *cli_args, "--data", resolved),
            cwd=resolved if getattr(sys, "frozen", False) else str(Path(__file__).resolve().parent),
            env=environment,
            stdin=subprocess.PIPE if stdin_text else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=creationflags,
        )
        out, _ = proc.communicate(input=stdin_text if stdin_text else None, timeout=60)
        return proc.returncode, (out or "").strip()

    def open_seed_dialog(self):
        data_directory = self._require_data_directory()
        if not data_directory:
            return
        data_path = Path(data_directory).expanduser().resolve()
        if not (data_path / "server.sqlite3").is_file():
            messagebox.showwarning(
                "Chưa có cơ sở dữ liệu",
                "Chưa thấy server.sqlite3 trong thư mục dữ liệu.\n"
                "Hãy bấm 'Bắt đầu máy chủ' lần đầu để khởi tạo dữ liệu trước.",
            )
            return

        code, raw = self._run_short_cli(str(data_path), ["list-children"])
        profiles = []
        if code == 0 and raw:
            for line in reversed(raw.splitlines()):
                try:
                    parsed = json.loads(line)
                    if isinstance(parsed, list):
                        profiles = parsed
                        break
                except json.JSONDecodeError:
                    continue
        if not profiles:
            messagebox.showwarning(
                "Chưa có hồ sơ trẻ",
                "Không tìm thấy hồ sơ trẻ nào trong cơ sở dữ liệu.\n"
                "Hãy mở Dashboard và tạo hồ sơ trẻ trước khi nạp dữ liệu mẫu.",
            )
            return

        dlg = tk.Toplevel(self.root)
        dlg.title("Nạp dữ liệu mẫu cho báo cáo")
        dlg.configure(bg=Palette.SURFACE)
        dlg.transient(self.root)
        dlg.grab_set()
        dlg.resizable(False, False)

        wrap = tk.Frame(dlg, bg=Palette.SURFACE, padx=self._px(18), pady=self._px(16))
        wrap.pack(fill="both", expand=True)

        tk.Label(
            wrap,
            text="Nạp dữ liệu mẫu thủ công (server.seed)",
            bg=Palette.SURFACE,
            fg=Palette.TEXT,
            font=("Segoe UI", 12, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            wrap,
            text="Tạo sự kiện ứng dụng, tên miền, yêu cầu và nhiệm vụ mẫu tuân thủ lược đồ 7 trường F3/NT2.",
            bg=Palette.SURFACE,
            fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 8),
            anchor="w",
        ).pack(fill="x", pady=(self._px(2), self._px(12)))

        options = [
            f"#{p['id']} — {p['alias']}  (đang có {p['events']} sự kiện)"
            for p in profiles
        ]
        choice_var = tk.StringVar(value=options[0])
        days_var = tk.StringVar(value="7")
        force_var = tk.BooleanVar(value=False)

        row1 = tk.Frame(wrap, bg=Palette.SURFACE)
        row1.pack(fill="x", pady=(0, self._px(8)))
        tk.Label(
            row1, text="Hồ sơ trẻ:", bg=Palette.SURFACE, fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 9, "bold"), width=14, anchor="w",
        ).pack(side="left")
        combo = ttk.Combobox(
            row1, textvariable=choice_var, values=options, state="readonly",
            style="OGK.TCombobox", width=40,
        )
        combo.pack(side="left", fill="x", expand=True)

        row2 = tk.Frame(wrap, bg=Palette.SURFACE)
        row2.pack(fill="x", pady=(0, self._px(8)))
        tk.Label(
            row2, text="Số ngày mẫu:", bg=Palette.SURFACE, fg=Palette.TEXT_MUTED,
            font=("Segoe UI", 9, "bold"), width=14, anchor="w",
        ).pack(side="left")
        tk.Spinbox(
            row2, from_=1, to=30, textvariable=days_var, width=8,
            font=("Segoe UI", 9),
        ).pack(side="left")
        tk.Label(
            row2, text="(1 – 30 ngày)", bg=Palette.SURFACE, fg=Palette.TEXT_FAINT,
            font=("Segoe UI", 8),
        ).pack(side="left", padx=(self._px(8), 0))

        tk.Checkbutton(
            wrap,
            text="Nạp bổ sung ngay cả khi hồ sơ đã có sự kiện (--force)",
            variable=force_var,
            bg=Palette.SURFACE,
            fg=Palette.TEXT,
            activebackground=Palette.SURFACE,
            selectcolor=Palette.SURFACE,
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(0, self._px(12)))

        btns = tk.Frame(wrap, bg=Palette.SURFACE)
        btns.pack(fill="x")

        def confirm_seed():
            idx = options.index(choice_var.get()) if choice_var.get() in options else 0
            cid = int(profiles[idx]["id"])
            try:
                days = int(days_var.get())
                if not 1 <= days <= 30:
                    raise ValueError()
            except ValueError:
                messagebox.showwarning("Số ngày không hợp lệ", "Số ngày mẫu phải từ 1 đến 30.", parent=dlg)
                return
            force = bool(force_var.get())
            dlg.destroy()
            self.append_log(f"Đang nạp {days} ngày dữ liệu mẫu cho hồ sơ #{cid}...", "info")

            def worker():
                cli = ["seed", "--child-id", str(cid), "--days", str(days)]
                if force:
                    cli.append("--force")
                rc, out = self._run_short_cli(str(data_path), cli)
                if rc == 0:
                    for line in out.splitlines():
                        self.root.after(0, lambda v=line: self.append_log(v, "ok"))
                    self.root.after(
                        0,
                        lambda m=out: messagebox.showinfo("Đã nạp dữ liệu mẫu", m),
                    )
                else:
                    msg = out or f"Mã thoát {rc}"
                    self.root.after(0, lambda v=msg: self.append_log(v, "error"))
                    self.root.after(
                        0,
                        lambda m=msg: messagebox.showwarning("Không nạp được dữ liệu mẫu", m),
                    )

            threading.Thread(target=worker, daemon=True, name="OGK-Seed").start()

        ok_wrap, _ = self._make_button(
            btns, "Nạp dữ liệu mẫu", confirm_seed,
            bg=Palette.PRIMARY, hover_bg=Palette.PRIMARY_HOVER, pad_x=16, pad_y=7,
        )
        ok_wrap.pack(side="left")
        cancel_wrap, _ = self._make_button(
            btns, "Đóng", dlg.destroy,
            bg=Palette.NEUTRAL_BTN, hover_bg=Palette.NEUTRAL_BTN_HOVER,
            fg=Palette.TEXT, pad_x=14, pad_y=7,
        )
        cancel_wrap.pack(side="right")

    def open_reset_password_dialog(self):
        data_directory = self._require_data_directory()
        if not data_directory:
            return
        data_path = Path(data_directory).expanduser().resolve()
        if not (data_path / "server.sqlite3").is_file():
            messagebox.showwarning(
                "Chưa có cơ sở dữ liệu",
                "Chưa thấy server.sqlite3 trong thư mục dữ liệu.",
            )
            return

        dlg = tk.Toplevel(self.root)
        dlg.title("Đặt lại mật khẩu phụ huynh")
        dlg.configure(bg=Palette.SURFACE)
        dlg.transient(self.root)
        dlg.grab_set()
        dlg.resizable(False, False)

        wrap = tk.Frame(dlg, bg=Palette.SURFACE, padx=self._px(18), pady=self._px(16))
        wrap.pack(fill="both", expand=True)
        tk.Label(
            wrap, text="Đặt lại mật khẩu & mở khóa đăng nhập",
            bg=Palette.SURFACE, fg=Palette.TEXT, font=("Segoe UI", 12, "bold"), anchor="w",
        ).pack(fill="x", pady=(0, self._px(10)))

        acc_var = tk.StringVar(value="phuhuynh")
        pw1_var = tk.StringVar(value="")
        pw2_var = tk.StringVar(value="")

        for lbl, var, mask in (
            ("Tài khoản:", acc_var, None),
            ("Mật khẩu mới (≥10 ký tự):", pw1_var, "*"),
            ("Nhập lại mật khẩu mới:", pw2_var, "*"),
        ):
            r = tk.Frame(wrap, bg=Palette.SURFACE)
            r.pack(fill="x", pady=(0, self._px(8)))
            tk.Label(
                r, text=lbl, bg=Palette.SURFACE, fg=Palette.TEXT_MUTED,
                font=("Segoe UI", 9, "bold"), width=24, anchor="w",
            ).pack(side="left")
            tk.Entry(
                r, textvariable=var, show=mask, bg="#f8f8fc", fg=Palette.TEXT,
                relief="flat", font=("Segoe UI", 9), width=28,
            ).pack(side="left", fill="x", expand=True)

        btns = tk.Frame(wrap, bg=Palette.SURFACE)
        btns.pack(fill="x", pady=(self._px(6), 0))

        def confirm_reset():
            acc = acc_var.get().strip() or "phuhuynh"
            pw1 = pw1_var.get()
            pw2 = pw2_var.get()
            if len(pw1) < 10:
                messagebox.showwarning("Mật khẩu ngắn", "Mật khẩu phải có ít nhất 10 ký tự.", parent=dlg)
                return
            if pw1 != pw2:
                messagebox.showwarning("Không khớp", "Hai lần nhập mật khẩu không khớp.", parent=dlg)
                return
            dlg.destroy()

            def worker():
                rc, out = self._run_short_cli(
                    str(data_path), ["reset-password"], stdin_text=f"{acc}\n{pw1}\n"
                )
                if rc == 0:
                    self.root.after(0, lambda v=out: self.append_log(v, "ok"))
                    self.root.after(0, lambda m=out: messagebox.showinfo("Thành công", m))
                else:
                    msg = out or f"Mã thoát {rc}"
                    self.root.after(0, lambda v=msg: self.append_log(v, "error"))
                    self.root.after(0, lambda m=msg: messagebox.showerror("Không đặt lại được", m))

            threading.Thread(target=worker, daemon=True, name="OGK-ResetPW").start()

        ok_wrap, _ = self._make_button(
            btns, "Cập nhật mật khẩu", confirm_reset,
            bg=Palette.PRIMARY, hover_bg=Palette.PRIMARY_HOVER, pad_x=14, pad_y=7,
        )
        ok_wrap.pack(side="left")
        cancel_wrap, _ = self._make_button(
            btns, "Hủy", dlg.destroy,
            bg=Palette.NEUTRAL_BTN, hover_bg=Palette.NEUTRAL_BTN_HOVER,
            fg=Palette.TEXT, pad_x=14, pad_y=7,
        )
        cancel_wrap.pack(side="right")

    def refresh_child_pairing_state(self):
        data_dir = self.data_directory.get().strip()
        summary = read_paired_identity_summary(data_dir) if data_dir else {"paired": False}
        core_alive = bool(self.child_core_thread and self.child_core_thread.is_alive())
        if summary.get("paired"):
            endpoint = (
                f" → https://{summary['host']}:{summary['port']}"
                if summary.get("host")
                else ""
            )
            self.child_pair_info.set(
                f"Đã ghép #{summary['device']}{endpoint}"
            )
            if self.child_connect_button is not None:
                self.child_connect_button.configure(
                    text="Đang bảo vệ" if core_alive else "Bật lại bảo vệ (đã ghép)"
                )
            if not core_alive and self.child_status.get() in ("Chưa kết nối", "Đã ngắt kết nối"):
                self.child_status.set("Đã ghép • Sẵn sàng bật")
            return True
        self.child_pair_info.set("Chưa ghép thiết bị trong thư mục này")
        if self.child_connect_button is not None:
            self.child_connect_button.configure(text="Kết nối & Bật bảo vệ")
        return False

    def scan_lan_servers(self, auto=False):
        if self.is_scanning_lan:
            return
        self.is_scanning_lan = True
        if self.scan_lan_button is not None:
            self.scan_lan_button.configure(state="disabled", text="Đang quét…")
        typed_host = self.child_host.get().strip()
        if not auto:
            self.append_log("Đang quét tìm máy chủ phụ huynh trong mạng LAN...", "info")

        def worker():
            direct = [typed_host] if _is_usable_lan_ipv4(typed_host) else []
            servers = discover_lan_servers(timeout=1.2, direct_hosts=direct)
            if not servers and _is_usable_lan_ipv4(typed_host):
                try:
                    fp = probe_server_tls_fingerprint(typed_host, 8444, timeout=2.5)
                    short_sha = f"{fp[:8]}…{fp[-8:]}"
                    servers = [{
                        "host": str(ipaddress.ip_address(typed_host)),
                        "port": 8444,
                        "sha256": fp,
                        "hostname": "TLS-Trực-tiếp",
                        "short_sha": short_sha,
                        "label": f"TLS trực tiếp • {typed_host}:8444 • SHA-256: {short_sha}",
                    }]
                except Exception:
                    pass
            self.root.after(0, lambda res=servers: self._on_lan_scan_done(res, auto=auto))

        threading.Thread(target=worker, daemon=True, name="OGK-LAN-Scan").start()

    def _on_lan_scan_done(self, servers, auto=False):
        self.is_scanning_lan = False
        if self.scan_lan_button is not None:
            self.scan_lan_button.configure(state="normal", text="Quét LAN")
        self.discovered_servers = list(servers)
        if self.discovered_combo is not None:
            if servers:
                labels = [s["label"] for s in servers]
                self.discovered_combo["values"] = labels
                self.discovered_choice.set(labels[0])
                self._apply_discovered_server(servers[0])
                self.append_log(
                    f"Tìm thấy {len(servers)} máy chủ LAN: {servers[0]['host']}:{servers[0]['port']} "
                    f"(SHA-256: {servers[0]['short_sha']}). Hãy đối chiếu với màn hình Phụ huynh.",
                    "ok",
                )
            else:
                self.discovered_combo["values"] = []
                self.discovered_choice.set("Chưa tìm thấy máy chủ (bật máy chủ PH rồi bấm Quét LAN)")
                if not auto:
                    self.append_log(
                        "Chưa tìm thấy máy chủ LAN qua UDP. Đảm bảo máy phụ huynh đã bấm 'Bắt đầu máy chủ' "
                        "(hoặc nhập IP máy phụ huynh rồi bấm 'Quét LAN' để lấy SHA-256 trực tiếp).",
                        "warn",
                    )

    def _apply_discovered_server(self, item):
        self.child_host.set(item["host"])
        self.child_port.set(str(item["port"]))
        self.child_sha256.set(item["sha256"])

    def on_discovered_server_selected(self, _event=None):
        chosen = self.discovered_choice.get()
        for item in self.discovered_servers:
            if item["label"] == chosen:
                self._apply_discovered_server(item)
                self.append_log(
                    f"Đã chọn máy chủ {item['host']}:{item['port']} (SHA-256: {item['short_sha']}).",
                    "info",
                )
                break

    def choose_child_certificate(self):
        initial = self.data_directory.get().strip() or os.path.expanduser("~")
        selected = filedialog.askopenfilename(
            parent=self.root,
            initialdir=initial,
            title="Chọn chứng chỉ máy chủ may-chu.pem",
            filetypes=[("Chứng chỉ PEM", "*.pem"), ("Tất cả tệp", "*.*")],
        )
        if not selected:
            return
        try:
            pem_text = Path(selected).read_text(encoding="ascii")
            fingerprint = hashlib.sha256(
                ssl.PEM_cert_to_DER_cert(pem_text)
            ).hexdigest()
            self.child_certificate.set(selected)
            self.child_sha256.set(fingerprint)
            self.append_log("Đã nạp chứng chỉ may-chu.pem.", "ok")
            self.append_log(f"SHA-256 chứng chỉ: {fingerprint}", "ok")
        except (OSError, ssl.SSLError, ValueError) as exc:
            messagebox.showerror("Chứng chỉ không hợp lệ", f"Không đọc được may-chu.pem:\n{exc}")
            self.append_log("Chọn chứng chỉ thất bại: tệp không phải PEM hợp lệ.", "error")

    def download_and_verify_certificate(self, host, port, expected_fingerprint):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.TLSv1_2

        with socket.create_connection((host, port), timeout=5) as raw_socket:
            with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
                der_certificate = tls_socket.getpeercert(binary_form=True)

        if not der_certificate:
            raise ValueError("Máy chủ không cung cấp chứng chỉ TLS.")
        actual_fingerprint = hashlib.sha256(der_certificate).hexdigest()
        if not hmac_compare_fingerprint(actual_fingerprint, expected_fingerprint):
            raise ValueError(
                "Sai SHA-256 chứng chỉ máy chủ. "
                f"Dự kiến {expected_fingerprint}, máy chủ trả về {actual_fingerprint}. "
                "Hãy kiểm tra lại mã trong cửa sổ máy phụ huynh."
            )
        pem_certificate = ssl.DER_cert_to_PEM_cert(der_certificate)
        return pem_certificate

    def start_child_agent(self):
        data_directory = self._require_data_directory()
        if not data_directory:
            return
        self.is_uninstalling = False

        if self.child_core_thread and self.child_core_thread.is_alive():
            messagebox.showinfo(
                "Thiết bị đang hoạt động",
                "Core bảo vệ đang chạy. Không thể kết nối trùng.",
            )
            self.append_log("Core bảo vệ đã đang chạy; bỏ qua yêu cầu kết nối trùng.", "warn")
            return

        data_path = Path(data_directory).expanduser().resolve()
        try:
            data_path.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            messagebox.showerror("Không thể tạo thư mục", str(exc))
            self.append_log(f"Lỗi tạo thư mục dữ liệu: {exc}", "error")
            return

        if (data_path / "wipe.bin").is_file():
            try:
                from agent.erase import finish
                finish(data_path)
            except Exception as exc:
                self.append_log(f"Lưu ý khi hoàn tất xóa bộ đệm cũ: {exc}", "warn")

        if (data_path / "identity.bin").is_file() and (data_path / "tls.pem").is_file():
            self.child_status.set("Đang bật lại...")
            self.header_status.set("●  Đang bật bảo vệ đã ghép")
            self.child_connect_button.configure(state="disabled")
            self.append_log("Phát hiện bản ghép sẵn có; đang khởi động lại Core và khay OGK...", "info")
            threading.Thread(
                target=self.resume_paired_child_worker,
                args=(str(data_path),),
                daemon=True,
                name="OGK-Child-Resume",
            ).start()
            return

        host = self.child_host.get().strip()
        port_text = self.child_port.get().strip()
        fingerprint = "".join(
            character for character in self.child_sha256.get().strip().lower()
            if character not in " :-"
        )
        pair_code = self.child_pair_code.get().strip().upper()

        try:
            address = ipaddress.ip_address(host)
            if (
                address.is_loopback
                or address.is_private is False
                or address.is_multicast
                or address.is_unspecified
            ):
                raise ValueError("Địa chỉ IP máy chủ phải là IPv4 LAN của máy phụ huynh.")
            if address.version != 4:
                raise ValueError("Chỉ hỗ trợ địa chỉ IPv4.")
            host = str(address)
        except ValueError as exc:
            messagebox.showwarning("Địa chỉ IP không hợp lệ", str(exc))
            self.append_log(f"Lỗi địa chỉ IP máy chủ: {exc}", "error")
            return

        try:
            port = int(port_text)
            if port != 8444:
                raise ValueError("Chỉ hỗ trợ cổng máy chủ LAN 8444.")
        except ValueError as exc:
            messagebox.showwarning("Cổng không hợp lệ", str(exc))
            self.append_log(f"Lỗi cổng máy chủ: {exc}", "error")
            return

        if len(fingerprint) != 64 or any(
            character not in "0123456789abcdef" for character in fingerprint
        ):
            messagebox.showwarning(
                "SHA-256 không hợp lệ",
                "Vui lòng bấm 'Quét LAN', nhập chuỗi SHA-256 gồm 64 ký tự hoặc chọn may-chu.pem.",
            )
            self.append_log("Lỗi: mã SHA-256 chứng chỉ chưa hợp lệ.", "error")
            return

        if len(pair_code) != 8 or not pair_code.isalnum():
            messagebox.showwarning(
                "Mã ghép không hợp lệ",
                "Mã ghép phải gồm đúng 8 ký tự chữ hoặc số.",
            )
            self.append_log("Lỗi: mã ghép phải gồm đúng 8 ký tự.", "error")
            return

        cert_text = self.child_certificate.get().strip()
        certificate_path = Path(cert_text) if cert_text else None
        if certificate_path is not None and certificate_path.is_file():
            try:
                pem_text = certificate_path.read_text(encoding="ascii")
                file_fingerprint = hashlib.sha256(
                    ssl.PEM_cert_to_DER_cert(pem_text)
                ).hexdigest()
                if not hmac_compare_fingerprint(file_fingerprint, fingerprint):
                    raise ValueError(
                        "Mã SHA-256 nhập vào không khớp với file may-chu.pem đã chọn."
                    )
            except (OSError, ssl.SSLError, ValueError) as exc:
                messagebox.showerror("Chứng chỉ không hợp lệ", str(exc))
                self.append_log(f"Lỗi chứng chỉ: {exc}", "error")
                return

        self.child_status.set("Đang kết nối...")
        self.header_status.set("●  Đang ghép thiết bị")
        self.child_connect_button.configure(state="disabled")
        self.append_log(f"Đang kết nối máy chủ https://{host}:{port}.", "info")
        self.append_log("Đang tải và đối chiếu chứng chỉ TLS.", "info")

        threading.Thread(
            target=self.connect_child_worker,
            args=(str(data_path), host, port, fingerprint, pair_code),
            daemon=True,
        ).start()

    def connect_child_worker(self, data_directory, host, port, fingerprint, pair_code):
        data_path = Path(data_directory)
        try:
            if (data_path / "identity.bin").exists():
                raise ValueError(
                    "Thiết bị đã ghép sẵn trong thư mục dữ liệu "
                    "(identity.bin). Không ghi đè tls.pem."
                )
            pem_certificate = self.download_and_verify_certificate(host, port, fingerprint)
            self.root.after(
                0,
                lambda: self.append_log("Chứng chỉ TLS đã được tải và đối chiếu thành công.", "ok"),
            )

            try:
                from agent.upstream import select
                upstream = select()
            except Exception as exc:
                raise ValueError(f"Không xác định được DNS nguồn để bảo vệ mạng: {exc}") from exc
            if not upstream:
                raise ValueError(
                    "Không tìm thấy DNS nguồn hợp lệ. Hãy kiểm tra kết nối mạng rồi thử lại."
                )

            identity_path = data_path / "identity.bin"
            if not identity_path.exists():
                try:
                    from agent.runtime import initialize
                    with tempfile.TemporaryDirectory(prefix="ogk-tls-") as tmp_dir:
                        temp_tls_path = Path(tmp_dir) / "tls.pem"
                        temp_tls_path.write_text(pem_certificate, encoding="ascii")
                        initialize(
                            data_path,
                            pair_code,
                            temp_tls_path,
                            upstream,
                            host=host,
                            port=port,
                        )
                except Exception as exc:
                    if isinstance(exc, ValueError) and (
                        "Mã sai" in str(exc)
                        or "hết hạn" in str(exc)
                        or "đã dùng" in str(exc)
                    ):
                        raise
                    self.root.after(
                        0,
                        lambda error=exc: self.child_worker_error(
                            f"Lỗi ghép thiết bị nội bộ: {error}"
                        ),
                    )
                    return

            tls_path = data_path / "tls.pem"
            if not tls_path.exists():
                try:
                    import shutil
                    with tempfile.TemporaryDirectory(prefix="ogk-tls-copy-") as tmp_dir:
                        temp_tls_path = Path(tmp_dir) / "tls.pem"
                        temp_tls_path.write_text(pem_certificate, encoding="ascii")
                        shutil.copyfile(temp_tls_path, tls_path)
                except OSError as exc:
                    self.root.after(
                        0,
                        lambda error=exc: self.child_worker_error(
                            f"Lỗi lưu chứng chỉ TLS: {error}"
                        ),
                    )
                    return

            if not (data_path / "identity.bin").exists():
                raise ValueError("Ghép thiết bị thất bại: không tạo được identity.bin.")

            self._launch_core_and_tray(data_path)

        except socket.timeout:
            self.root.after(
                0,
                lambda: self.child_worker_error(
                    f"Hết thời gian kết nối máy chủ tại {host}:{port}. "
                    "Hãy kiểm tra IP, cổng và tình trạng máy chủ."
                ),
            )
        except socket.gaierror:
            self.root.after(
                0,
                lambda: self.child_worker_error(
                    f"Không phân giải hoặc kết nối được địa chỉ máy chủ {host}:{port}."
                ),
            )
        except OSError as exc:
            self.root.after(
                0,
                lambda error=exc: self.child_worker_error(
                    f"Không kết nối được máy chủ tại {host}:{port}: {error}"
                ),
            )
        except ssl.SSLCertVerificationError:
            self.root.after(
                0,
                lambda: self.child_worker_error(
                    "Chứng chỉ máy chủ không hợp lệ hoặc sai dấu vân tay SHA-256."
                ),
            )
        except ssl.SSLError as exc:
            if "Sai dấu vân tay chứng chỉ" in str(exc) or "fingerprint" in str(exc).lower():
                message = "Sai SHA-256 chứng chỉ máy chủ. Hãy đối chiếu lại với cửa sổ phụ huynh."
            else:
                message = f"Lỗi TLS khi kết nối máy chủ: {exc}"
            self.root.after(0, lambda: self.child_worker_error(message))
        except ValueError as exc:
            message = str(exc)
            if "Mã sai" in message or "hết hạn" in message or "đã dùng" in message:
                message = "Mã ghép sai, đã được sử dụng hoặc đã hết hạn. Hãy tạo mã mới trên máy phụ huynh."
            elif "Sai dấu vân tay chứng chỉ" in message or "Sai SHA-256" in message:
                message = "Sai SHA-256 chứng chỉ máy chủ. Hãy đối chiếu lại với cửa sổ phụ huynh."
            elif "Đã ghép thiết bị" in message:
                message = "Thiết bị đã ghép trong thư mục dữ liệu này. Hãy chọn thư mục khác để ghép lại."
            self.root.after(0, lambda text=message: self.child_worker_error(text))
        except Exception as exc:
            self.root.after(
                0,
                lambda error=exc: self.child_worker_error(
                    f"Không hoàn tất kết nối thiết bị: {error}"
                ),
            )

    def _launch_core_and_tray(self, data_path):
        try:
            ensure_web_filter_scripts(data_path)
        except Exception as exc:
            self.root.after(
                0,
                lambda error=exc: self.append_log(
                    f"Lưu ý: chưa trích xuất được script lọc web ({error}).",
                    "warn",
                ),
            )

        self.child_stop_event.clear()
        from agent.runtime import Runtime

        def start_core():
            start_error = []
            try:
                Runtime(data_path, self.child_stop_event, 1053).run()
            except Exception as exc:
                start_error.append(str(exc))
                self.root.after(
                    0,
                    lambda error=exc: self.child_worker_error(
                        f"Core bảo vệ đã dừng hoặc gặp lỗi: {error}"
                    ),
                )
            finally:
                if not start_error:
                    self.root.after(0, self.on_child_core_exit)

        def start_tray():
            try:
                project_root = Path(__file__).resolve().parent
                environment = os.environ.copy()
                environment["OGK_DATA"] = str(data_path)
                environment["PYTHONUTF8"] = "1"
                environment["PYTHONIOENCODING"] = "utf-8"
                environment["PYTHONUNBUFFERED"] = "1"
                creationflags = (
                    subprocess.CREATE_NO_WINDOW
                    if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW")
                    else 0
                )
                self.child_tray_process = subprocess.Popen(
                    self.launcher_command("--role", "tray", "--data", str(data_path)),
                    cwd=(
                        str(data_path)
                        if getattr(sys, "frozen", False)
                        else str(project_root)
                    ),
                    env=environment,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    creationflags=creationflags,
                )
                threading.Thread(
                    target=self.read_child_tray_output,
                    args=(self.child_tray_process,),
                    daemon=True,
                    name="OGK-Tray-Log",
                ).start()
                threading.Thread(
                    target=self.monitor_child_tray,
                    args=(self.child_tray_process,),
                    daemon=True,
                    name="OGK-Tray-Monitor",
                ).start()
                self.root.after(0, lambda: self.root.after(800, self.check_child_started))
            except Exception as exc:
                self.root.after(
                    0,
                    lambda error=exc: self.child_worker_error(
                        f"Không mở được khay hệ thống: {error}"
                    ),
                )

        self.child_core_thread = threading.Thread(
            target=start_core,
            daemon=True,
            name="OGK-Core",
        )
        self.child_core_thread.start()

        def wait_for_core_and_start_tray():
            ready = False
            for _ in range(100):
                if not self.child_core_thread.is_alive():
                    self.root.after(
                        0,
                        lambda: self.child_worker_error(
                            "Core bảo vệ đã thoát trước khi khay hệ thống khởi động."
                        ),
                    )
                    return

                tcp_ready = False
                try:
                    with socket.create_connection(("127.0.0.1", 18743), timeout=0.1):
                        tcp_ready = True
                except OSError:
                    tcp_ready = False

                if tcp_ready and (data_path / "tray.token").exists():
                    ready = True
                    break
                threading.Event().wait(0.1)

            if not ready:
                self.root.after(
                    0,
                    lambda: self.append_log(
                        "Cảnh báo: Core chưa sẵn sàng sau 10 giây; vẫn thử khởi động khay hệ thống.",
                        "warn",
                    ),
                )

            if not self.child_core_thread.is_alive():
                self.root.after(
                    0,
                    lambda: self.child_worker_error(
                        "Core bảo vệ đã thoát trước khi khay hệ thống khởi động."
                    ),
                )
                return

            threading.Thread(
                target=start_tray,
                daemon=True,
                name="OGK-Tray",
            ).start()

        threading.Thread(
            target=wait_for_core_and_start_tray,
            daemon=True,
            name="OGK-Core-Tray-Wait",
        ).start()

    def resume_paired_child_worker(self, data_directory):
        data_path = Path(data_directory)
        try:
            if not (data_path / "identity.bin").is_file():
                self.root.after(
                    0,
                    lambda: (
                        self.refresh_child_pairing_state(),
                        self.child_worker_error(
                            "Bản ghép cũ đã bị thu hồi hoặc xóa dữ liệu. Hãy nhập mã ghép mới."
                        ),
                    ),
                )
                return
            self._launch_core_and_tray(data_path)
        except Exception as exc:
            self.root.after(
                0,
                lambda error=exc: self.child_worker_error(
                    f"Không bật lại được thiết bị đã ghép: {error}"
                ),
            )

    def stop_child_agent(self):
        self.child_stop_event.set()
        if self.child_tray_process and self.child_tray_process.poll() is None:
            try:
                self.child_tray_process.terminate()
                try:
                    self.child_tray_process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.child_tray_process.kill()
            except OSError:
                pass
        self.child_tray_process = None
        if self.child_stop_button is not None:
            self.child_stop_button.configure(state="disabled")
        self.refresh_child_pairing_state()
        if self.child_connect_button is not None:
            self.child_connect_button.configure(state="normal")
        self.append_log("Đã gửi yêu cầu dừng bảo vệ trên thiết bị con.", "warn")

    def launch_child_web_filter(self):
        data_directory = self._require_data_directory()
        if not data_directory:
            return
        if not (self.child_core_thread and self.child_core_thread.is_alive()):
            messagebox.showwarning(
                "Chưa bật bảo vệ",
                "Hãy kết nối hoặc bật bảo vệ thiết bị con trước khi bật lọc web DNS 53.",
            )
            return
        data_path = Path(data_directory).expanduser().resolve()
        expected_step3 = Path(default_data_directory()).expanduser().resolve()
        if data_path != expected_step3:
            messagebox.showwarning(
                "Cần thư mục mặc định cho lọc DNS 53",
                f"Kịch bản lọc DNS hệ thống (web-session.ps1) đọc token tại:\n{expected_step3}\n\n"
                "Hãy đặt Thư mục lưu dữ liệu về đường dẫn mặc định này khi cần bật lọc DNS 53.",
            )
            return
        try:
            scripts = ensure_web_filter_scripts(data_path)
            if os.name == "nt":
                os.startfile(str(scripts["13-loc-web.cmd"]), "runas")
                self.append_log(
                    "Đang mở bộ lọc web DNS 53 (chọn Yes khi Windows hỏi quyền Administrator).",
                    "ok",
                )
        except OSError as exc:
            self.append_log(f"Chưa bật lọc web: {exc}", "error")

    def restore_child_dns(self):
        data_directory = self._require_data_directory()
        if not data_directory:
            return
        data_path = Path(data_directory).expanduser().resolve()
        try:
            scripts = ensure_web_filter_scripts(data_path)
            if os.name == "nt":
                os.startfile(str(scripts["14-khoi-phuc-dns.cmd"]), "runas")
                self.append_log(
                    "Đang chạy khôi phục DNS mặc định (chọn Yes khi Windows hỏi quyền Administrator).",
                    "ok",
                )
        except OSError as exc:
            self.append_log(f"Không mở được công cụ khôi phục DNS: {exc}", "error")

    def run_child_dns_test(self):
        data_directory = self._require_data_directory()
        if not data_directory:
            return
        data_path = Path(data_directory).expanduser().resolve()
        if not (data_path / "tray.token").is_file():
            messagebox.showwarning(
                "Chưa sẵn sàng",
                "Chưa thấy tray.token. Hãy kết nối và bật bảo vệ thiết bị con trước.",
            )
            return
        if self.child_dns_test_button is not None:
            self.child_dns_test_button.configure(state="disabled")
        self.append_log(
            "Đang chạy bộ kiểm thử 70 tên miền (50 chặn + 20 giáo dục, agent/data/dns-tests.csv)...",
            "info",
        )

        def worker():
            rc, out = self._run_short_cli(str(data_path), ["dns-test"])
            def finish_ui():
                if self.child_dns_test_button is not None:
                    self.child_dns_test_button.configure(state="normal")
                if rc == 0:
                    for line in out.splitlines():
                        self.append_log(line, "ok")
                    messagebox.showinfo("Kết quả kiểm thử 70 tên miền", out)
                else:
                    msg = out or f"Mã thoát {rc}"
                    self.append_log(msg, "error")
                    messagebox.showwarning("Kiểm thử 70 tên miền chưa hoàn tất", msg)
            self.root.after(0, finish_ui)

        threading.Thread(target=worker, daemon=True, name="OGK-DNS70").start()

    def on_child_connected(self):
        self.child_status.set("Đã kết nối • Đang bảo vệ")
        self.header_status.set("●  Con em • Đang bảo vệ")
        self.child_connect_button.configure(state="normal")
        if self.child_stop_button is not None:
            self.child_stop_button.configure(state="normal")
        self.refresh_child_pairing_state()
        self.append_log("Đã khởi động Core bảo vệ và mở khay hệ thống.", "ok")

    def check_child_started(self):
        tray_running = (
            self.child_tray_process is not None
            and self.child_tray_process.poll() is None
        )
        if (
            self.child_core_thread
            and self.child_core_thread.is_alive()
            and tray_running
        ):
            self.on_child_connected()
        else:
            self.child_worker_error(
                "Core bảo vệ hoặc khay hệ thống không khởi động bền vững; "-
                "kiểm tra lỗi trong Log."
            )

    def read_child_tray_output(self, process):
        if process.stdout is None:
            return
        noisy_patterns = (
            "Giao diện cập nhật chậm; đã bật nhịp tim dự phòng.",
            "Nhịp tim giao diện đã phục hồi.",
        )
        last_logged = {}
        for line in iter(process.stdout.readline, ""):
            text = line.rstrip()
            if not text:
                continue
            matched = next((p for p in noisy_patterns if p in text), None)
            if matched is not None:
                now = datetime.now().timestamp()
                if now - last_logged.get(matched, 0.0) < 60.0:
                    continue
                last_logged[matched] = now
            self.root.after(0, lambda value=text: self.append_log(value, "info"))

    def monitor_child_tray(self, process):
        return_code = process.wait()
        self.root.after(
            0,
            lambda code=return_code: self.on_child_tray_exit(code),
        )

    def on_child_tray_exit(self, return_code):
        self.child_tray_process = None
        if not self.is_uninstalling:
            self.child_status.set("Khay hệ thống đã dừng")
            self.header_status.set("●  Khay Con em đã dừng")
        self.append_log(
            f"Khay hệ thống đã thoát (mã {return_code}).",
            "warn",
        )

    def on_child_core_exit(self):
        if not self.is_uninstalling:
            self.child_status.set("Core bảo vệ đã dừng")
            self.header_status.set("●  Core Con em đã dừng")
        if self.child_stop_button is not None:
            self.child_stop_button.configure(state="disabled")
        self.refresh_child_pairing_state()
        if self.child_connect_button is not None:
            self.child_connect_button.configure(state="normal")
        self.append_log("Core bảo vệ đã kết thúc.", "warn")

    def child_worker_error(self, message):
        self.child_status.set("Kết nối thất bại")
        self.header_status.set("●  Con em • Chưa kết nối")
        if self.child_stop_button is not None:
            self.child_stop_button.configure(state="disabled")
        self.refresh_child_pairing_state()
        self.child_connect_button.configure(state="normal")
        self.append_log(message, "error")

    def run_uninstall(self):
        data_directory = self._require_data_directory()
        if not data_directory:
            return
        data_path = Path(data_directory).expanduser().resolve()
        try:
            home_path = Path.home().resolve()
        except OSError:
            home_path = Path.home()
        if data_path == data_path.parent:
            messagebox.showwarning(
                "Từ chối gỡ dữ liệu",
                "Không thể xóa thư mục gốc của ổ đĩa.",
            )
            self.append_log("Đã từ chối xóa thư mục gốc ổ đĩa.", "error")
            return
        if data_path == home_path:
            messagebox.showwarning(
                "Từ chối gỡ dữ liệu",
                "Không thể xóa thư mục Home của người dùng.",
            )
            self.append_log("Đã từ chối xóa thư mục Home.", "error")
            return

        confirmed = messagebox.askyesno(
            "Xác nhận gỡ cài đặt",
            "Bạn có chắc muốn gỡ cài đặt và xóa toàn bộ dữ liệu cục bộ trong:\n"
            f"{data_directory}\n\n"
            "Sau khi xác nhận, dữ liệu và các tiến trình do Launcher mở sẽ được dọn dẹp.",
        )
        if not confirmed:
            self.append_log("Người dùng đã hủy thao tác gỡ cài đặt.", "info")
            return

        self.is_uninstalling = True
        self.uninstall_status.set("Đang dọn dẹp...")
        self.header_status.set("●  Đang gỡ cài đặt")
        if self.uninstall_button:
            self.uninstall_button.configure(state="disabled")
        self.append_log("Người dùng đã xác nhận gỡ cài đặt.", "warn")
        threading.Thread(
            target=self.uninstall_worker,
            args=(data_directory,),
            daemon=True,
            name="OGK-Uninstall",
        ).start()

    def stop_uninstall_processes(self, completion_event=None):
        self.discovery_responder.stop()
        if self.parent_process and self.parent_process.poll() is None:
            self.append_log("Đang dừng máy chủ LAN...", "warn")
            try:
                self.parent_process.terminate()
                try:
                    self.parent_process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.parent_process.kill()
                    self.parent_process.wait(timeout=5)
            except OSError as exc:
                self.append_log(f"Không dừng được máy chủ LAN: {exc}", "error")
        self.parent_process = None

        self.child_stop_event.set()
        self.append_log("Đã yêu cầu dừng Core bảo vệ.", "warn")

        if self.child_tray_process and self.child_tray_process.poll() is None:
            self.append_log("Đang dừng khay hệ thống...", "warn")
            try:
                self.child_tray_process.terminate()
                try:
                    self.child_tray_process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.child_tray_process.kill()
                    self.child_tray_process.wait(timeout=5)
            except OSError as exc:
                self.append_log(f"Không dừng được khay hệ thống: {exc}", "error")
        self.child_tray_process = None
        if completion_event:
            completion_event.set()

    def uninstall_worker(self, data_directory):
        data_path = Path(data_directory).expanduser().resolve()
        stop_event = threading.Event()
        self.root.after(0, lambda: self.stop_uninstall_processes(stop_event))
        if not stop_event.wait(timeout=12):
            self.root.after(
                0,
                lambda: self.append_log(
                    "Hết thời gian chờ dừng tiến trình; tiếp tục dọn dẹp dữ liệu.",
                    "warn",
                ),
            )

        if self.child_core_thread and self.child_core_thread.is_alive():
            self.child_core_thread.join(timeout=10)
        try:
            if data_path.exists() and (
                (data_path / "wipe.bin").exists()
                or (data_path / "cache.db").exists()
            ):
                try:
                    from agent.erase import finish
                    finished = finish(data_path)
                    if finished:
                        self.root.after(
                            0,
                            lambda: self.append_log(
                                "Đã hoàn tất quy trình xóa bộ đệm và xác nhận xóa thiết bị.",
                                "ok",
                            ),
                        )
                except Exception as exc:
                    self.root.after(
                        0,
                        lambda error=exc: self.append_log(
                            f"Không hoàn tất agent.erase.finish(): {error}",
                            "error",
                        ),
                    )

            if data_path.exists():
                shutil.rmtree(data_path, ignore_errors=False)
            if not data_path.exists():
                self.root.after(0, lambda: self.on_uninstall_complete(str(data_path)))
            else:
                raise OSError("Thư mục dữ liệu vẫn tồn tại sau khi xóa.")
        except OSError as exc:
            self.root.after(
                0,
                lambda error=exc: self.on_uninstall_error(str(data_path), error),
            )

    def on_uninstall_complete(self, data_directory):
        self.uninstall_status.set("Đã dọn sạch")
        self.parent_status.set("Đã dừng")
        self.child_status.set("Đã ngắt kết nối")
        self.header_status.set("●  Đã dọn sạch dữ liệu cục bộ")
        if self.uninstall_button:
            self.uninstall_button.configure(state="normal")
        self.parent_start_button.configure(state="normal")
        self.parent_stop_button.configure(state="disabled")
        self.parent_dashboard_button.configure(state="disabled")
        if self.child_stop_button is not None:
            self.child_stop_button.configure(state="disabled")
        self.refresh_child_pairing_state()
        self.child_connect_button.configure(state="normal")
        self.append_log("Đã dọn sạch dữ liệu cục bộ", "ok")
        self.append_log(f"Thư mục đã được xóa: {data_directory}", "info")
        messagebox.showinfo(
            "Đã dọn sạch",
            "Đã dọn sạch dữ liệu cục bộ.",
        )
        self.root.after(500, lambda: setattr(self, "is_uninstalling", False))

    def on_uninstall_error(self, data_directory, error):
        self.uninstall_status.set("Dọn dẹp gặp lỗi")
        self.header_status.set("●  Dọn dẹp dữ liệu gặp lỗi")
        if self.uninstall_button:
            self.uninstall_button.configure(state="normal")
        self.append_log(
            f"Không thể dọn dẹp toàn bộ thư mục {data_directory}: {error}",
            "error",
        )
        self.root.after(500, lambda: setattr(self, "is_uninstalling", False))


def _ensure_utf8_stdio():
    for name in ("stdout", "stderr", "stdin"):
        stream = getattr(sys, name, None)
        if stream is None and name in ("stdout", "stderr"):
            setattr(sys, name, open(os.devnull, "w", encoding="utf-8"))
        elif hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def run_cli(argv):
    _ensure_utf8_stdio()

    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--role", required=True)
    parser.add_argument("--data", required=True)
    parser.add_argument("--host")
    parser.add_argument("--child-id", type=int, default=None)
    parser.add_argument("--days", type=int, default=7)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)

    data_path = Path(args.data).expanduser().resolve()
    data_path.mkdir(parents=True, exist_ok=True)
    os.environ["OGK_DATA"] = str(data_path)
    os.environ["PYTHONUTF8"] = "1"
    os.environ["PYTHONIOENCODING"] = "utf-8"
    os.environ["PYTHONUNBUFFERED"] = "1"

    if args.role == "init-db":
        password = sys.stdin.readline().rstrip("\r\n")
        if len(password) < 10:
            raise SystemExit("Mật khẩu khởi tạo máy chủ phải có ít nhất 10 ký tự")
        from server.db import setup
        setup(password=password)
        policy_key = data_path / "policy.key"
        if not policy_key.exists():
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            private_key = Ed25519PrivateKey.generate()
            policy_key.write_bytes(
                private_key.private_bytes(
                    serialization.Encoding.Raw,
                    serialization.PrivateFormat.Raw,
                    serialization.NoEncryption(),
                )
            )
        return 0

    if args.role == "server-lan":
        if not args.host:
            raise SystemExit("Thiếu --host")
        sys.argv = [str(Path(__file__).resolve()), args.host]
        from server.lan import main as server_lan_main
        server_lan_main()
        return 0

    if args.role == "tray":
        from agent.tray import main as tray_main
        tray_main(data_path)
        return 0

    if args.role == "list-children":
        if not (data_path / "server.sqlite3").is_file():
            print("[]")
            return 0
        import server.db as server_db
        from server.privacy import reveal
        items = []
        with server_db.engine.connect() as db:
            rows = db.exec_driver_sql(
                "SELECT id, alias FROM child ORDER BY id"
            ).mappings().all()
            for r in rows:
                cid = int(r["id"])
                cnt = db.exec_driver_sql(
                    "SELECT COUNT(*) FROM event_log WHERE child_id=?", (cid,)
                ).scalar_one()
                items.append({
                    "id": cid,
                    "alias": reveal(r["alias"], "alias"),
                    "events": int(cnt),
                })
        print(json.dumps(items, ensure_ascii=False))
        return 0

    if args.role == "seed":
        from server.seed import seed_demo_data
        try:
            summary = seed_demo_data(
                child_id=args.child_id,
                force=bool(args.force),
                days=int(args.days),
            )
        except RuntimeError as exc:
            raise SystemExit(str(exc))
        print(
            f"Đã nạp {summary['inserted_events']} sự kiện mẫu ({args.days} ngày) "
            f"cho hồ sơ #{summary['child_id']} ({summary['alias']})."
        )
        return 0

    if args.role == "reset-password":
        if not (data_path / "server.sqlite3").is_file():
            raise SystemExit("Chưa thấy cơ sở dữ liệu server.sqlite3.")
        account = sys.stdin.readline().rstrip("\r\n").strip() or "phuhuynh"
        fresh = sys.stdin.readline().rstrip("\r\n")
        if len(fresh) < 10:
            raise SystemExit("Mật khẩu phải có ít nhất 10 ký tự.")
        import server.db as server_db
        from server.common import now as server_now
        from server.privacy import seal
        with server_db.engine.begin() as db:
            row = db.exec_driver_sql(
                "SELECT id FROM parent WHERE login=?", (account,)
            ).first()
            if row is None:
                raise SystemExit(f"Không thấy tài khoản '{account}' trong cơ sở dữ liệu.")
            salt = os.urandom(16).hex()
            db.exec_driver_sql(
                "UPDATE parent SET salt=?,verifier=?,failures=0,locked_until=0 WHERE id=?",
                (salt, server_db.password_hash(fresh, salt), row[0]),
            )
            db.exec_driver_sql("DELETE FROM session WHERE parent_id=?", (row[0],))
            if db.exec_driver_sql(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='two_factor'"
            ).first():
                db.exec_driver_sql("DELETE FROM two_factor WHERE parent_id=?", (row[0],))
            db.exec_driver_sql(
                "INSERT INTO audit(at,parent_id,child_id,action,ip,old_value,new_value) "
                "VALUES(?,?,NULL,'password_reset',?,'Đặt lại cục bộ','Đã đặt mật khẩu mới và tắt 2FA')",
                (server_now(), row[0], seal("127.0.0.1", "ip")),
            )
        print(f"Đã đặt lại mật khẩu, mở khóa đăng nhập và tắt 2FA cho tài khoản '{account}'.")
        return 0

    if args.role == "dns-test":
        token_file = data_path / "tray.token"
        if not token_file.is_file():
            raise SystemExit("Chưa thấy tray.token; hãy bật bảo vệ thiết bị con trước.")
        from lab.measure import metrics
        from lab.dns_evidence import catalog_probe
        try:
            info = metrics(token_file.read_text(encoding="utf-8").strip())
        except Exception as exc:
            raise SystemExit(f"Không kết nối được Core bảo vệ (127.0.0.1:18743): {exc}")
        dns_port = int(info.get("port") or 1053)
        upstream = str(info.get("upstream") or "1.1.1.1")
        counts = catalog_probe(data_path, dns_port, upstream)
        csv_file = data_path / "dns-70.csv"
        print(
            f"Chặn đúng: {counts['block']}/50 • Giáo dục cho phép: {counts['allow']}/20 • "
            f"Dương tính giả: {counts['false_positive']} • Lỗi khác: "
            f"{counts['resolver_disagreement'] + counts['upstream_error'] + counts['other_error']}"
        )
        print(f"Đã lưu biên bản kiểm thử: {csv_file}")
        return 0

    raise SystemExit("Vai trò CLI không được hỗ trợ")


def main():
    multiprocessing.freeze_support()
    _ensure_utf8_stdio()

    cli_args = sys.argv[1:]
    if cli_args and cli_args[0] == "--role":
        raise SystemExit(run_cli(cli_args))

    enable_dpi_awareness()
    root = tk.Tk()
    OGKLauncher(root)
    root.mainloop()


if __name__ == "__main__":
    main()