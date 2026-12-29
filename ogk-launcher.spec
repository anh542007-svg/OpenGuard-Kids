# -*- mode: python ; coding: utf-8 -*-

import importlib.util
from pathlib import Path

from PyInstaller.utils.hooks import collect_all, collect_submodules


PROJECT_ROOT = Path(SPECPATH).resolve()
tld_datas, tld_bins, tld_hidden = collect_all("tldextract")


def package_exists(package_name):
    try:
        return importlib.util.find_spec(package_name) is not None
    except (ImportError, AttributeError, ModuleNotFoundError, ValueError):
        return False


def collect_existing_submodules(package_name):
    if package_exists(package_name):
        return collect_submodules(package_name)
    return []


datas = list(tld_datas)


def add_file_data(source, destination_root=None):
    source = Path(source)
    if not source.is_file():
        return
    if destination_root is None:
        destination = source.parent.relative_to(PROJECT_ROOT).as_posix()
    else:
        destination = Path(destination_root).as_posix()
    datas.append((str(source), destination))


for package_dir in (PROJECT_ROOT / "server", PROJECT_ROOT / "agent"):
    if not package_dir.exists():
        continue
    for source in package_dir.rglob("*"):
        if not source.is_file():
            continue
        if "__pycache__" in source.parts:
            continue
        if source.suffix.lower() in (".py", ".pyc"):
            continue
        add_file_data(source)

for source in (PROJECT_ROOT / "dashboard").rglob("*"):
    if source.is_file():
        add_file_data(source)

add_file_data(PROJECT_ROOT / "13-loc-web.cmd", ".")
add_file_data(PROJECT_ROOT / "14-khoi-phuc-dns.cmd", ".")
add_file_data(PROJECT_ROOT / "lab" / "web-session.ps1", "lab")

hiddenimports = [
    "server.db",
    "server.lan",
    "server.app",
    "server.admin",
    "server.analytics",
    "server.backup_cleanup",
    "server.common",
    "server.event_store",
    "server.family",
    "server.lab",
    "server.mfa",
    "server.privacy",
    "server.reset_password",
    "server.seed",
    "lab",
    "lab.dns_evidence",
    "lab.measure",
    "agent.tray",
    "agent.upstream",
    "agent.runtime",
    "agent.erase",
    "agent.app_scan",
    "agent.catalog",
    "agent.check_dns",
    "agent.client_cli",
    "agent.dns",
    "agent.engine",
    "agent.groups",
    "agent.heartbeat_fallback",
    "agent.help_reader",
    "agent.http_proxy",
    "agent.lab3",
    "agent.maintenance",
    "agent.probe",
    "agent.service",
    "agent.session_guard",
    "agent.sessions",
    "agent.timebase",
    "agent.usage",
    "agent.watchdog",
    "agent.web_route",
    "agent.win_tray",
    "uvicorn",
    "uvicorn.logging",
    "uvicorn.loops.auto",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.http.h11_impl",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.protocols.websockets.websockets_impl",
    "uvicorn.lifespan.on",
    "fastapi",
    "starlette",
    "anyio",
    "anyio._backends._asyncio",
    "h11",
    "websockets",
    "cryptography",
    "dnslib",
    "psutil",
    "tldextract",
    "SQLAlchemy",
    "sqlalchemy",
    "jinja2",
    "passlib",
    "python-multipart",
    "multipart",
    "tkinter",
    "tkinter.ttk",
    "ogk_console",
]

for optional_module in (
    "win32crypt",
    "win32gui",
    "win32api",
    "win32event",
    "win32con",
    "win32process",
    "win32serviceutil",
    "servicemanager",
    "pywintypes",
):
    if package_exists(optional_module):
        hiddenimports.append(optional_module)

for package_name in (
    "server",
    "agent",
    "uvicorn",
    "fastapi",
    "starlette",
    "anyio",
    "websockets",
    "cryptography",
    "dnslib",
    "psutil",
    "tldextract",
    "sqlalchemy",
    "jinja2",
    "passlib",
):
    hiddenimports.extend(collect_existing_submodules(package_name))

hiddenimports = list(dict.fromkeys(hiddenimports + list(tld_hidden)))

analysis = Analysis(
    ["launcher.py"],
    pathex=[str(PROJECT_ROOT)],
    binaries=list(tld_bins),
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)

pyz = PYZ(analysis.pure)

exe = EXE(
    pyz,
    analysis.scripts,
    analysis.binaries,
    analysis.datas,
    [],
    name="OpenGuardKids",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    icon=str(PROJECT_ROOT / "agent" / "data" / "ogk.ico"),
)
