# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_all

tld_datas, tld_bins, tld_hidden = collect_all("tldextract")

hidden = [
    "win32timezone",
    "win32crypt",
    "win32api",
    "win32con",
    "win32gui",
    "win32process",
    "win32event",
    "pywintypes",
    "servicemanager",
    "win32service",
    "win32serviceutil",
    "psutil",
    "tkinter",
    "tkinter.ttk",
    "tkinter.scrolledtext",
    "winsound",
    "ogk_console",
    "agent.lab3",
    "agent.tray",
    "agent.maintenance",
    "agent.runtime",
    "agent.app_scan",
    "agent.erase",
    "agent.catalog",
    "agent.dns",
    "agent.http_proxy",
    "agent.engine",
    "agent.groups",
    "agent.heartbeat_fallback",
    "agent.help_reader",
    "agent.probe",
    "agent.sessions",
    "agent.session_guard",
    "agent.timebase",
    "agent.upstream",
    "agent.usage",
    "agent.watchdog",
    "agent.web_route",
    "agent.win_tray",
] + tld_hidden

datas = [("agent/data", "agent/data")] + tld_datas

svc_a = Analysis(
    ["agent/service.py"],
    pathex=[SPECPATH],
    binaries=tld_bins,
    datas=datas,
    hiddenimports=hidden,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)

cli_a = Analysis(
    ["agent/client_cli.py"],
    pathex=[SPECPATH],
    binaries=[],
    datas=datas,
    hiddenimports=hidden,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)

svc_pyz = PYZ(svc_a.pure)
cli_pyz = PYZ(cli_a.pure)

svc_exe = EXE(
    svc_pyz,
    svc_a.scripts,
    [],
    exclude_binaries=True,
    name="OGKService",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
)

cli_exe = EXE(
    cli_pyz,
    cli_a.scripts,
    [],
    exclude_binaries=True,
    name="OGKAgent",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
)

coll = COLLECT(
    svc_exe,
    svc_a.binaries,
    svc_a.datas,
    cli_exe,
    cli_a.binaries,
    cli_a.datas,
    strip=False,
    upx=False,
    name="OGKService",
)
