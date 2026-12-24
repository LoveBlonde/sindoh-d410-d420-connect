# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_all

ctk_datas, ctk_binaries, ctk_hiddenimports = collect_all("customtkinter")

# 1. Main Installer Wizard GUI (requires admin for printer/firewall/policy setup)
a_gui = Analysis(
    ["main.py"],
    pathex=[],
    binaries=ctk_binaries,
    datas=ctk_datas,
    hiddenimports=ctk_hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz_gui = PYZ(a_gui.pure)
exe_gui = EXE(
    pyz_gui,
    a_gui.scripts,
    [],
    exclude_binaries=True,
    name="D410-D420-Connect",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    uac_admin=True,
    version="version_info.txt",
)

# 2. Lightweight Background Scan Receiver Agent (non-admin: runs directly on login without VBS/wscript!)
a_agent = Analysis(
    ["core/ftp_scan_server.py"],
    pathex=[],
    binaries=[],
    datas=[],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "customtkinter", "_tkinter"],
    noarchive=False,
)
pyz_agent = PYZ(a_agent.pure)
exe_agent = EXE(
    pyz_agent,
    a_agent.scripts,
    [],
    exclude_binaries=True,
    name="SindohScanAgent",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    uac_admin=False,
    version="version_info_agent.txt",
)

# 3. Standalone Non-Admin MFP Admin Page Viewer (Built-in XSLT Reverse Proxy, zero UAC prompt!)
a_viewer = Analysis(
    ["admin_viewer.py"],
    pathex=[],
    binaries=ctk_binaries,
    datas=ctk_datas,
    hiddenimports=ctk_hiddenimports + ["lxml.etree", "lxml._elementpath"],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz_viewer = PYZ(a_viewer.pure)
exe_viewer = EXE(
    pyz_viewer,
    a_viewer.scripts,
    [],
    exclude_binaries=True,
    name="SindohAdminViewer",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    uac_admin=False,
    version="version_info_viewer.txt",
)

coll = COLLECT(
    exe_gui,
    a_gui.binaries,
    a_gui.datas,
    exe_agent,
    a_agent.binaries,
    a_agent.datas,
    exe_viewer,
    a_viewer.binaries,
    a_viewer.datas,
    strip=False,
    upx=False,
    name="D410-D420-Connect",
)
