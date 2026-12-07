# -*- mode: python ; coding: utf-8 -*-
import sys

block_cipher = None

datas = [
    ("static", "static"),
    ("setup-lan-dns.ps1", "."),
]

hiddenimports = [
    "uvicorn.logging",
    "uvicorn.loops",
    "uvicorn.loops.auto",
    "uvicorn.protocols",
    "uvicorn.protocols.http",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.websockets",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan",
    "uvicorn.lifespan.on",
    "routers.registry",
    "routers.tplink_vr300",
    "routers.asuswrt",
    "routers.openwrt",
    "routers.netgear",
    "routers.unifi",
    "routers.fritzbox",
    "routers.mikrotik",
    "routers.generic_lan",
    "Crypto.Cipher.AES",
    "webview",
]

a = Analysis(
    ["desktop_app.py"],
    pathex=[],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="WiFiPulse",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    uac_admin=True,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name="WiFiPulse",
)

if sys.platform == "darwin":
    app = BUNDLE(
        coll,
        name="WiFi Pulse.app",
        bundle_identifier="com.wifipulse.app",
        info_plist={
            "NSHighResolutionCapable": True,
            "LSMinimumSystemVersion": "12.0",
        },
    )
