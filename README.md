# WiFi Pulse: Live Network Monitor for Older Routers (and Any LAN)

Many older ISP and budget routers (like the **TP-Link Archer VR300**) do not show live per-device speeds, latency X-rays, or website/DNS activity on screen, and their built-in Traffic Monitor often undercounts Wi-Fi devices whenever Hardware NAT is active.

**WiFi Pulse** runs silently in your Windows 11 System Tray (~55 MB RAM, 100% local, zero cloud/telemetry) and serves a live dashboard at `http://127.0.0.1:8765`.

## Two Modes: Works on Every Router

| Feature | Universal Mode (Any Router, No Password) | TP-Link Mode (Archer VR300 & Similar) |
| :--- | :---: | :---: |
| Connected Devices (IP, MAC, vendor, 24h presence) | Yes (ARP sweep) | Yes (+ 2.4G / 5G / LAN band) |
| This PC Exact Speed & Live TCP Processes | Yes | Yes |
| All-Device Website History, "Main Websites Only", 24h Mix & Live DNS | Yes | Yes (+ 1-click DHCP DNS toggle) |
| Fluctuation X-Ray (Gateway vs `1.1.1.1` Ping) & Wi-Fi PHY | Yes (auto-detects gateway) | Yes (+ VDSL2 SNR / CRC / sync) |
| Other Devices' Live Bandwidth & Per-Website Bytes | - | Yes (Hardware-NAT-proof radio counters) |

By default (`ROUTER_MODE=auto`), WiFi Pulse launches in **Universal Mode** with zero configuration. Sign in via the in-app **Router Login** dialog (or set `ROUTER_PASS` in `.env`) to unlock native router controls and auto-detect your router brand:

- **TP-Link Archer VR300 / Classic CGI** (hardware-verified: speeds, kick/ban, 1-click DHCP DNS, VDSL2)
- **ASUS / AsusWRT & Merlin (Beta):** Client list, band info, kick/ban, DHCP DNS
- **OpenWrt / GL.iNet (Beta):** Client list, Wi-Fi byte counters, kick/ban, DHCP DNS
- **NETGEAR Nighthawk / Orbi (Beta):** SOAP client list, band info, kick/ban
- **Ubiquiti UniFi OS / Controller (Beta):** Client list, byte counters, native kick & ban
- **AVM FRITZ!Box TR-064 (Beta):** Client list, WAN block/unblock
- **MikroTik RouterOS v7 (Beta):** DHCP leases, MAC firewall drop, DHCP DNS
- **Generic LAN Fallback:** Works on any router with zero password (or opens your router admin page directly)

## Key Features

- **Live "Now Doing" Activity Intelligence (`activity.py`):** Correlates recent DNS queries with rolling 30s bitrate patterns to show what each device is doing right now (e.g., `Streaming Netflix (4K/UHD)`, `Watching YouTube (HD)`, `Downloading on Steam`, `Video / Voice Call (Zoom)`, `Scrolling Reddit`) plus a **Main websites only** toggle, **24h Category Breakdown** bar, and **24-Hour Presence & Band Timeline**.
- **Per-Website Data Usage (Current & Historical):** Select any device to see an estimated per-website breakdown of **Current Speed** (DL/UL) and **Historical Usage** (`This Session`, `Today`, `Last 7 Days`, `Last 30 Days`), persisted in SQLite. *(Note: Because HTTPS encrypts everything after the domain name, network monitoring identifies the service and estimated stream quality, not specific movie titles, full URLs, or search queries.)*
- **All-Device Website & DNS Monitor (UDP + TCP/53):** Built-in async DNS forwarder (`dns_logger.py`) logs domain queries per device, blocks DoH/Private Relay opt-out canaries (`_dns.resolver.arpa`, `use-application-dns.net`, `mask.icloud.com`), and flags devices using encrypted DNS (`Encrypted DNS?`).
- **Demo Mode & Privacy Blur:** Run `python server.py --demo` (or toggle **Demo Mode** in the top bar) to preview the UI without touching your network. Toggle **Privacy Blur** to anonymize device names, MACs, IPs, SSIDs, and your WAN IP for clean screenshots.

## Quick Start (Windows & macOS)

### Option A: Native Desktop App (No Terminal Required)
- Download `WiFiPulse-Windows.zip` or `WiFiPulse-macOS.dmg` from **GitHub Releases** (built automatically via `.github/workflows/build-releases.yml`).
- Or run the native desktop window from source:
  ```powershell
  pip install -r requirements.txt
  python desktop_app.py
  ```
- Open the in-app **Setup Wizard** and click **Auto-Setup Everything (1-Click)** to configure local permissions and DNS with zero command-line steps.

### Option B: 1-Click Windows Tray & Browser Mode

1. Clone or download this repository.
2. Double-click **`setup-and-run.bat`** (creates a `.venv`, installs `requirements.txt`, starts the tray app, and opens `http://127.0.0.1:8765`).
   - **Left-click tray icon:** Open dashboard
   - **Right-click tray icon:** Open Dashboard, Pause/Resume, Reset Sessions, **Start with Windows**, or Quit

Or preview **Demo Mode** without touching your router:

```powershell
pip install -r requirements.txt
python desktop_app.py --demo
```

## Optional: TP-Link Archer VR300 / Compatible Mode

1. Copy `.env.example` to `.env`.
2. Set `ROUTER_PASS=<your_router_admin_password>` (leave `ROUTER_HOST=auto` to auto-detect your gateway).
3. Restart WiFi Pulse.

## Enabling All-Device Website Monitoring

To see which websites/services phones and TVs on your Wi-Fi are hitting:

1. **Allow LAN DNS (UDP + TCP port 53) in Windows Firewall** (run once in an **Administrator PowerShell** from the project folder):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\setup-lan-dns.ps1
   ```
2. **Set Router DHCP DNS:**
   - In TP-Link mode: select **Safe Fallback (PC -> Router)** in the dashboard under **Websites, Servers & Visit History**.
   - On any other router: open your router's DHCP settings and set **Primary DNS = `<your PC's LAN IP>`** and **Secondary DNS = `<your router IP>`**.
3. Toggle Wi-Fi off/on on your phones/devices so they pick up the new DHCP DNS immediately.

> **Why NOT use `8.8.8.8` or `1.1.1.1` as Secondary DNS?**
> Modern Android (`Private DNS: Automatic`), Windows 11, Chrome, and Edge recognize public DNS IPs like `8.8.8.8` and automatically upgrade to encrypted **DoT/DoH**, silently bypassing your local DNS monitor. Using your router IP as Secondary DNS avoids this auto-upgrade while keeping internet working if your PC sleeps.
>
> **Note on Encrypted DNS:** Devices with manually enabled custom Private DNS (DoT), browser DoH, or iCloud Private Relay still encrypt DNS off-LAN and will show an `Encrypted DNS?` badge in the device table.

## Troubleshooting

- **Firewall blocks LAN devices:** Ensure your Windows Wi-Fi/Ethernet network profile is set to **Private** (not **Public**), as `LocalSubnet` firewall rules only apply to Private/Domain profiles.
- **This PC shows "Live Servers" but no DNS timeline:** Check if your Windows Wi-Fi adapter has a hardcoded static DNS (e.g., `8.8.8.8`) instead of **Automatic (DHCP)**.
- **Router login fails in TP-Link mode:** Verify `ROUTER_HOST`, `ROUTER_USER`, and `ROUTER_PASS` in `.env`, and make sure no other browser tab is holding an exclusive admin session on older TP-Link firmware.

## License

MIT License. See [LICENSE](LICENSE).
