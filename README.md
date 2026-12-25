# WireTrace

A lightweight, native Rust Windows network mapper, port scanner, **Uni-T UT683KIT** cable logbook, and PIN-protected HTTPS LAN mobile PWA.

## Highlights

- **Ultra-Lightweight Native Desktop App (`eframe`/`egui`)**: Runs with zero browser/WebView overhead and zero CMD popups (`CREATE_NO_WINDOW`).
- **Grouped Multi-Tier Network Map**: Concentric/tiered layout (Gateway → Switches/Servers/NAS → Endpoints) with drag-to-pan, scroll-zoom, and individual node dragging.
- **5-Pass Device Fingerprinting**: Offline MAC OUI lookup, SSDP/mDNS discovery, Reverse DNS + NetBIOS (`UDP 137`), service/banner signatures, and Ping TTL OS detection with confidence scores and `"Why was this identified?"` clues.
- **Custom Port & Nickname Builder**: Define custom ports/ranges (`8123` → *Home Assistant*, `25565` → *Minecraft*), launch URLs, and quick-scan inclusion persisted in `./data/custom_ports.json`.
- **Uni-T UT683KIT Cable Logbook & Live Tracer**: 9-pin (`1–8 + G`) wiremap, 24-port switch matrix, **Pulse LED**, and `/ws/trace` **Unplug-to-Find** drop alerts.
- **Snap-to-Verify QR Stickers & Printable Blueprint**: Generate printable A4/Letter network blueprints (`GET /api/export/blueprint`) with SVG hierarchy, cable schedules, and cut-out QR stickers.
- **Fing + Wireshark Diagnostics**: `NEW` device Trust/Intruder alerts, Cameras & IoT security audit, ARP spoofing / Gateway MAC watcher, WAN jitter/loss sparkline, and multi-hop traceroute.
- **One-Button PIN-Protected HTTPS LAN Mobile PWA**: `tokio-rustls` + `rcgen` with `OsRng` 6-digit PIN, per-IP lockout, strict CSP, and AES-256-GCM + Argon2 `.wtrace` encrypted backups.

## Quick Start

```powershell
cargo test
cargo build --release
```

Double-click `target\release\wiretrace.exe` (choose **Install to Windows** for Start Menu & Taskbar search, or **Keep One-Time Use** for portable mode).

## Security

- PIN-protected HTTPS LAN (`0.0.0.0:8443`) with constant-time verification and per-IP brute-force lockout.
- All OS commands validate IPv4/IPv6 inputs via `std::net::IpAddr` and execute without shell interpolation.
- Exported blueprints and `.wtrace` vaults escape HTML/script sequences and encrypt with AES-256-GCM + Argon2.
