# cflan — Cloudflare Workers Virtual LAN

A lightweight, low-latency **Virtual LAN (VLAN)** for Windows LAN gaming powered by **Cloudflare Workers + Durable Objects** (free tier) and a native **Go + Wintun** client.

## Features (v1.3.0)

- **Static Deterministic Virtual IPs:** Each device gets a deterministic IP in `10.66.0.10–250` derived from its `clientId` (or pass `--ip 10.66.0.x`), so friends **never swap IPs** across reconnects or restarts.
- **Clean Cloudflare IP Support (Opt-in):** Uses standard DNS by default for maximum stability; optionally pass `--scan` to probe Cloudflare edge IPs or `--cf-ip <ip>` to pin a known good IP, and detects stalled sockets in **12 seconds** instead of waiting 26s for Windows TCP timeouts.
- **Custom Domain Ready:** Supports both `*.workers.dev` and your own Cloudflare Custom Domain (`--url https://lan.yourdomain.com`).
- **OS Noise Filtering & Windows Firewall Auto-Setup:** Filters out Windows IGMP/mDNS/SSDP/APIPA chatter, sets `cflan0` metric to `5`, and marks the adapter `Private` so LAN games and ICMP pings aren't blocked.
- **Duplicate & Stale Peer Cleanup:** Evicts inactive/zombie connections within 6–10 seconds and replaces stale same-device sessions immediately (also supports `--reset` to clear a room on connect).
- **Live Terminal Dashboard & Peer Ping:** Colorized TUI showing your virtual IP, active Cloudflare edge IP/colo, reconnect counter, traffic stats, connected devices, and real-time **end-to-end ping to every peer**.
- **Interactive Hotkeys:** `[P]` Ping all peers, `[1-9]` Ping a specific device (4x burst with loss/min/avg/max), `[C]` Copy your virtual IP, `[R]` Switch edge IP & reconnect, `[Q]` / `Ctrl+C` Quit.
- **GitHub Actions CI/CD:** Automatically tests, builds `cflan.exe`, and publishes GitHub Releases on every `v*` tag.

## Architecture

- **Server (`worker/`)**: Cloudflare Worker + SQLite-backed Durable Object (`LanSwitch`) using the WebSocket Hibernation API. Routes raw IPv4 packets in binary frames (`10.66.0.0/24`) with zero JSON overhead on the packet path and a European `locationHint` (`eeur`).
- **Client (`client/`)**: Single-file Windows CLI (`cflan.exe`) written in Go with embedded `wintun.dll` (the WireGuard virtual network adapter).
- **CLI Wrapper (`bin/cflan.js`)**: Install or run directly via `npm` / `npx` from GitHub.

---

## 1. Deploy the Cloudflare Worker (Free Tier)

Requirements: Node.js 18+ and a free Cloudflare account.

1. Create a Cloudflare API Token using the **Edit Cloudflare Workers** template (`My Profile -> API Tokens -> Create Token`).
2. Run the automated deployment script:

```powershell
.\scripts\deploy-worker.ps1
```

Or manually:

```powershell
cd worker
npm install
$env:CLOUDFLARE_API_TOKEN="your_token"
$env:CLOUDFLARE_ACCOUNT_ID="your_account_id"
npx wrangler deploy
```

> **Optional:** To lock your Worker to a single server-wide password:
> ```powershell
> npx wrangler secret put ROOM_PASSWORD
> ```
> Even without `ROOM_PASSWORD`, rooms are isolated by a SHA-256 hash of the password each player enters.

---

## 2. Install & Run the Windows Client

> **Important:** Run PowerShell or Windows Terminal **as Administrator** (required to create the `cflan0` Wintun virtual adapter).

### Option A: Run via `npx` / `npm` (Node.js)

```powershell
npx github:ImFardad/cflan
```

Or install globally:

```powershell
npm install -g github:ImFardad/cflan
cflan
```

### Option B: Direct `.exe` (No Node.js required for friends)

1. Download `cflan.exe` from the [Releases](https://github.com/ImFardad/cflan/releases) page.
2. Right-click Terminal / PowerShell -> **Run as Administrator**, then run:

```powershell
.\cflan.exe
```

You will only be asked for:
- **Worker URL** (e.g. `https://cflan-switch.your-subdomain.workers.dev`)
- **Room Password**

You can also pass them as flags:

```powershell
.\cflan.exe --url https://cflan-switch.your-subdomain.workers.dev --password mysecret --name MyPC
```

---

## 3. Playing LAN Games

1. Every player runs `cflan` with the same **Worker URL** and **Room Password**.
2. Each player gets a virtual IP (`10.66.0.1`, `10.66.0.2`, ...) displayed in the terminal table along with real-time ping to the Worker.
3. One player hosts the game; others join via **Direct Connect** using the host's `10.66.0.x` IP.
4. If a friend cannot connect, allow the game through **Windows Defender Firewall** (Private/Public networks).

---

## راهنمای سریع (فارسی)

1. پنجره **PowerShell** یا **Terminal** رو با دسترسی **Run as Administrator** باز کن.
2. با دستور زیر اجراش کن (یا فایل `cflan.exe` رو از بخش Releases دانلود کن):
   ```powershell
   npx github:ImFardad/cflan
   ```
3. آدرس ورکر و رمز اتاق رو وارد کن. به هر سیستم یک IP مثل `10.66.0.1` و `10.66.0.2` داده می‌شه و لیست دستگاه‌ها و پینگ رو می‌بینی.
4. توی بازی یک نفر Host بشه و بقیه با **Direct Connect** به IP اون نفر وصل بشن.
