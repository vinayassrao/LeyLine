# Leyline

**Leyline** is a Windows latency diagnostics & route-optimization tool built specifically for **Genshin Impact**.

> **Anti-Cheat Safe Design:** Leyline never injects DLLs, hooks game APIs, or modifies game memory/packets. All detection and routing happens strictly at the OS network layer outside `GenshinImpact.exe` / `YuanShen.exe`.

## Tech Stack
- **Core Engine (`crates/leyline-engine`):** Rust (`sysinfo`, `windows-sys`, `tokio`)
- **Shared IPC Schema (`crates/leyline-shared`):** Rust (`serde`)
- **Desktop App (`src-tauri` + `src/`):** Tauri v2 + React + TypeScript + Tailwind CSS

## Development Prerequisites (Windows)
- [Rustup / Cargo](https://rustup.rs/) (`stable`)
- Node.js 20+ & `pnpm`
- C++ Linker / Windows SDK (Visual Studio Build Tools *or* MinGW-w64 / LLVM-MinGW)

## Running Locally
```powershell
pnpm install
pnpm tauri dev
```

## 8-Day Feature Roadmap
- **Day 1:** Workspace scaffold, Genshin process radar (`GenshinImpact.exe` / `YuanShen.exe`), live dashboard & system tray
- **Day 2:** Live game server locator (Windows ETW UDP flow capture + `GetExtendedTcpTable` + region/ASN mapping)
- **Day 3:** Real-time RTT, jitter, packet loss, hop-by-hop traceroute diagnostics & **Server Health Status** indicator (Green / Yellow / Red)
- **Day 4:** Local Windows QoS / DSCP priority & HoYoverse dispatch DNS benchmarking
- **Day 5:** Wintun Layer-3 virtual adapter & `/32` destination-IP split-tunneling
- **Day 6:** Rust Linux VPS relay server & encrypted UDP tunnel
- **Day 7:** Multi-node route optimizer & anti-packet-loss redundancy
- **Day 8:** Auto-boost tray mode, fail-safe route cleanup & Windows installer
