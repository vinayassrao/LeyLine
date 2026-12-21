# Leyline

**Leyline** is a Windows latency diagnostics & route-optimization tool built specifically for **Genshin Impact**.

> **Anti-Cheat Safe Design:** Leyline never injects DLLs, hooks game APIs, or modifies game memory/packets. All detection and routing happens strictly at the OS network layer outside `GenshinImpact.exe` / `YuanShen.exe`.

## Tech Stack
- **Core Engine (`crates/leyline-engine`):** Rust (`sysinfo`, `windows-sys`, `serde`, `serde_json`)
- **Wire Protocol (`crates/leyline-protocol`):** Rust (`chacha20poly1305`, `sha2`, `getrandom`, RFC 6479 replay window, QUIC/MASQUE stealth header masking)
- **Linux VPS Relay (`crates/leyline-relay`):** Rust (`recvmmsg`/`sendmmsg`, `UDP_SEGMENT` GSO, `tc cake diffserv4`, userspace L3↔L4 UDP NAT)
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
*(Run from an **Administrator** terminal to enable Windows ETW UDP flow capture and OS QoS policy creation.)*

## 8-Day Feature Roadmap
- **Day 1 (Done):** Workspace scaffold, Genshin process radar (`GenshinImpact.exe` / `YuanShen.exe`), live dashboard & system tray
- **Day 2 (Done):** Live game server locator (Windows ETW UDP flow capture + `GetExtendedTcpTable` + region/ASN mapping + NAT64 unwrapping)
- **Day 3 (Done):** Real-time RTT, jitter, packet loss, hop-by-hop traceroute diagnostics, Companion TCP/TTL fallback & **Server Health Status** indicator (Green / Yellow / Red)
- **Day 4 (Done):** Local Windows QoS / DSCP priority (`NetQosPolicy`) & uncached RFC 1035 HoYoverse dispatch DNS benchmarking
- **Day 5 (Done):** Anti-cheat-safe `Wintun` Layer-3 virtual adapter, `/32` split-tunneling (`CreateIpForwardEntry2`), `464XLAT` metric precedence & `IP_UNICAST_IF` loop guard
- **Day 6 (Done):** Rust Linux VPS relay server (`ChaCha20-Poly1305` UDP + `recvmmsg`/GSO + `tc cake`) & optional stealth profile (`MASQUE` / `AmneziaWG`-style)
- **Day 7 (Done):** Multi-node route optimizer, Paris-flow relay probing, causal sliding-window FEC (`Tetrys`) & conditional dual-path packet duplication
- **Day 8 (Done):** Auto-boost tray mode, fail-safe route cleanup (`state.json` + `--cleanup`), full tabbed UI overhaul, licensing & third-party compliance (`LICENSE` + `THIRD_PARTY_NOTICES.txt`), and NSIS Windows installer hook (`docs/RELEASE_AND_SIGNING.md`)
