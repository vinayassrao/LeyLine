import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  Activity,
  Cpu,
  FolderOpen,
  Minimize2,
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wifi,
} from "lucide-react";
import type { RadarSnapshot } from "./types/leyline";

function formatUptime(totalSeconds: number): string {
  const hours = Math.floor(totalSeconds / 3600);
  const mins = Math.floor((totalSeconds % 3600) / 60);
  const secs = totalSeconds % 60;
  if (hours > 0) return `${hours}h ${mins}m ${secs}s`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

function formatEdition(edition: "global" | "china"): string {
  return edition === "global"
    ? "Global Client (GenshinImpact.exe)"
    : "CN Client (YuanShen.exe)";
}

export default function App() {
  const [snapshot, setSnapshot] = useState<RadarSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);

  const refreshNow = useCallback(async () => {
    setScanning(true);
    try {
      const next = await invoke<RadarSnapshot>("get_radar_snapshot");
      setSnapshot(next);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setScanning(false);
    }
  }, []);

  useEffect(() => {
    void refreshNow();
    const unlistenPromise = listen<RadarSnapshot>(
      "leyline://radar-snapshot",
      (event) => {
        setSnapshot(event.payload);
        setError(null);
      }
    );

    return () => {
      void unlistenPromise.then((unlisten) => unlisten());
    };
  }, [refreshNow]);

  const handleMinimizeToTray = async () => {
    try {
      await invoke("minimize_to_tray");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const primary = snapshot?.primary ?? null;

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-950 via-[#070d1f] to-slate-950 text-slate-100 p-6 flex flex-col gap-6">
      {/* Header */}
      <header className="flex items-center justify-between border-b border-slate-800/80 pb-4">
        <div className="flex items-center gap-3">
          <div className="h-10 w-10 rounded-xl bg-cyan-500/15 border border-cyan-400/30 flex items-center justify-center shadow-lg shadow-cyan-500/10">
            <Sparkles className="h-5 w-5 text-cyan-400" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-xl font-semibold tracking-tight text-white">
                Leyline
              </h1>
              <span className="text-[11px] font-medium uppercase tracking-wider px-2 py-0.5 rounded-full bg-cyan-500/15 text-cyan-300 border border-cyan-500/25">
                Day 1 · Process Radar
              </span>
            </div>
            <p className="text-xs text-slate-400">
              Genshin Impact Route &amp; Ping Booster
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2.5">
          {snapshot && (
            <div
              className={`flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg border ${
                snapshot.isElevated
                  ? "bg-emerald-500/10 border-emerald-500/25 text-emerald-300"
                  : "bg-amber-500/10 border-amber-500/25 text-amber-300"
              }`}
              title={
                snapshot.isElevated
                  ? "Running with Administrator privileges"
                  : "Standard user mode (Admin will be needed for Day 5 Wintun routing)"
              }
            >
              {snapshot.isElevated ? (
                <ShieldCheck className="h-3.5 w-3.5" />
              ) : (
                <ShieldAlert className="h-3.5 w-3.5" />
              )}
              <span>{snapshot.isElevated ? "Admin Ready" : "Standard Mode"}</span>
            </div>
          )}

          <button
            onClick={() => void refreshNow()}
            disabled={scanning}
            className="flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg bg-slate-800/80 hover:bg-slate-700/80 border border-slate-700 text-slate-200 transition disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${scanning ? "animate-spin" : ""}`} />
            Scan Now
          </button>

          <button
            onClick={() => void handleMinimizeToTray()}
            className="flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg bg-slate-800/80 hover:bg-slate-700/80 border border-slate-700 text-slate-200 transition cursor-pointer"
            title="Minimize to System Tray"
          >
            <Minimize2 className="h-3.5 w-3.5" />
            Tray
          </button>
        </div>
      </header>

      {error && (
        <div className="rounded-xl bg-rose-500/10 border border-rose-500/30 px-4 py-3 text-xs text-rose-300">
          IPC Error: {error}
        </div>
      )}

      {/* Primary Radar Status Card */}
      <section className="rounded-2xl bg-slate-900/70 border border-slate-800/90 p-6 shadow-xl backdrop-blur-sm">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            <div
              className={`h-14 w-14 rounded-2xl flex items-center justify-center border ${
                primary
                  ? "bg-emerald-500/15 border-emerald-400/30 text-emerald-400"
                  : snapshot?.launcherRunning
                  ? "bg-amber-500/15 border-amber-400/30 text-amber-400"
                  : "bg-slate-800/80 border-slate-700 text-slate-400"
              }`}
            >
              <Radar className={`h-7 w-7 ${!primary ? "animate-pulse" : ""}`} />
            </div>

            <div>
              <div className="flex items-center gap-2.5">
                <span
                  className={`h-2.5 w-2.5 rounded-full ${
                    primary
                      ? "bg-emerald-400 shadow-[0_0_10px_#34d399]"
                      : snapshot?.launcherRunning
                      ? "bg-amber-400"
                      : "bg-slate-500"
                  }`}
                />
                <h2 className="text-lg font-semibold text-white">
                  {primary
                    ? "Genshin Impact Detected"
                    : snapshot?.launcherRunning
                    ? "HoYoPlay Launcher Open — Waiting for Game"
                    : "Waiting for Genshin Impact..."}
                </h2>
              </div>

              <p className="text-sm text-slate-400 mt-1">
                {primary
                  ? formatEdition(primary.edition)
                  : "Start GenshinImpact.exe or YuanShen.exe — Leyline scans automatically every 2 seconds."}
              </p>
            </div>
          </div>

          {snapshot && (
            <div className="text-right text-xs text-slate-500">
              <div>Engine v{snapshot.engineVersion}</div>
              <div>
                Last scan:{" "}
                {new Date(snapshot.scannedAtUnixMs).toLocaleTimeString()}
              </div>
            </div>
          )}
        </div>

        {/* Detected Process Details */}
        {primary && (
          <div className="mt-6 grid grid-cols-1 md:grid-cols-3 gap-4 pt-5 border-t border-slate-800/80">
            <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-4">
              <div className="flex items-center gap-2 text-xs text-slate-400 mb-1">
                <Activity className="h-3.5 w-3.5 text-cyan-400" />
                Process ID &amp; Uptime
              </div>
              <div className="text-base font-semibold text-white">
                PID {primary.pid}
              </div>
              <div className="text-xs text-slate-400 mt-0.5">
                Running for {formatUptime(primary.uptimeSeconds)}
              </div>
            </div>

            <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-4">
              <div className="flex items-center gap-2 text-xs text-slate-400 mb-1">
                <Cpu className="h-3.5 w-3.5 text-cyan-400" />
                Memory Footprint
              </div>
              <div className="text-base font-semibold text-white">
                {primary.memoryMb.toFixed(1)} MB
              </div>
              <div className="text-xs text-slate-400 mt-0.5">
                {snapshot?.processes.length ?? 1} active client process
              </div>
            </div>

            <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-4">
              <div className="flex items-center gap-2 text-xs text-slate-400 mb-1">
                <FolderOpen className="h-3.5 w-3.5 text-cyan-400" />
                Executable Path
              </div>
              <div
                className="text-xs font-mono text-slate-200 truncate"
                title={primary.exePath ?? "Unavailable"}
              >
                {primary.exePath ?? "Requires elevated access or unavailable"}
              </div>
              <div className="text-xs text-slate-500 mt-1">
                Anti-cheat safe: zero DLL injection
              </div>
            </div>
          </div>
        )}
      </section>

      {/* Upcoming Roadmap Preview Cards */}
      <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="rounded-2xl bg-slate-900/40 border border-slate-800/60 p-5">
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-medium text-cyan-400 uppercase tracking-wider">
              Day 2 · Next Up
            </span>
            <Wifi className="h-4 w-4 text-slate-500" />
          </div>
          <h3 className="text-sm font-semibold text-slate-200">
            Active Server Locator
          </h3>
          <p className="text-xs text-slate-400 mt-1 leading-relaxed">
            Inspect Windows UDP/TCP tables for Genshin&apos;s PID to pinpoint
            the live KCP gameplay server IP, port, and datacenter region.
          </p>
        </div>

        <div className="rounded-2xl bg-slate-900/40 border border-slate-800/60 p-5">
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-medium text-slate-400 uppercase tracking-wider">
              Day 3–4
            </span>
          </div>
          <h3 className="text-sm font-semibold text-slate-200">
            Ping/Hop Radar &amp; Local QoS
          </h3>
          <p className="text-xs text-slate-400 mt-1 leading-relaxed">
            Real-time RTT, jitter, hop-by-hop traceroute, DSCP packet priority,
            and HoYoverse dispatch DNS benchmarking.
          </p>
        </div>

        <div className="rounded-2xl bg-slate-900/40 border border-slate-800/60 p-5">
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-medium text-slate-400 uppercase tracking-wider">
              Day 5–8
            </span>
          </div>
          <h3 className="text-sm font-semibold text-slate-200">
            Wintun Split-Tunnel &amp; Relay
          </h3>
          <p className="text-xs text-slate-400 mt-1 leading-relaxed">
            Route only Genshin&apos;s UDP server IP through the lowest-latency
            Rust VPS relay with anti-packet-loss redundancy.
          </p>
        </div>
      </section>
    </div>
  );
}
