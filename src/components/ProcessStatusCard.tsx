import { Activity, Cpu, FolderOpen, Radar } from "lucide-react";
import type { RadarSnapshot } from "../types/leyline";
import { formatEdition, formatUptime } from "../utils/format";

interface ProcessStatusCardProps {
  radar: RadarSnapshot | null;
}

export function ProcessStatusCard({ radar }: ProcessStatusCardProps) {
  const primary = radar?.primary ?? null;

  return (
    <section className="rounded-2xl bg-slate-900/70 border border-slate-800/90 p-5 shadow-xl backdrop-blur-sm">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="flex items-center gap-4">
          <div
            className={`h-12 w-12 rounded-2xl flex items-center justify-center border ${
              primary
                ? "bg-emerald-500/15 border-emerald-400/30 text-emerald-400"
                : radar?.launcherRunning
                ? "bg-amber-500/15 border-amber-400/30 text-amber-400"
                : "bg-slate-800/80 border-slate-700 text-slate-400"
            }`}
          >
            <Radar className={`h-6 w-6 ${!primary ? "animate-pulse" : ""}`} />
          </div>

          <div>
            <div className="flex items-center gap-2.5">
              <span
                className={`h-2.5 w-2.5 rounded-full ${
                  primary
                    ? "bg-emerald-400 shadow-[0_0_10px_#34d399]"
                    : radar?.launcherRunning
                    ? "bg-amber-400"
                    : "bg-slate-500"
                }`}
              />
              <h2 className="text-base font-semibold text-white">
                {primary
                  ? "Genshin Impact Detected"
                  : radar?.launcherRunning
                  ? "HoYoPlay Launcher Open — Waiting for Game"
                  : "Waiting for Genshin Impact..."}
              </h2>
            </div>

            <p className="text-xs text-slate-400 mt-1">
              {primary
                ? formatEdition(primary.edition)
                : "Start GenshinImpact.exe or YuanShen.exe — Leyline scans automatically every 2 seconds."}
            </p>
          </div>
        </div>

        {radar && (
          <div className="text-right text-xs text-slate-500">
            <div>Engine v{radar.engineVersion}</div>
            <div>
              Last scan: {new Date(radar.scannedAtUnixMs).toLocaleTimeString()}
            </div>
          </div>
        )}
      </div>

      {primary && (
        <div className="mt-4 grid grid-cols-1 md:grid-cols-3 gap-3 pt-4 border-t border-slate-800/80">
          <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-3.5">
            <div className="flex items-center gap-2 text-xs text-slate-400 mb-1">
              <Activity className="h-3.5 w-3.5 text-cyan-400" />
              Process ID &amp; Uptime
            </div>
            <div className="text-sm font-semibold text-white">
              PID {primary.pid}
            </div>
            <div className="text-xs text-slate-400 mt-0.5">
              Running for {formatUptime(primary.uptimeSeconds)}
            </div>
          </div>

          <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-3.5">
            <div className="flex items-center gap-2 text-xs text-slate-400 mb-1">
              <Cpu className="h-3.5 w-3.5 text-cyan-400" />
              Memory Footprint
            </div>
            <div className="text-sm font-semibold text-white">
              {primary.memoryMb.toFixed(1)} MB
            </div>
            <div className="text-xs text-slate-400 mt-0.5">
              {radar?.processes.length ?? 1} active client process
            </div>
          </div>

          <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-3.5">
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
  );
}
