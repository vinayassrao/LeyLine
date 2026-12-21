import {
  Minimize2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wifi,
  WifiOff,
} from "lucide-react";
import type { ServerHealthStatus } from "../types/leyline";
import { HEALTH_STYLES, healthFromPing } from "../utils/format";

interface HeaderBarProps
{
  isElevated: boolean | null;
  scanning: boolean;
  currentRttMs: number | null;
  health: ServerHealthStatus;
  healthReason?: string;
  onScanNow: () => void;
  onMinimizeToTray: () => void;
}

export function HeaderBar({
  isElevated,
  scanning,
  currentRttMs,
  health,
  healthReason,
  onScanNow,
  onMinimizeToTray,
}: HeaderBarProps)
{
  const networkStatus = healthFromPing(currentRttMs, health);
  const networkStyle = HEALTH_STYLES[networkStatus];
  const isDisconnected = networkStatus === "red" && currentRttMs === null;

  return (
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
              Day 7 · Multi-Path &amp; Tetrys FEC
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Genshin Impact Route &amp; Ping Booster
          </p>
        </div>
      </div>

      <div className="flex items-center gap-2.5">
        <div
          className={`flex items-center gap-1.5 text-xs font-medium px-1 transition-colors ${networkStyle.icon}`}
          title={healthReason ?? "Waiting for latency probes"}
        >
          {isDisconnected ? (
            <WifiOff className="h-4 w-4" />
          ) : (
            <Wifi className="h-4 w-4" />
          )}
          <span className="font-mono">
            {currentRttMs !== null ? `${currentRttMs.toFixed(0)} ms` : "-- ms"}
          </span>
        </div>

        {isElevated !== null && (
          <div
            className={`flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg border ${
              isElevated
                ? "bg-emerald-500/10 border-emerald-500/25 text-emerald-300"
                : "bg-amber-500/10 border-amber-500/25 text-amber-300"
            }`}
            title={
              isElevated
                ? "Running with Administrator privileges (ETW UDP capture enabled)"
                : "Run as Administrator to enable ETW UDP gameplay server capture"
            }
          >
            {isElevated ? (
              <ShieldCheck className="h-3.5 w-3.5" />
            ) : (
              <ShieldAlert className="h-3.5 w-3.5" />
            )}
            <span>{isElevated ? "Admin · ETW Ready" : "Standard Mode"}</span>
          </div>
        )}

        <button
          onClick={onScanNow}
          disabled={scanning}
          className="flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg bg-slate-800/80 hover:bg-slate-700/80 border border-slate-700 text-slate-200 transition disabled:opacity-50 cursor-pointer"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${scanning ? "animate-spin" : ""}`} />
          Scan Now
        </button>

        <button
          onClick={onMinimizeToTray}
          className="flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg bg-slate-800/80 hover:bg-slate-700/80 border border-slate-700 text-slate-200 transition cursor-pointer"
          title="Minimize to System Tray"
        >
          <Minimize2 className="h-3.5 w-3.5" />
          Tray
        </button>
      </div>
    </header>
  );
}
