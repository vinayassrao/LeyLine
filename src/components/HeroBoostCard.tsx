import {
  Activity,
  ArrowDownRight,
  ArrowUpRight,
  Power,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from "lucide-react";
import type {
  AutoBoostState,
  AutoBoostStatus,
  DiscoveredEndpoint,
  RelayTunnelStatus,
  ServerHealthStatus,
} from "../types/leyline";
import { HEALTH_STYLES } from "../utils/format";

interface HeroBoostCardProps
{
  autoBoost: AutoBoostStatus | null;
  relay: RelayTunnelStatus | null;
  server: DiscoveredEndpoint | null;
  gameDetected: boolean;
  health: ServerHealthStatus;
  busy: boolean;
  onToggleAutoBoost: (enabled: boolean) => void;
  onConnectBest: () => void;
  onDisconnectRelay: () => void;
}

function stateBadge(state: AutoBoostState): { label: string; className: string }
{
  switch (state)
  {
    case "boosting":
      return {
        label: "Boosting Active",
        className:
          "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
      };
    case "waiting_for_game":
      return {
        label: "Armed · Waiting",
        className: "bg-cyan-500/15 text-cyan-300 border-cyan-500/30",
      };
    case "exit_debouncing":
      return {
        label: "Exit Debounce",
        className: "bg-amber-500/15 text-amber-300 border-amber-500/30",
      };
    case "fail_open":
      return {
        label: "Fail-Open Active",
        className: "bg-rose-500/15 text-rose-300 border-rose-500/30",
      };
    default:
      return {
        label: "Auto-Boost Off",
        className: "bg-slate-800/80 text-slate-300 border-slate-700",
      };
  }
}

export function HeroBoostCard({
  autoBoost,
  relay,
  server,
  gameDetected,
  health,
  busy,
  onToggleAutoBoost,
  onConnectBest,
  onDisconnectRelay,
}: HeroBoostCardProps)
{
  const enabled = autoBoost?.enabled ?? false;
  const state = autoBoost?.state ?? "off";
  const badge = stateBadge(state);
  const directMs = autoBoost?.directBaselineRttMs ?? null;
  const tunneledMs = autoBoost?.tunneledRttMs ?? null;
  const deltaMs = autoBoost?.pingDeltaMs ?? null;
  const relayConnected = relay?.state === "connected";
  const healthStyle = HEALTH_STYLES[health];

  return (
    <section className="rounded-2xl bg-gradient-to-br from-slate-900/95 via-[#0b152a] to-slate-900/90 border border-cyan-500/20 p-5 shadow-xl shadow-slate-950/50">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2.5 flex-wrap">
            <div className="h-9 w-9 rounded-xl bg-cyan-500/15 border border-cyan-400/30 flex items-center justify-center">
              <Zap className="h-5 w-5 text-cyan-300" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-base font-semibold text-white">
                  Leyline Auto-Boost
                </h2>
                <span
                  className={`text-[11px] font-medium px-2 py-0.5 rounded-full border ${badge.className}`}
                >
                  {badge.label}
                </span>
              </div>
              <p className="text-xs text-slate-400">
                {autoBoost?.detail ??
                  "Arm Auto-Boost to prioritize DSCP 46, select the fastest relay, and manage /32 routes automatically."}
              </p>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            onClick={() => onToggleAutoBoost(!enabled)}
            disabled={busy}
            className={`flex items-center gap-2 text-xs font-semibold px-4 py-2 rounded-xl border transition cursor-pointer disabled:opacity-50 ${
              enabled
                ? "bg-emerald-500/20 hover:bg-emerald-500/30 border-emerald-400/40 text-emerald-200"
                : "bg-cyan-500/15 hover:bg-cyan-500/25 border-cyan-400/35 text-cyan-200"
            }`}
          >
            <Power className="h-4 w-4" />
            {enabled ? "Auto-Boost: ON" : "Enable Auto-Boost"}
          </button>

          {relayConnected ? (
            <button
              onClick={onDisconnectRelay}
              disabled={busy}
              className="flex items-center gap-1.5 text-xs font-medium px-3.5 py-2 rounded-xl bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/35 text-rose-200 transition cursor-pointer disabled:opacity-50"
            >
              Disconnect Relay
            </button>
          ) : (
            <button
              onClick={onConnectBest}
              disabled={busy}
              className="flex items-center gap-1.5 text-xs font-medium px-3.5 py-2 rounded-xl bg-slate-800/90 hover:bg-slate-700/90 border border-slate-700 text-slate-100 transition cursor-pointer disabled:opacity-50"
            >
              <Activity className="h-3.5 w-3.5 text-cyan-300" />
              Connect Best Relay
            </button>
          )}
        </div>
      </div>

      <div className="mt-4 grid grid-cols-1 md:grid-cols-4 gap-3">
        <div className="rounded-xl bg-slate-950/60 border border-slate-800/80 p-3.5">
          <p className="text-[11px] uppercase tracking-wider text-slate-400">
            Direct Baseline (NIC)
          </p>
          <p className="mt-1 text-xl font-mono font-semibold text-slate-100">
            {directMs !== null ? `${directMs.toFixed(1)} ms` : "—"}
          </p>
          <p className="mt-0.5 text-[11px] text-slate-500">
            Physical adapter pinned probe
          </p>
        </div>

        <div className="rounded-xl bg-slate-950/60 border border-slate-800/80 p-3.5">
          <p className="text-[11px] uppercase tracking-wider text-slate-400">
            Tunneled Relay RTT
          </p>
          <p className="mt-1 text-xl font-mono font-semibold text-cyan-300">
            {tunneledMs !== null ? `${tunneledMs.toFixed(1)} ms` : "—"}
          </p>
          <p className="mt-0.5 text-[11px] text-slate-500">
            {relayConnected
              ? relay?.endpoint ?? "Encrypted relay active"
              : "Relay standby"}
          </p>
        </div>

        <div className="rounded-xl bg-slate-950/60 border border-slate-800/80 p-3.5">
          <p className="text-[11px] uppercase tracking-wider text-slate-400">
            Live Ping Delta
          </p>
          <div className="mt-1 flex items-center gap-1.5">
            {deltaMs !== null ? (
              deltaMs >= 0 ? (
                <>
                  <ArrowDownRight className="h-5 w-5 text-emerald-400" />
                  <span className="text-xl font-mono font-semibold text-emerald-300">
                    -{deltaMs.toFixed(1)} ms
                  </span>
                </>
              ) : (
                <>
                  <ArrowUpRight className="h-5 w-5 text-amber-400" />
                  <span className="text-xl font-mono font-semibold text-amber-300">
                    +{Math.abs(deltaMs).toFixed(1)} ms
                  </span>
                </>
              )
            ) : (
              <span className="text-xl font-mono font-semibold text-slate-400">
                —
              </span>
            )}
          </div>
          <p className="mt-0.5 text-[11px] text-slate-500">
            {deltaMs === null
              ? "Connect a relay to compare"
              : deltaMs >= 0
              ? "Faster via Leyline relay"
              : "Direct path currently faster"}
          </p>
        </div>

        <div className="rounded-xl bg-slate-950/60 border border-slate-800/80 p-3.5">
          <p className="text-[11px] uppercase tracking-wider text-slate-400">
            Game Server Status
          </p>
          <div className="mt-1 flex items-center gap-1.5">
            {gameDetected ? (
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
            ) : (
              <ShieldAlert className="h-4 w-4 text-slate-400" />
            )}
            <span className={`text-sm font-semibold ${healthStyle.icon}`}>
              {server
                ? `${server.geo.region.toUpperCase()} · ${
                    server.geo.city ?? "Active"
                  }`
                : gameDetected
                ? "Locating UDP..."
                : "Game Offline"}
            </span>
          </div>
          <p className="mt-0.5 text-[11px] text-slate-500 font-mono truncate">
            {server
              ? `${server.remoteAddr}:${server.remotePort}`
              : autoBoost?.activeBoostIp
              ? `Boosted: ${autoBoost.activeBoostIp}/32`
              : "OS/network layer only"}
          </p>
        </div>
      </div>
    </section>
  );
}
