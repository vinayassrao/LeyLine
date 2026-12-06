import { useState } from "react";
import { Activity, Crosshair, RotateCcw } from "lucide-react";
import type { LatencyMetricsSnapshot } from "../types/leyline";
import { LOSS_YELLOW_MAX_PCT, rttZoneColor } from "../utils/format";
import { PingSparkline } from "./PingSparkline";
import { ServerHealthBadge } from "./ServerHealthBadge";

interface LatencyMetricsCardProps
{
  latency: LatencyMetricsSnapshot | null;
  onSetCustomTarget: (ip: string | null) => void;
}

function StatTile({
  label,
  value,
  valueClassName = "text-lg text-white",
  valueColor,
}: {
  label: string;
  value: string;
  valueClassName?: string;
  valueColor?: string;
})
{
  return (
    <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-3">
      <div className="text-[11px] text-slate-400">{label}</div>
      <div
        className={`font-semibold mt-0.5 ${valueClassName}`}
        style={valueColor ? { color: valueColor } : undefined}
      >
        {value}
      </div>
    </div>
  );
}

export function LatencyMetricsCard({
  latency,
  onSetCustomTarget,
}: LatencyMetricsCardProps)
{
  const [customInput, setCustomInput] = useState("");

  const handleApplyCustom = (e: React.FormEvent) =>
  {
    e.preventDefault();
    const trimmed = customInput.trim();
    if (trimmed)
    {
      onSetCustomTarget(trimmed);
    }
  };

  const lossPct = latency?.packetLossPct ?? 0;
  const lossColorClass =
    lossPct > LOSS_YELLOW_MAX_PCT
      ? "text-lg text-rose-400"
      : lossPct > 0
      ? "text-lg text-amber-300"
      : "text-lg text-emerald-300";

  const minMaxValue =
    latency?.minRttMs !== null &&
    latency?.maxRttMs !== null &&
    latency !== null
      ? `${latency.minRttMs.toFixed(0)} / ${latency.maxRttMs.toFixed(0)} ms`
      : "—";

  return (
    <section className="rounded-2xl bg-slate-900/70 border border-slate-800/90 p-5 shadow-xl flex flex-col gap-4">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5 flex-wrap">
            <Activity className="h-4 w-4 text-cyan-400" />
            <h3 className="text-sm font-semibold text-white">
              Live Latency, Jitter &amp; Server Health
            </h3>
            {latency && (
              <ServerHealthBadge
                health={latency.health}
                reason={latency.healthReason}
              />
            )}
          </div>
          <p className="text-xs text-slate-400 mt-1">
            {latency?.targetIp
              ? `${latency.targetLabel ?? "Target"} · ${latency.targetIp} — ${latency.healthReason}`
              : latency?.healthReason ?? "Waiting for active Genshin server..."}
          </p>
        </div>

        <form onSubmit={handleApplyCustom} className="flex items-center gap-2">
          <input
            type="text"
            value={customInput}
            onChange={(e) => setCustomInput(e.target.value)}
            placeholder="Test IP (e.g. 1.1.1.1)"
            className="w-40 text-xs px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
          />
          <button
            type="submit"
            className="flex items-center gap-1 text-xs font-medium px-2.5 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/30 text-cyan-300 transition cursor-pointer"
          >
            <Crosshair className="h-3.5 w-3.5" />
            Pin IP
          </button>
          {latency?.isCustomTarget && (
            <button
              type="button"
              onClick={() =>
              {
                setCustomInput("");
                onSetCustomTarget(null);
              }}
              className="flex items-center gap-1 text-xs font-medium px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300 transition cursor-pointer"
              title="Revert to auto-detected Genshin server"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Auto
            </button>
          )}
        </form>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        <StatTile
          label="Current Ping"
          value={
            latency?.currentRttMs !== null &&
            latency?.currentRttMs !== undefined
              ? `${latency.currentRttMs.toFixed(1)} ms`
              : "—"
          }
          valueColor={
            latency?.currentRttMs !== null &&
            latency?.currentRttMs !== undefined
              ? rttZoneColor(latency.currentRttMs)
              : undefined
          }
        />
        <StatTile
          label="Average"
          value={
            latency?.avgRttMs !== null && latency?.avgRttMs !== undefined
              ? `${latency.avgRttMs.toFixed(1)} ms`
              : "—"
          }
        />
        <StatTile
          label="Min / Max"
          value={minMaxValue}
          valueClassName="text-sm text-white mt-1"
        />
        <StatTile
          label="Jitter"
          value={
            latency?.jitterMs !== null && latency?.jitterMs !== undefined
              ? `${latency.jitterMs.toFixed(1)} ms`
              : "—"
          }
        />
        <StatTile
          label="Packet Loss"
          value={latency ? `${lossPct.toFixed(1)}%` : "0.0%"}
          valueClassName={lossColorClass}
        />
      </div>

      <PingSparkline samples={latency?.recentSamples ?? []} />
    </section>
  );
}
