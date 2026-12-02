import { useState } from "react";
import { Gauge, RefreshCw, ShieldAlert, ShieldCheck, Trash2, Zap } from "lucide-react";
import type { QosPolicyStatus } from "../types/leyline";

interface QosPriorityCardProps
{
  qos: QosPolicyStatus | null;
  busy: boolean;
  onEnableQos: (dscpValue: number) => void;
  onDisableQos: () => void;
  onRefreshQos: () => void;
}

const DSCP_PRESETS: Array<{ value: number; label: string }> = [
  { value: 46, label: "DSCP 46 · EF (Recommended)" },
  { value: 40, label: "DSCP 40 · CS5 (Low Latency)" },
  { value: 34, label: "DSCP 34 · AF41 (Interactive)" },
];

export function QosPriorityCard({
  qos,
  busy,
  onEnableQos,
  onDisableQos,
  onRefreshQos,
}: QosPriorityCardProps)
{
  const [selectedDscp, setSelectedDscp] = useState<number>(46);

  const isElevated = qos?.isElevated ?? false;
  const isEnabled = qos?.enabled ?? false;
  const isSupported = qos?.supported ?? true;

  return (
    <section className="rounded-2xl bg-slate-900/70 border border-slate-800/90 p-5 shadow-xl">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 mb-3">
        <div>
          <div className="flex items-center gap-2 flex-wrap">
            <Gauge className="h-4 w-4 text-cyan-400" />
            <h3 className="text-sm font-semibold text-white">
              Local Windows QoS / DSCP Traffic Priority
            </h3>
            <span
              className={`inline-flex items-center gap-1.5 text-[11px] font-medium px-2.5 py-0.5 rounded-full border ${
                isEnabled
                  ? "bg-emerald-500/15 border-emerald-500/35 text-emerald-300"
                  : !isElevated
                  ? "bg-amber-500/15 border-amber-500/35 text-amber-300"
                  : "bg-slate-800/80 border-slate-700 text-slate-300"
              }`}
            >
              {isEnabled ? (
                <ShieldCheck className="h-3 w-3" />
              ) : !isElevated ? (
                <ShieldAlert className="h-3 w-3" />
              ) : null}
              {isEnabled
                ? `Active · DSCP ${qos?.dscpValue ?? 46}`
                : !isElevated
                ? "Admin Needed"
                : "Inactive"}
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            {qos?.detail ??
              "Tags GenshinImpact.exe and YuanShen.exe outbound traffic in Windows pacer.sys with zero game injection."}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={selectedDscp}
            onChange={(e) => setSelectedDscp(Number(e.target.value))}
            disabled={busy || !isSupported}
            className="text-xs rounded-lg bg-slate-950/80 border border-slate-700 px-2.5 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500/60"
            aria-label="DSCP Priority Profile"
          >
            {DSCP_PRESETS.map((preset) => (
              <option key={preset.value} value={preset.value}>
                {preset.label}
              </option>
            ))}
          </select>

          <button
            onClick={() => onEnableQos(selectedDscp)}
            disabled={busy || !isElevated || !isSupported}
            title={
              isElevated
                ? "Apply Windows NetQosPolicy DSCP marking for Genshin Impact"
                : "Run Leyline as Administrator to write Windows QoS policies"
            }
            className="flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-200 transition disabled:opacity-45 cursor-pointer"
          >
            <Zap className="h-3.5 w-3.5" />
            {isEnabled ? "Re-Apply QoS" : "Enable QoS"}
          </button>

          {isEnabled && (
            <button
              onClick={onDisableQos}
              disabled={busy || !isElevated}
              className="flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-rose-300 transition disabled:opacity-45 cursor-pointer"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Disable
            </button>
          )}

          <button
            onClick={onRefreshQos}
            disabled={busy}
            title="Re-check Windows NetQosPolicy status"
            className="flex items-center gap-1.5 text-xs font-medium px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 transition disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
          </button>
        </div>
      </div>

      {qos && qos.activePolicies.length > 0 && (
        <div className="mt-3 pt-3 border-t border-slate-800/80 flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
          <span>Active OS Rules:</span>
          {qos.activePolicies.map((name) => (
            <span
              key={name}
              className="font-mono px-2 py-0.5 rounded bg-slate-950/70 border border-slate-800 text-emerald-300"
            >
              {name}
            </span>
          ))}
        </div>
      )}
    </section>
  );
}
