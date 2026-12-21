import {
  FileText,
  RotateCcw,
  ShieldCheck,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import type { DiagnosticsSnapshot } from "../types/leyline";

interface SettingsViewProps
{
  snapshot: DiagnosticsSnapshot | null;
  busy: boolean;
  resetMessage: string | null;
  onResetNetwork: () => void;
}

export function SettingsView({
  snapshot,
  busy,
  resetMessage,
  onResetNetwork,
}: SettingsViewProps)
{
  const autoBoost = snapshot?.autoBoost ?? null;
  const split = snapshot?.splitTunnel ?? null;
  const isElevated = snapshot?.locator.radar.isElevated ?? false;

  return (
    <div className="flex flex-col gap-5">
      <section className="rounded-2xl bg-slate-900/75 border border-slate-800/80 p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-base font-semibold text-white flex items-center gap-2">
              <RotateCcw className="h-4 w-4 text-rose-300" />
              Fail-Safe Network Recovery
            </h2>
            <p className="text-xs text-slate-400 max-w-2xl">
              Leyline persists active `/32` routes and QoS policies atomically
              to `%LOCALAPPDATA%\Leyline\state.json` before modifying Windows
              routing tables. Use Reset Network if you ever want to immediately
              drop all routes, sweep `LeylineTun`, remove DSCP policies, and
              clear the journal.
            </p>
          </div>
          <button
            onClick={onResetNetwork}
            disabled={busy}
            className="flex items-center gap-2 text-xs font-semibold px-4 py-2 rounded-xl bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-200 transition cursor-pointer disabled:opacity-50"
          >
            <RotateCcw className={`h-4 w-4 ${busy ? "animate-spin" : ""}`} />
            Reset Network
          </button>
        </div>

        {resetMessage && (
          <div className="mt-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 px-3.5 py-2.5 text-xs text-emerald-200 font-mono">
            {resetMessage}
          </div>
        )}

        <div className="mt-4 grid grid-cols-1 md:grid-cols-4 gap-3">
          <div className="rounded-xl bg-slate-950/60 border border-slate-800/80 p-3">
            <p className="text-[11px] uppercase tracking-wider text-slate-400">
              Route Swaps
            </p>
            <p className="mt-1 text-lg font-mono font-semibold text-slate-100">
              {autoBoost?.routeSwaps ?? 0}
            </p>
            <p className="text-[11px] text-slate-500">
              Atomic mid-session /32 swaps
            </p>
          </div>
          <div className="rounded-xl bg-slate-950/60 border border-slate-800/80 p-3">
            <p className="text-[11px] uppercase tracking-wider text-slate-400">
              Fail-Open Events
            </p>
            <p className="mt-1 text-lg font-mono font-semibold text-slate-100">
              {autoBoost?.failOpenCount ?? 0}
            </p>
            <p className="text-[11px] text-slate-500">
              Auto-reverted to ISP on error
            </p>
          </div>
          <div className="rounded-xl bg-slate-950/60 border border-slate-800/80 p-3">
            <p className="text-[11px] uppercase tracking-wider text-slate-400">
              Wintun Driver
            </p>
            <p className="mt-1 text-sm font-semibold flex items-center gap-1.5">
              {split?.driverAvailable ? (
                <span className="text-emerald-300 flex items-center gap-1">
                  <ShieldCheck className="h-4 w-4" /> Loaded
                </span>
              ) : (
                <span className="text-amber-300 flex items-center gap-1">
                  <ShieldAlert className="h-4 w-4" /> Missing
                </span>
              )}
            </p>
            <p className="text-[11px] text-slate-500">
              MTU {split?.mtu ?? 1320} B · Metric {split?.interfaceMetric ?? 5}
            </p>
          </div>
          <div className="rounded-xl bg-slate-950/60 border border-slate-800/80 p-3">
            <p className="text-[11px] uppercase tracking-wider text-slate-400">
              Privileges
            </p>
            <p className="mt-1 text-sm font-semibold text-slate-100">
              {isElevated ? "Administrator" : "Standard User"}
            </p>
            <p className="text-[11px] text-slate-500">
              {isElevated
                ? "ETW, QoS & Wintun enabled"
                : "Elevate for routing & ETW"}
            </p>
          </div>
        </div>
      </section>

      <section className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="rounded-2xl bg-slate-900/75 border border-slate-800/80 p-5 space-y-2">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <Terminal className="h-4 w-4 text-cyan-300" />
            Headless CLI &amp; Uninstaller Hook
          </h3>
          <p className="text-xs text-slate-400">
            The NSIS uninstaller automatically invokes headless cleanup before
            removing files. You can also run it manually from an elevated
            terminal:
          </p>
          <pre className="rounded-xl bg-slate-950 border border-slate-800 px-3 py-2 text-[11px] font-mono text-cyan-200 overflow-x-auto">
            leyline-desktop.exe --cleanup
          </pre>
        </div>

        <div className="rounded-2xl bg-slate-900/75 border border-slate-800/80 p-5 space-y-2">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <FileText className="h-4 w-4 text-emerald-300" />
            Licensing &amp; Compliance
          </h3>
          <p className="text-xs text-slate-400">
            Distributed under a{" "}
            <span className="text-slate-200 font-medium">
              Proprietary Commercial EULA (All Rights Reserved)
            </span>
            . Uses zero GPL/AGPL crates and bundles the official signed{" "}
            <code className="text-cyan-300">wintun.dll</code> with verbatim{" "}
            <code className="text-cyan-300">WINTUN_LICENSE.txt</code>{" "}
            attribution.
          </p>
          <p className="text-[11px] text-slate-500">
            See <code className="text-slate-300">LICENSE</code>,{" "}
            <code className="text-slate-300">THIRD_PARTY_NOTICES.txt</code>, and{" "}
            <code className="text-slate-300">docs/RELEASE_AND_SIGNING.md</code>.
          </p>
        </div>
      </section>
    </div>
  );
}
