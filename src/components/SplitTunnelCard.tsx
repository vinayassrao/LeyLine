import { useState } from "react";
import {
  CheckCircle2,
  Network,
  Play,
  PowerOff,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { SplitTunnelMode, SplitTunnelStatus } from "../types/leyline";
import { formatBytes } from "../utils/format";

interface SplitTunnelCardProps
{
  tunnel: SplitTunnelStatus | null;
  busy: boolean;
  loopbackMessage: string | null;
  onStartTunnel: (targetIp: string | null, mode: SplitTunnelMode) => void;
  onStopTunnel: () => void;
  onVerifyLoopback: () => void;
}

export function SplitTunnelCard({
  tunnel,
  busy,
  loopbackMessage,
  onStartTunnel,
  onStopTunnel,
  onVerifyLoopback,
}: SplitTunnelCardProps)
{
  const [mode, setMode] = useState<SplitTunnelMode>("verify_loopback");
  const [customIp, setCustomIp] = useState<string>("");

  const driverOk = tunnel?.driverAvailable ?? false;
  const isElevated = tunnel?.isElevated ?? false;
  const isActive = tunnel?.active ?? false;
  const displayedMode = isActive && tunnel ? tunnel.mode : mode;
  const activeRouteText =
    tunnel && tunnel.activeRoutes.length > 0
      ? tunnel.activeRoutes
          .map((r) => `${r.destinationIp}/${r.prefixLen}`)
          .join(", ")
      : "None (Standby)";

  const handleStart = () =>
  {
    const trimmed = customIp.trim();
    const target =
      mode === "verify_loopback"
        ? null
        : trimmed.length > 0
        ? trimmed
        : mode === "encrypted_relay"
        ? null
        : tunnel?.candidateGameIp ?? null;
    onStartTunnel(target, mode);
  };

  const canVerifySelfTest =
    isActive &&
    (tunnel?.mode === "verify_loopback" ||
      (tunnel?.mode === "encrypted_relay" &&
        (tunnel?.activeRoutes.some((r) => r.destinationIp === "198.18.0.254") ??
          false)));

  return (
    <section className="rounded-2xl bg-slate-900/70 border border-slate-800/90 p-5 shadow-xl">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 mb-3">
        <div>
          <div className="flex items-center gap-2 flex-wrap">
            <Network className="h-4 w-4 text-cyan-400" />
            <h3 className="text-sm font-semibold text-white">
              Wintun Layer-3 Virtual Adapter &amp; /32 Split-Tunnel
            </h3>
            <span
              className={`inline-flex items-center gap-1.5 text-[11px] font-medium px-2.5 py-0.5 rounded-full border ${
                !driverOk
                  ? "bg-rose-500/15 border-rose-500/35 text-rose-300"
                  : isActive
                  ? "bg-emerald-500/15 border-emerald-500/35 text-emerald-300"
                  : !isElevated
                  ? "bg-amber-500/15 border-amber-500/35 text-amber-300"
                  : "bg-slate-800/80 border-slate-700 text-slate-300"
              }`}
            >
              {isActive ? (
                <ShieldCheck className="h-3 w-3" />
              ) : !driverOk || !isElevated ? (
                <ShieldAlert className="h-3 w-3" />
              ) : null}
              {!driverOk
                ? "wintun.dll Missing"
                : isActive
                ? `Active · ${tunnel?.adapterName ?? "LeylineTun"}`
                : !isElevated
                ? "Admin Needed"
                : "Standby · Driver Ready"}
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            {tunnel?.detail ??
              "Microsoft-signed Layer-3 Wintun ring buffer with strict /32 host routes, 464XLAT metric precedence, and IP_UNICAST_IF loop prevention."}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={displayedMode}
            onChange={(e) => setMode(e.target.value as SplitTunnelMode)}
            disabled={busy || isActive}
            className="text-xs rounded-lg bg-slate-950/80 border border-slate-700 px-2.5 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500/60"
            aria-label="Split-Tunnel Operating Mode"
          >
            <option value="verify_loopback">
              Self-Test Loopback (198.18.0.254/32)
            </option>
            <option value="encrypted_relay">
              Encrypted VPS Relay (/32 -&gt; ChaCha20-Poly1305)
            </option>
            <option value="custom_route">
              Custom /32 Host Intercept (Capture Only)
            </option>
          </select>

          {(displayedMode === "custom_route" ||
            displayedMode === "encrypted_relay") && (
            <input
              type="text"
              value={customIp}
              onChange={(e) => setCustomIp(e.target.value)}
              disabled={busy || isActive}
              placeholder={
                tunnel?.candidateGameIp ?? "Target /32 IP (or 198.18.0.254)"
              }
              className="w-48 text-xs px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
            />
          )}

          {!isActive ? (
            <button
              onClick={handleStart}
              disabled={busy || !driverOk || !isElevated}
              title={
                !isElevated
                  ? "Run Leyline as Administrator to create Wintun adapters and /32 routes"
                  : "Create LeylineTun and inject /32 split-tunnel route"
              }
              className="flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-200 transition disabled:opacity-45 cursor-pointer"
            >
              <Play className="h-3.5 w-3.5" />
              Start Tunnel
            </button>
          ) : (
            <>
              {canVerifySelfTest && (
                <button
                  onClick={onVerifyLoopback}
                  disabled={busy}
                  className="flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-emerald-200 transition disabled:opacity-45 cursor-pointer"
                >
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  {tunnel?.mode === "encrypted_relay"
                    ? "Verify Encrypted E2E"
                    : "Verify Loopback"}
                </button>
              )}
              <button
                onClick={onStopTunnel}
                disabled={busy}
                className="flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/35 text-rose-200 transition disabled:opacity-45 cursor-pointer"
              >
                <PowerOff className="h-3.5 w-3.5" />
                Stop Tunnel
              </button>
            </>
          )}
        </div>
      </div>

      {mode === "custom_route" && !isActive && (
        <div className="mb-3 rounded-lg bg-amber-500/10 border border-amber-500/25 px-3 py-2 text-[11px] text-amber-200">
          Note: Custom /32 Intercept inspects Wintun ring-buffer capture without upstream forwarding. Choose <strong>Encrypted VPS Relay</strong> (or connect via the Encrypted Relay card above) to forward /32 traffic over ChaCha20-Poly1305.
        </div>
      )}

      {loopbackMessage && (
        <div className="mb-3 rounded-lg bg-emerald-500/10 border border-emerald-500/25 px-3 py-2 text-[11px] text-emerald-200">
          {loopbackMessage}
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 mt-3">
        <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-3">
          <div className="text-[11px] text-slate-400">Adapter &amp; Clamped MTU</div>
          <div className="text-sm font-semibold text-white mt-0.5 font-mono">
            {tunnel?.tunnelIp ?? "10.66.66.2/24 (Standby)"}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            MTU {tunnel?.mtu ?? 1320} · Metric {tunnel?.interfaceMetric ?? 5}
          </div>
        </div>

        <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-3">
          <div className="text-[11px] text-slate-400">Injected /32 Host Route</div>
          <div className="text-sm font-semibold text-cyan-300 mt-0.5 font-mono truncate">
            {activeRouteText}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 truncate">
            {tunnel?.candidateGameIp
              ? `Detected Game IP: ${tunnel.candidateGameIp}/32`
              : "Zero global 0.0.0.0/0 routes"}
          </div>
        </div>

        <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-3">
          <div className="text-[11px] text-slate-400">
            IP_UNICAST_IF &amp; 464XLAT Guard
          </div>
          <div className="text-sm font-semibold mt-0.5">
            <span
              className={
                tunnel?.egressGuard.unicastIfBound
                  ? "text-emerald-300"
                  : "text-amber-300"
              }
            >
              {tunnel?.egressGuard.unicastIfBound
                ? `Pinned ifIndex #${tunnel.egressGuard.physicalIfIndex}`
                : "Unbound"}
            </span>
          </div>
          <div
            className="text-[11px] text-slate-500 mt-0.5 truncate"
            title={tunnel?.egressGuard.detail}
          >
            {tunnel?.egressGuard.clatDetected
              ? "464XLAT (CLAT) detected · metric 5 active"
              : tunnel?.egressGuard.physicalAdapterName ?? "Inspecting NIC..."}
          </div>
        </div>

        <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-3">
          <div className="text-[11px] text-slate-400">Wintun Ring-Buffer I/O</div>
          <div className="text-sm font-semibold text-white mt-0.5 font-mono">
            {tunnel?.packetsRx ?? 0} RX / {tunnel?.packetsTx ?? 0} TX pkts
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            {formatBytes(tunnel?.bytesRx ?? 0)} in ·{" "}
            {formatBytes(tunnel?.bytesTx ?? 0)} out
          </div>
        </div>
      </div>
    </section>
  );
}
