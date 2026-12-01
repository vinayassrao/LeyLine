import { AlertTriangle, Globe, Server, Wifi } from "lucide-react";
import type {
  DiscoveredEndpoint,
  ServerHealthStatus,
  UdpCaptureStatus,
} from "../types/leyline";
import { formatBytes, formatRegion, formatRole } from "../utils/format";
import { ServerHealthBadge } from "./ServerHealthBadge";

interface ActiveServerCardProps
{
  server: DiscoveredEndpoint | null;
  udpCapture: UdpCaptureStatus | null;
  gameDetected: boolean;
  health: ServerHealthStatus;
  healthReason?: string;
}

export function ActiveServerCard({
  server,
  udpCapture,
  gameDetected,
  health,
  healthReason,
}: ActiveServerCardProps)
{
  const needsElevation = udpCapture?.mode === "elevation_required";

  return (
    <section className="rounded-2xl bg-slate-900/70 border border-slate-800/90 p-5 shadow-xl">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 mb-4">
        <div className="flex items-center gap-2.5 flex-wrap">
          <Server className="h-4 w-4 text-cyan-400" />
          <h3 className="text-sm font-semibold text-white">
            Active Gameplay Server (UDP / KCP)
          </h3>
          {server && <ServerHealthBadge health={health} reason={healthReason} />}
        </div>

        {udpCapture && (
          <span
            className={`text-[11px] font-medium px-2.5 py-1 rounded-full border ${
              udpCapture.mode === "active"
                ? "bg-emerald-500/10 border-emerald-500/25 text-emerald-300"
                : udpCapture.mode === "elevation_required"
                ? "bg-amber-500/10 border-amber-500/25 text-amber-300"
                : "bg-rose-500/10 border-rose-500/25 text-rose-300"
            }`}
          >
            {udpCapture.mode === "active"
              ? "ETW UDP Stream Active"
              : udpCapture.mode === "elevation_required"
              ? "Elevation Needed for UDP"
              : "ETW Unavailable"}
          </span>
        )}
      </div>

      {needsElevation && (
        <div className="mb-4 rounded-xl bg-amber-500/10 border border-amber-500/25 px-4 py-3 flex items-start gap-2.5 text-xs text-amber-200">
          <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0 mt-0.5" />
          <div>{udpCapture?.detail}</div>
        </div>
      )}

      {server ? (
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <div className="rounded-xl bg-slate-950/70 border border-cyan-500/25 p-3.5">
            <div className="text-xs text-slate-400 mb-1 flex items-center gap-1.5">
              <Wifi className="h-3.5 w-3.5 text-cyan-400" />
              Server Endpoint
            </div>
            <div className="text-sm font-mono font-semibold text-cyan-300">
              {server.remoteAddr}:{server.remotePort}
            </div>
            <div className="text-xs text-slate-400 mt-0.5">
              {formatRole(server.role)}
            </div>
          </div>

          <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-3.5">
            <div className="text-xs text-slate-400 mb-1 flex items-center gap-1.5">
              <Globe className="h-3.5 w-3.5 text-cyan-400" />
              Region &amp; City
            </div>
            <div className="text-sm font-semibold text-white">
              {formatRegion(server.geo.region)}
              {server.geo.city ? ` · ${server.geo.city}` : ""}
            </div>
            <div className="text-xs text-slate-400 mt-0.5">
              {server.geo.countryCode
                ? `Country: ${server.geo.countryCode}`
                : "Resolving GeoIP..."}
            </div>
          </div>

          <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-3.5">
            <div className="text-xs text-slate-400 mb-1">Datacenter / ASN</div>
            <div
              className="text-sm font-semibold text-white truncate"
              title={server.geo.datacenter ?? server.geo.isp ?? "Unknown"}
            >
              {server.geo.datacenter ?? server.geo.isp ?? "Pending Lookup"}
            </div>
            <div className="text-xs text-slate-400 mt-0.5">
              {server.geo.asn ?? "ASN pending"} ({server.geo.source})
            </div>
          </div>

          <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-3.5">
            <div className="text-xs text-slate-400 mb-1">Live UDP Traffic</div>
            <div className="text-sm font-semibold text-white">
              {server.packetsTx} TX / {server.packetsRx} RX pkts
            </div>
            <div className="text-xs text-slate-400 mt-0.5">
              {formatBytes(server.bytesTx)} up · {formatBytes(server.bytesRx)} down
            </div>
          </div>
        </div>
      ) : (
        <div className="rounded-xl bg-slate-950/50 border border-slate-800/80 p-4 text-xs text-slate-400">
          {gameDetected
            ? "Waiting for Genshin Impact to enter the open world and open its UDP/KCP gameplay stream..."
            : "Launch Genshin Impact and enter Teyvat to locate the active gameplay server IP and region."}
        </div>
      )}
    </section>
  );
}
