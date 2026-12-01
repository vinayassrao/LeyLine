import { Network } from "lucide-react";
import type { DiscoveredEndpoint } from "../types/leyline";
import { formatRegion, formatRole } from "../utils/format";

interface ConnectionsTableProps
{
  udpFlows: DiscoveredEndpoint[];
  tcpConnections: DiscoveredEndpoint[];
}

export function ConnectionsTable({
  udpFlows,
  tcpConnections,
}: ConnectionsTableProps)
{
  const combined = [...udpFlows, ...tcpConnections];

  return (
    <section className="rounded-2xl bg-slate-900/70 border border-slate-800/90 p-5 shadow-xl">
      <div className="flex items-center justify-between mb-3">
        <div className="flex items-center gap-2">
          <Network className="h-4 w-4 text-cyan-400" />
          <h3 className="text-sm font-semibold text-white">
            Discovered Genshin Network Endpoints ({combined.length})
          </h3>
        </div>
        <span className="text-xs text-slate-500">
          {udpFlows.length} UDP · {tcpConnections.length} TCP
        </span>
      </div>

      {combined.length === 0 ? (
        <div className="rounded-xl bg-slate-950/50 border border-slate-800/80 p-4 text-xs text-slate-400">
          No external UDP or TCP sockets observed for Genshin Impact yet.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2 pr-3 font-medium">Proto</th>
                <th className="py-2 pr-3 font-medium">Role</th>
                <th className="py-2 pr-3 font-medium">Remote Endpoint</th>
                <th className="py-2 pr-3 font-medium">Region / City</th>
                <th className="py-2 pr-3 font-medium">Provider / ASN</th>
                <th className="py-2 font-medium">State / Packets</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {combined.map((item) =>
              {
                const key = `${item.protocol}-${item.localAddr}:${item.localPort}-${item.remoteAddr}:${item.remotePort}`;
                const isGameplay = item.role === "gameplay_kcp";
                return (
                  <tr
                    key={key}
                    className={
                      isGameplay ? "bg-cyan-500/5 text-slate-100" : "text-slate-300"
                    }
                  >
                    <td className="py-2.5 pr-3">
                      <span
                        className={`uppercase font-mono text-[11px] px-2 py-0.5 rounded border ${
                          item.protocol === "udp"
                            ? "bg-cyan-500/15 border-cyan-500/30 text-cyan-300"
                            : "bg-slate-800 border-slate-700 text-slate-300"
                        }`}
                      >
                        {item.protocol}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 font-medium">
                      {formatRole(item.role)}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-200">
                      {item.remoteAddr}:{item.remotePort}
                    </td>
                    <td className="py-2.5 pr-3">
                      {formatRegion(item.geo.region)}
                      {item.geo.city ? ` (${item.geo.city})` : ""}
                    </td>
                    <td className="py-2.5 pr-3 text-slate-400">
                      {item.geo.isp ?? "—"}
                      {item.geo.asn ? ` · ${item.geo.asn}` : ""}
                    </td>
                    <td className="py-2.5 text-slate-400">
                      {item.protocol === "udp"
                        ? `${item.packetsTx}↑ / ${item.packetsRx}↓`
                        : item.state}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
