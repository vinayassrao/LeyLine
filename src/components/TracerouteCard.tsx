import { Route, Play, AlertCircle } from "lucide-react";
import type { TracerouteReport } from "../types/leyline";

interface TracerouteCardProps
{
  report: TracerouteReport | null;
  running: boolean;
  hasTarget: boolean;
  onRunTrace: () => void;
}

export function TracerouteCard({
  report,
  running,
  hasTarget,
  onRunTrace,
}: TracerouteCardProps)
{
  const maxHopRtt = Math.max(
    100,
    ...(report?.hops.map((h) => h.avgRttMs ?? 0) ?? [100])
  );

  return (
    <section className="rounded-2xl bg-slate-900/70 border border-slate-800/90 p-5 shadow-xl">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 mb-3">
        <div>
          <div className="flex items-center gap-2">
            <Route className="h-4 w-4 text-cyan-400" />
            <h3 className="text-sm font-semibold text-white">
              Hop-by-Hop Route Diagnostics (MTR Traceroute)
            </h3>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            {report
              ? `${report.targetIp} · ${report.totalHops} hops — ${report.bottleneckSummary}`
              : "Inspect every router hop between your PC and the server to locate where lag begins."}
          </p>
        </div>

        <button
          onClick={onRunTrace}
          disabled={!hasTarget || running}
          className="flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 transition disabled:opacity-50 cursor-pointer self-start md:self-auto"
        >
          <Play className={`h-3.5 w-3.5 ${running ? "animate-pulse text-cyan-400" : ""}`} />
          {running ? "Tracing Hops..." : "Run Traceroute"}
        </button>
      </div>

      {!report ? (
        <div className="rounded-xl bg-slate-950/50 border border-slate-800/80 p-4 text-xs text-slate-400">
          {running
            ? "Probing TTL hops 1–24 concurrently..."
            : hasTarget
            ? "Click Run Traceroute to inspect hop-by-hop latency and bottleneck jumps."
            : "Wait for a Genshin server or pin a custom IP above to trace its route."}
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2 pr-3 font-medium">Hop</th>
                <th className="py-2 pr-3 font-medium">Router IP</th>
                <th className="py-2 pr-3 font-medium">Avg RTT</th>
                <th className="py-2 pr-3 font-medium">Delta</th>
                <th className="py-2 pr-3 font-medium">Loss</th>
                <th className="py-2 font-medium w-44">Latency Profile</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {report.hops.map((hop) =>
              {
                const barWidth =
                  hop.avgRttMs !== null
                    ? Math.max(4, Math.min(100, (hop.avgRttMs / maxHopRtt) * 100))
                    : 0;
                return (
                  <tr
                    key={hop.hopNumber}
                    className={
                      hop.isBottleneck
                        ? "bg-amber-500/10 text-amber-100"
                        : hop.isDestination
                        ? "bg-cyan-500/10 text-cyan-100"
                        : "text-slate-300"
                    }
                  >
                    <td className="py-2 pr-3 font-mono text-slate-400">
                      #{hop.hopNumber}
                    </td>
                    <td className="py-2 pr-3 font-mono">
                      {hop.hopIp ?? "* * * (Timed out)"}
                      {hop.isDestination && (
                        <span className="ml-2 text-[10px] px-1.5 py-0.5 rounded bg-cyan-500/20 text-cyan-300 border border-cyan-500/30">
                          Destination
                        </span>
                      )}
                      {hop.isBottleneck && (
                        <span className="ml-2 inline-flex items-center gap-1 text-[10px] px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/30">
                          <AlertCircle className="h-3 w-3" />
                          Spike
                        </span>
                      )}
                    </td>
                    <td className="py-2 pr-3 font-medium">
                      {hop.avgRttMs !== null ? `${hop.avgRttMs.toFixed(1)} ms` : "—"}
                    </td>
                    <td className="py-2 pr-3 text-slate-400">
                      {hop.deltaMs !== null
                        ? `${hop.deltaMs >= 0 ? "+" : ""}${hop.deltaMs.toFixed(1)} ms`
                        : "—"}
                    </td>
                    <td className="py-2 pr-3 text-slate-400">
                      {hop.lossPct.toFixed(0)}%
                    </td>
                    <td className="py-2">
                      <div className="h-2 w-full rounded-full bg-slate-800 overflow-hidden">
                        <div
                          className={`h-full rounded-full ${
                            hop.isBottleneck
                              ? "bg-amber-400"
                              : hop.isDestination
                              ? "bg-cyan-400"
                              : "bg-emerald-400/80"
                          }`}
                          style={{ width: `${barWidth}%` }}
                        />
                      </div>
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
