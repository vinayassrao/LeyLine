import { useEffect, useState } from "react";
import { Award, Eraser, Globe2, Play } from "lucide-react";
import type { DnsBenchmarkReport, GenshinRegion } from "../types/leyline";

interface DispatchOption
{
  key: GenshinRegion | "global";
  label: string;
  domain: string;
}

const DISPATCH_OPTIONS: DispatchOption[] = [
  { key: "global", label: "Global Dispatch", domain: "dispatchosglobal.yuanshen.com" },
  { key: "asia", label: "Asia Dispatch", domain: "osasiadispatch.yuanshen.com" },
  { key: "america", label: "America Dispatch", domain: "osusadispatch.yuanshen.com" },
  { key: "europe", label: "Europe Dispatch", domain: "oseurodispatch.yuanshen.com" },
  { key: "tw_hk_mo", label: "TW/HK/MO Dispatch", domain: "oschtdispatch.yuanshen.com" },
];

interface DnsBenchmarkCardProps
{
  report: DnsBenchmarkReport | null;
  running: boolean;
  activeRegion: GenshinRegion;
  flushMessage: string | null;
  onRunBenchmark: (domain: string, regionLabel: string) => void;
  onFlushDnsCache: () => void;
}

function defaultDomainForRegion(region: GenshinRegion): string
{
  const found = DISPATCH_OPTIONS.find((opt) => opt.key === region);
  return found?.domain ?? DISPATCH_OPTIONS[0].domain;
}

export function DnsBenchmarkCard({
  report,
  running,
  activeRegion,
  flushMessage,
  onRunBenchmark,
  onFlushDnsCache,
}: DnsBenchmarkCardProps)
{
  const [selectedDomain, setSelectedDomain] = useState<string>(
    DISPATCH_OPTIONS[0].domain
  );
  const [userPickedDomain, setUserPickedDomain] = useState(false);

  useEffect(() =>
  {
    if (!userPickedDomain)
    {
      setSelectedDomain(defaultDomainForRegion(activeRegion));
    }
  }, [activeRegion, userPickedDomain]);

  const currentOption =
    DISPATCH_OPTIONS.find((opt) => opt.domain === selectedDomain) ??
    DISPATCH_OPTIONS[0];

  return (
    <section className="rounded-2xl bg-slate-900/70 border border-slate-800/90 p-5 shadow-xl">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 mb-3">
        <div>
          <div className="flex items-center gap-2">
            <Globe2 className="h-4 w-4 text-cyan-400" />
            <h3 className="text-sm font-semibold text-white">
              HoYoverse Dispatch DNS Benchmark
            </h3>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            {report
              ? report.summary
              : "Bypass Windows DNS cache via live RFC 1035 UDP:53 queries to compare resolvers for Genshin dispatch."}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={selectedDomain}
            onChange={(e) =>
            {
              setUserPickedDomain(true);
              setSelectedDomain(e.target.value);
            }}
            disabled={running}
            className="text-xs rounded-lg bg-slate-950/80 border border-slate-700 px-2.5 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500/60"
            aria-label="HoYoverse Dispatch Host"
          >
            {DISPATCH_OPTIONS.map((opt) => (
              <option key={opt.domain} value={opt.domain}>
                {opt.label} ({opt.domain})
              </option>
            ))}
          </select>

          <button
            onClick={() => onRunBenchmark(currentOption.domain, currentOption.label)}
            disabled={running}
            className="flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 transition disabled:opacity-50 cursor-pointer"
          >
            <Play
              className={`h-3.5 w-3.5 ${running ? "animate-pulse text-cyan-400" : ""}`}
            />
            {running ? "Benchmarking..." : "Run DNS Benchmark"}
          </button>

          <button
            onClick={onFlushDnsCache}
            title="Clear Windows local DNS cache (ipconfig /flushdns)"
            className="flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg bg-slate-800/80 hover:bg-slate-700 border border-slate-700 text-slate-300 transition cursor-pointer"
          >
            <Eraser className="h-3.5 w-3.5" />
            Flush Cache
          </button>
        </div>
      </div>

      {flushMessage && (
        <div className="mb-3 rounded-lg bg-cyan-500/10 border border-cyan-500/25 px-3 py-2 text-[11px] text-cyan-200">
          {flushMessage}
        </div>
      )}

      {!report ? (
        <div className="rounded-xl bg-slate-950/50 border border-slate-800/80 p-4 text-xs text-slate-400">
          {running
            ? `Querying System DNS, Cloudflare, Google, Quad9, and OpenDNS for ${currentOption.domain}...`
            : "Click Run DNS Benchmark to measure real uncached lookup latency and compare returned dispatch IPs."}
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400">
                <th className="py-2 pr-3 font-medium">Resolver</th>
                <th className="py-2 pr-3 font-medium">IP</th>
                <th className="py-2 pr-3 font-medium">Avg RTT</th>
                <th className="py-2 pr-3 font-medium">Min / Max</th>
                <th className="py-2 pr-3 font-medium">Success</th>
                <th className="py-2 pr-3 font-medium">Status</th>
                <th className="py-2 font-medium">Resolved Dispatch IPs</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {report.results.map((item) => (
                <tr
                  key={`${item.resolverName}-${item.resolverIp}`}
                  className={
                    item.isFastest
                      ? "bg-emerald-500/10 text-emerald-100"
                      : "text-slate-300"
                  }
                >
                  <td className="py-2 pr-3 font-medium">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span>{item.resolverName}</span>
                      {item.isFastest && (
                        <span className="inline-flex items-center gap-1 text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/30">
                          <Award className="h-3 w-3" />
                          Fastest
                        </span>
                      )}
                      {item.isSystemDefault && (
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-cyan-500/20 text-cyan-300 border border-cyan-500/30">
                          System
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="py-2 pr-3 font-mono text-slate-300">
                    {item.resolverIp}
                  </td>
                  <td className="py-2 pr-3 font-mono font-medium">
                    {item.avgRttMs !== null ? `${item.avgRttMs.toFixed(1)} ms` : "—"}
                  </td>
                  <td className="py-2 pr-3 font-mono text-slate-400">
                    {item.minRttMs !== null && item.maxRttMs !== null
                      ? `${item.minRttMs.toFixed(1)} / ${item.maxRttMs.toFixed(1)} ms`
                      : "—"}
                  </td>
                  <td className="py-2 pr-3 text-slate-300">
                    {item.successCount}/{item.queryCount}
                  </td>
                  <td className="py-2 pr-3">
                    <span
                      className={
                        item.status === "OK"
                          ? "text-emerald-300"
                          : item.status === "Partial"
                          ? "text-amber-300"
                          : "text-rose-300"
                      }
                    >
                      {item.status}
                    </span>
                  </td>
                  <td className="py-2 font-mono text-[11px] text-slate-400">
                    {item.resolvedIps.length > 0
                      ? item.resolvedIps.slice(0, 3).join(", ")
                      : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
