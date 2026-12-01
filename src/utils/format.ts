import type {
  EndpointRole,
  GameEdition,
  GenshinRegion,
  ServerHealthStatus,
} from "../types/leyline";

export const HEALTH_STYLES: Record<
  ServerHealthStatus,
  { container: string; dot: string; icon: string; label: string }
> = {
  green: {
    container: "bg-emerald-500/15 border-emerald-500/35 text-emerald-300",
    dot: "bg-emerald-400 shadow-[0_0_8px_#34d399]",
    icon: "text-emerald-400",
    label: "Healthy",
  },
  yellow: {
    container: "bg-amber-500/15 border-amber-500/35 text-amber-300",
    dot: "bg-amber-400 shadow-[0_0_8px_#fbbf24]",
    icon: "text-amber-400",
    label: "Degraded",
  },
  red: {
    container: "bg-rose-500/15 border-rose-500/35 text-rose-300",
    dot: "bg-rose-400 shadow-[0_0_8px_#fb7185]",
    icon: "text-rose-400",
    label: "Critical",
  },
  unknown: {
    container: "bg-slate-800/80 border-slate-700 text-slate-400",
    dot: "bg-slate-500",
    icon: "text-slate-400",
    label: "Idle",
  },
};

export const PING_GREEN_MAX_MS = 80;
export const PING_YELLOW_MAX_MS = 160;
export const LOSS_YELLOW_MAX_PCT = 5;

export function rttZoneColor(rttMs: number): string
{
  if (rttMs <= PING_GREEN_MAX_MS) return "#34d399";
  if (rttMs <= PING_YELLOW_MAX_MS) return "#fbbf24";
  return "#fb7185";
}

export function healthFromPing(
  rttMs: number | null,
  fallbackHealth: ServerHealthStatus
): ServerHealthStatus
{
  if (rttMs === null)
  {
    return fallbackHealth;
  }
  if (rttMs <= PING_GREEN_MAX_MS) return "green";
  if (rttMs <= PING_YELLOW_MAX_MS) return "yellow";
  return "red";
}

export function formatUptime(totalSeconds: number): string
{
  const hours = Math.floor(totalSeconds / 3600);
  const mins = Math.floor((totalSeconds % 3600) / 60);
  const secs = totalSeconds % 60;
  if (hours > 0) return `${hours}h ${mins}m ${secs}s`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

export function formatEdition(edition: GameEdition): string
{
  return edition === "global"
    ? "Global Client (GenshinImpact.exe)"
    : "CN Client (YuanShen.exe)";
}

export function formatRegion(region: GenshinRegion): string
{
  switch (region)
  {
    case "asia":
      return "Asia";
    case "america":
      return "America";
    case "europe":
      return "Europe";
    case "tw_hk_mo":
      return "TW / HK / MO";
    case "china":
      return "China (CN)";
    default:
      return "Unresolved";
  }
}

export function formatRole(role: EndpointRole): string
{
  switch (role)
  {
    case "gameplay_kcp":
      return "Gameplay (KCP/UDP)";
    case "dispatch_or_gate":
      return "Dispatch / Gate";
    case "cdn_or_assets":
      return "CDN / Assets";
    case "telemetry":
      return "Telemetry";
    default:
      return "Other";
  }
}

export function formatBytes(bytes: number): string
{
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
