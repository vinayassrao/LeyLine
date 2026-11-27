import type {
  EndpointRole,
  GameEdition,
  GenshinRegion,
} from "../types/leyline";

export function formatUptime(totalSeconds: number): string {
  const hours = Math.floor(totalSeconds / 3600);
  const mins = Math.floor((totalSeconds % 3600) / 60);
  const secs = totalSeconds % 60;
  if (hours > 0) return `${hours}h ${mins}m ${secs}s`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

export function formatEdition(edition: GameEdition): string {
  return edition === "global"
    ? "Global Client (GenshinImpact.exe)"
    : "CN Client (YuanShen.exe)";
}

export function formatRegion(region: GenshinRegion): string {
  switch (region) {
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

export function formatRole(role: EndpointRole): string {
  switch (role) {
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

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
