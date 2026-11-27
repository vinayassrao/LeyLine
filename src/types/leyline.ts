export type GameEdition = "global" | "china";

export interface GameProcessInfo {
  pid: number;
  processName: string;
  edition: GameEdition;
  exePath: string | null;
  uptimeSeconds: number;
  memoryMb: number;
}

export interface RadarSnapshot {
  detected: boolean;
  launcherRunning: boolean;
  primary: GameProcessInfo | null;
  processes: GameProcessInfo[];
  scannedAtUnixMs: number;
  engineVersion: string;
  isElevated: boolean;
}

export type TransportProtocol = "udp" | "tcp";

export type GenshinRegion =
  | "asia"
  | "america"
  | "europe"
  | "tw_hk_mo"
  | "china"
  | "unknown";

export type EndpointRole =
  | "gameplay_kcp"
  | "dispatch_or_gate"
  | "cdn_or_assets"
  | "telemetry"
  | "unknown";

export type CaptureModeStatus = "active" | "elevation_required" | "unavailable";

export interface UdpCaptureStatus {
  mode: CaptureModeStatus;
  detail: string;
}

export interface GeoMetadata {
  region: GenshinRegion;
  countryCode: string | null;
  city: string | null;
  datacenter: string | null;
  asn: string | null;
  isp: string | null;
  source: string;
}

export interface DiscoveredEndpoint {
  protocol: TransportProtocol;
  role: EndpointRole;
  localAddr: string;
  localPort: number;
  remoteAddr: string;
  remotePort: number;
  state: string;
  packetsTx: number;
  packetsRx: number;
  bytesTx: number;
  bytesRx: number;
  lastSeenUnixMs: number;
  geo: GeoMetadata;
}

export interface ServerLocatorSnapshot {
  radar: RadarSnapshot;
  activeGameServer: DiscoveredEndpoint | null;
  udpFlows: DiscoveredEndpoint[];
  tcpConnections: DiscoveredEndpoint[];
  udpCapture: UdpCaptureStatus;
  resolvedAtUnixMs: number;
}
