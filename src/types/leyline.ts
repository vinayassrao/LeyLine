export type GameEdition = "global" | "china";

export interface GameProcessInfo
{
  pid: number;
  processName: string;
  edition: GameEdition;
  exePath: string | null;
  uptimeSeconds: number;
  memoryMb: number;
}

export interface RadarSnapshot
{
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

export interface UdpCaptureStatus
{
  mode: CaptureModeStatus;
  detail: string;
}

export interface GeoMetadata
{
  region: GenshinRegion;
  countryCode: string | null;
  city: string | null;
  datacenter: string | null;
  asn: string | null;
  isp: string | null;
  source: string;
}

export interface DiscoveredEndpoint
{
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

export interface ServerLocatorSnapshot
{
  radar: RadarSnapshot;
  activeGameServer: DiscoveredEndpoint | null;
  udpFlows: DiscoveredEndpoint[];
  tcpConnections: DiscoveredEndpoint[];
  udpCapture: UdpCaptureStatus;
  resolvedAtUnixMs: number;
}

export type ServerHealthStatus = "green" | "yellow" | "red" | "unknown";

export type ProbeMethod = "icmp" | "tcp_connect" | "none";

export interface PingSample
{
  timestampUnixMs: number;
  rttMs: number | null;
  method: ProbeMethod;
}

export interface LatencyMetricsSnapshot
{
  targetIp: string | null;
  targetLabel: string | null;
  isCustomTarget: boolean;
  currentRttMs: number | null;
  avgRttMs: number | null;
  minRttMs: number | null;
  maxRttMs: number | null;
  jitterMs: number | null;
  packetLossPct: number;
  samplesSent: number;
  health: ServerHealthStatus;
  healthReason: string;
  recentSamples: PingSample[];
}

export interface TracerouteHop
{
  hopNumber: number;
  hopIp: string | null;
  avgRttMs: number | null;
  minRttMs: number | null;
  maxRttMs: number | null;
  lossPct: number;
  deltaMs: number | null;
  isDestination: boolean;
  isBottleneck: boolean;
}

export interface TracerouteReport
{
  targetIp: string;
  completedAtUnixMs: number;
  reachedDestination: boolean;
  totalHops: number;
  bottleneckSummary: string;
  hops: TracerouteHop[];
}

export interface QosPolicyStatus
{
  supported: boolean;
  isElevated: boolean;
  enabled: boolean;
  dscpValue: number;
  activePolicies: string[];
  detail: string;
  lastCheckedUnixMs: number;
}

export interface DnsResolverResult
{
  resolverName: string;
  resolverIp: string;
  isSystemDefault: boolean;
  avgRttMs: number | null;
  minRttMs: number | null;
  maxRttMs: number | null;
  successCount: number;
  queryCount: number;
  resolvedIps: string[];
  isFastest: boolean;
  status: string;
}

export interface DnsBenchmarkReport
{
  domain: string;
  regionLabel: string;
  completedAtUnixMs: number;
  fastestResolver: string | null;
  summary: string;
  results: DnsResolverResult[];
}

export type SplitTunnelMode =
  | "verify_loopback"
  | "encrypted_relay"
  | "custom_route";

export type StealthProfile = "standard" | "quic_masque_443";

export type RelayConnectionState =
  | "disconnected"
  | "handshaking"
  | "connected"
  | "error";

export interface RelayTunnelStatus
{
  state: RelayConnectionState;
  endpoint: string | null;
  usingLocalTestRelay: boolean;
  stealthProfile: StealthProfile;
  sessionId: number | null;
  relayRttMs: number | null;
  framesTx: number;
  framesRx: number;
  bytesTx: number;
  bytesRx: number;
  replayDrops: number;
  detail: string;
  updatedAtUnixMs: number;
}

export type RedundancyMode = "adaptive" | "off" | "causal_fec" | "dual_path";

export type ActiveRedundancyState =
  | "clean_single_path"
  | "causal_fec_active"
  | "dual_path_active";

export interface RelayNodeScore
{
  id: string;
  label: string;
  endpoint: string;
  stealthProfile: StealthProfile;
  isSimulatedLocal: boolean;
  reachable: boolean;
  clientToRelayRttMs: number | null;
  relayToTargetRttMs: number | null;
  estimatedTotalRttMs: number | null;
  jitterMs: number | null;
  lossPct: number;
  score: number | null;
  role: string;
}

export interface RouteOptimizerStatus
{
  directRttMs: number | null;
  directJitterMs: number | null;
  directLossPct: number;
  directScore: number | null;
  recommendedAction: string;
  estimatedImprovementMs: number | null;
  redundancyMode: RedundancyMode;
  activeRedundancy: ActiveRedundancyState;
  primaryNodeId: string | null;
  backupNodeId: string | null;
  fecFramesTx: number;
  fecRecoveries: number;
  dualPathDuplicatesTx: number;
  dedupDrops: number;
  probing: boolean;
  lastProbedUnixMs: number | null;
  nodes: RelayNodeScore[];
}

export interface ActiveSplitRoute
{
  destinationIp: string;
  prefixLen: number;
  interfaceLuid: number;
  interfaceIndex: number;
  metric: number;
}

export interface EgressGuardStatus
{
  physicalIfIndex: number | null;
  physicalAdapterName: string | null;
  clatDetected: boolean;
  unicastIfBound: boolean;
  detail: string;
}

export interface SplitTunnelStatus
{
  driverAvailable: boolean;
  isElevated: boolean;
  active: boolean;
  mode: SplitTunnelMode;
  adapterName: string;
  tunnelIp: string | null;
  mtu: number;
  interfaceMetric: number;
  activeRoutes: ActiveSplitRoute[];
  candidateGameIp: string | null;
  egressGuard: EgressGuardStatus;
  packetsRx: number;
  packetsTx: number;
  bytesRx: number;
  bytesTx: number;
  detail: string;
  updatedAtUnixMs: number;
}

export type AutoBoostState =
  | "off"
  | "waiting_for_game"
  | "boosting"
  | "exit_debouncing"
  | "fail_open";

export interface AutoBoostStatus
{
  enabled: boolean;
  state: AutoBoostState;
  activeBoostIp: string | null;
  directBaselineRttMs: number | null;
  tunneledRttMs: number | null;
  pingDeltaMs: number | null;
  exitDebounceRemainingSecs: number | null;
  routeSwaps: number;
  failOpenCount: number;
  detail: string;
  updatedAtUnixMs: number;
}

export interface ResetNetworkResult
{
  snapshot: DiagnosticsSnapshot;
  message: string;
}

export interface DiagnosticsSnapshot
{
  locator: ServerLocatorSnapshot;
  latency: LatencyMetricsSnapshot;
  traceroute: TracerouteReport | null;
  tracerouteRunning: boolean;
  qos: QosPolicyStatus;
  dnsBenchmark: DnsBenchmarkReport | null;
  dnsBenchmarkRunning: boolean;
  splitTunnel: SplitTunnelStatus;
  relay: RelayTunnelStatus;
  optimizer: RouteOptimizerStatus;
  autoBoost: AutoBoostStatus;
}
