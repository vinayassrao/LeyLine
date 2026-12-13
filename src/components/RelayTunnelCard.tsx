import { useState } from "react";
import {
  Activity,
  Lock,
  Play,
  PowerOff,
  Server,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type {
  RelayTunnelStatus,
  SplitTunnelStatus,
  StealthProfile,
} from "../types/leyline";
import { formatBytes } from "../utils/format";

export interface RelayConnectOptions
{
  endpoint: string | null;
  psk: string | null;
  stealthProfile: StealthProfile;
  useLocalTestRelay: boolean;
  attachWintunRoute: boolean;
  routeTargetIp: string | null;
}

interface RelayTunnelCardProps
{
  relay: RelayTunnelStatus | null;
  splitTunnel: SplitTunnelStatus | null;
  busy: boolean;
  pingMessage: string | null;
  onConnectRelay: (opts: RelayConnectOptions) => void;
  onDisconnectRelay: () => void;
  onPingRelay: () => void;
}

export function RelayTunnelCard({
  relay,
  splitTunnel,
  busy,
  pingMessage,
  onConnectRelay,
  onDisconnectRelay,
  onPingRelay,
}: RelayTunnelCardProps)
{
  const [useLocalTest, setUseLocalTest] = useState<boolean>(true);
  const [stealthProfile, setStealthProfile] =
    useState<StealthProfile>("quic_masque_443");
  const [endpointInput, setEndpointInput] = useState<string>("");
  const [pskInput, setPskInput] = useState<string>("");
  const [attachWintun, setAttachWintun] = useState<boolean>(false);
  const [customRouteIp, setCustomRouteIp] = useState<string>("");

  const state = relay?.state ?? "disconnected";
  const isConnected = state === "connected";
  const isError = state === "error";
  const canAttachWintun =
    (splitTunnel?.driverAvailable ?? false) &&
    (splitTunnel?.isElevated ?? false);

  const activeProfile = isConnected && relay ? relay.stealthProfile : stealthProfile;
  const sessionHex =
    relay?.sessionId !== null && relay?.sessionId !== undefined
      ? `0x${relay.sessionId.toString(16).padStart(8, "0").toUpperCase()}`
      : "—";

  const handleConnect = () =>
  {
    const cleanEndpoint = endpointInput.trim();
    const cleanPsk = pskInput.trim();
    const cleanRouteIp = customRouteIp.trim();
    onConnectRelay({
      endpoint: useLocalTest
        ? null
        : cleanEndpoint.length > 0
        ? cleanEndpoint
        : null,
      psk: cleanPsk.length > 0 ? cleanPsk : null,
      stealthProfile,
      useLocalTestRelay: useLocalTest,
      attachWintunRoute: canAttachWintun && attachWintun,
      routeTargetIp: useLocalTest
        ? "198.18.0.254"
        : cleanRouteIp.length > 0
        ? cleanRouteIp
        : splitTunnel?.candidateGameIp ?? null,
    });
  };

  return (
    <section className="rounded-2xl bg-slate-900/70 border border-slate-800/90 p-5 shadow-xl">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 mb-3">
        <div>
          <div className="flex items-center gap-2 flex-wrap">
            <Lock className="h-4 w-4 text-cyan-400" />
            <h3 className="text-sm font-semibold text-white">
              Encrypted UDP Relay Tunnel (ChaCha20-Poly1305 &amp; QUIC/MASQUE Stealth)
            </h3>
            <span
              className={`inline-flex items-center gap-1.5 text-[11px] font-medium px-2.5 py-0.5 rounded-full border ${
                isConnected
                  ? "bg-emerald-500/15 border-emerald-500/35 text-emerald-300"
                  : isError
                  ? "bg-rose-500/15 border-rose-500/35 text-rose-300"
                  : "bg-slate-800/80 border-slate-700 text-slate-300"
              }`}
            >
              {isConnected ? (
                <ShieldCheck className="h-3 w-3" />
              ) : isError ? (
                <ShieldAlert className="h-3 w-3" />
              ) : (
                <Server className="h-3 w-3" />
              )}
              {isConnected
                ? relay?.usingLocalTestRelay
                  ? "Connected · Local Self-Test"
                  : "Connected · Linux VPS"
                : isError
                ? "Handshake Error"
                : "Standby"}
            </span>
            <span className="text-[11px] font-medium px-2 py-0.5 rounded-full bg-indigo-500/15 border border-indigo-500/30 text-indigo-300">
              {activeProfile === "quic_masque_443"
                ? "QUIC/MASQUE :443 Stealth"
                : "Standard Wire :51820"}
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            {relay?.detail ??
              "Directional ChaCha20-Poly1305 AEAD transport with 64-packet RFC 6479 anti-replay bitmap and optional RFC 9000 QUIC Short-Header DPI obfuscation."}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {!isConnected ? (
            <button
              onClick={handleConnect}
              disabled={busy || (!useLocalTest && endpointInput.trim().length === 0)}
              className="flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-200 transition disabled:opacity-45 cursor-pointer"
            >
              <Play className="h-3.5 w-3.5" />
              Connect Relay
            </button>
          ) : (
            <>
              <button
                onClick={onPingRelay}
                disabled={busy}
                className="flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-emerald-200 transition disabled:opacity-45 cursor-pointer"
              >
                <Activity className="h-3.5 w-3.5" />
                Ping Encrypted Relay
              </button>
              <button
                onClick={onDisconnectRelay}
                disabled={busy}
                className="flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/35 text-rose-200 transition disabled:opacity-45 cursor-pointer"
              >
                <PowerOff className="h-3.5 w-3.5" />
                Disconnect
              </button>
            </>
          )}
        </div>
      </div>

      {!isConnected && (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-2.5 mb-3 p-3 rounded-xl bg-slate-950/60 border border-slate-800/80">
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">
              Relay Target Mode
            </label>
            <select
              value={useLocalTest ? "local" : "remote"}
              onChange={(e) => setUseLocalTest(e.target.value === "local")}
              disabled={busy}
              className="w-full text-xs rounded-lg bg-slate-900 border border-slate-700 px-2.5 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500/60"
            >
              <option value="local">Local Self-Test Relay (127.0.0.1)</option>
              <option value="remote">Remote Linux VPS (leyline-relay)</option>
            </select>
          </div>

          <div>
            <label className="block text-[11px] text-slate-400 mb-1">
              Wire Framing Profile
            </label>
            <select
              value={stealthProfile}
              onChange={(e) =>
                setStealthProfile(e.target.value as StealthProfile)
              }
              disabled={busy}
              className="w-full text-xs rounded-lg bg-slate-900 border border-slate-700 px-2.5 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500/60"
            >
              <option value="quic_masque_443">
                QUIC/MASQUE :443 Stealth (DPI-Resistant)
              </option>
              <option value="standard">Standard UDP Wire (:51820)</option>
            </select>
          </div>

          <div>
            <label className="block text-[11px] text-slate-400 mb-1">
              {useLocalTest ? "VPS Endpoint (Auto Loopback)" : "Linux VPS IP:Port"}
            </label>
            <input
              type="text"
              value={useLocalTest ? "127.0.0.1:auto (Embedded)" : endpointInput}
              onChange={(e) => setEndpointInput(e.target.value)}
              disabled={busy || useLocalTest}
              placeholder={
                stealthProfile === "quic_masque_443"
                  ? "e.g. 203.0.113.10:443"
                  : "e.g. 203.0.113.10:51820"
              }
              className="w-full text-xs px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 placeholder:text-slate-500 disabled:opacity-60 focus:outline-none focus:border-cyan-400"
            />
          </div>

          <div>
            <label className="block text-[11px] text-slate-400 mb-1">
              Pre-Shared Key (PSK)
            </label>
            <input
              type="password"
              value={pskInput}
              onChange={(e) => setPskInput(e.target.value)}
              disabled={busy}
              placeholder={
                useLocalTest ? "Optional (uses dev test PSK)" : "LEYLINE_RELAY_PSK"
              }
              className="w-full text-xs px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
            />
          </div>

          <div className="md:col-span-2 lg:col-span-4 flex flex-wrap items-center justify-between gap-2 pt-1">
            <label
              className={`inline-flex items-center gap-2 text-xs ${
                canAttachWintun
                  ? "text-slate-300 cursor-pointer"
                  : "text-slate-500 cursor-not-allowed"
              }`}
              title={
                canAttachWintun
                  ? "Automatically create LeylineTun and route /32 traffic into this encrypted relay"
                  : "Run Leyline as Administrator to attach Wintun /32 routing automatically"
              }
            >
              <input
                type="checkbox"
                checked={canAttachWintun && attachWintun}
                onChange={(e) => setAttachWintun(e.target.checked)}
                disabled={busy || !canAttachWintun}
                className="rounded border-slate-700 bg-slate-900 text-cyan-500 focus:ring-cyan-500/40"
              />
              <span>
                Auto-attach Wintun /32 split-tunnel route on connect (
                {useLocalTest
                  ? "198.18.0.254/32 Encrypted E2E Self-Test"
                  : splitTunnel?.candidateGameIp
                  ? `${splitTunnel.candidateGameIp}/32 Genshin UDP`
                  : "custom /32 IPv4 target"}
                )
              </span>
            </label>

            {!useLocalTest && canAttachWintun && attachWintun && (
              <input
                type="text"
                value={customRouteIp}
                onChange={(e) => setCustomRouteIp(e.target.value)}
                disabled={busy}
                placeholder={
                  splitTunnel?.candidateGameIp ??
                  "Route /32 IP (e.g. 198.18.0.254)"
                }
                className="w-56 text-xs px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
              />
            )}
          </div>
        </div>
      )}

      {pingMessage && (
        <div className="mb-3 rounded-lg bg-emerald-500/10 border border-emerald-500/25 px-3 py-2 text-[11px] text-emerald-200">
          {pingMessage}
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 mt-3">
        <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-3">
          <div className="text-[11px] text-slate-400">Relay Endpoint &amp; Session</div>
          <div className="text-sm font-semibold text-white mt-0.5 font-mono truncate">
            {relay?.endpoint ?? "Disconnected"}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 font-mono">
            Session {sessionHex}
          </div>
        </div>

        <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-3">
          <div className="text-[11px] text-slate-400">Encrypted Tunnel RTT</div>
          <div className="text-sm font-semibold text-cyan-300 mt-0.5 font-mono">
            {relay?.relayRttMs !== null && relay?.relayRttMs !== undefined
              ? `${relay.relayRttMs.toFixed(1)} ms`
              : "—"}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            ChaCha20-Poly1305 AEAD (256-bit)
          </div>
        </div>

        <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-3">
          <div className="text-[11px] text-slate-400">
            Stealth Framing &amp; Anti-Replay
          </div>
          <div className="text-sm font-semibold text-emerald-300 mt-0.5">
            {activeProfile === "quic_masque_443"
              ? "RFC 9000 QUIC Short-Header"
              : "Minimal 29B AEAD Header"}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            {relay?.replayDrops ?? 0} replay drops (64-pkt bitmap)
          </div>
        </div>

        <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-3">
          <div className="text-[11px] text-slate-400">Encrypted UDP Frames</div>
          <div className="text-sm font-semibold text-white mt-0.5 font-mono">
            {relay?.framesTx ?? 0} TX / {relay?.framesRx ?? 0} RX
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            {formatBytes(relay?.bytesTx ?? 0)} out ·{" "}
            {formatBytes(relay?.bytesRx ?? 0)} in
          </div>
        </div>
      </div>
    </section>
  );
}
