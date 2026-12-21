import { useState } from "react";
import {
  Cpu,
  GitFork,
  Plus,
  RefreshCw,
  Sparkles,
  Trash2,
  Zap,
} from "lucide-react";
import type {
  ActiveRedundancyState,
  RedundancyMode,
  RouteOptimizerStatus,
  SplitTunnelStatus,
  StealthProfile,
} from "../types/leyline";

export interface UpsertRelayNodeInput
{
  label: string;
  endpoint: string;
  psk: string | null;
  stealthProfile: StealthProfile;
}

interface RouteOptimizerCardProps
{
  optimizer: RouteOptimizerStatus | null;
  splitTunnel: SplitTunnelStatus | null;
  activeRelayEndpoint: string | null;
  busy: boolean;
  onSetRedundancyMode: (mode: RedundancyMode) => void;
  onSeedSimulatedMesh: () => void;
  onProbeNodes: () => void;
  onConnectBestNode: (attachWintun: boolean, routeIp: string | null) => void;
  onUpsertNode: (input: UpsertRelayNodeInput) => void;
  onRemoveNode: (nodeId: string) => void;
}

function formatRedundancyBadge(state: ActiveRedundancyState): {
  label: string;
  classes: string;
}
{
  switch (state)
  {
    case "dual_path_active":
      return {
        label: "Dual-Path ECMP Active",
        classes: "bg-indigo-500/15 border-indigo-500/35 text-indigo-300",
      };
    case "causal_fec_active":
      return {
        label: "Tetrys Causal FEC Active",
        classes: "bg-amber-500/15 border-amber-500/35 text-amber-300",
      };
    default:
      return {
        label: "Single-Path · 0% Overhead",
        classes: "bg-emerald-500/15 border-emerald-500/35 text-emerald-300",
      };
  }
}

export function RouteOptimizerCard({
  optimizer,
  splitTunnel,
  activeRelayEndpoint,
  busy,
  onSetRedundancyMode,
  onSeedSimulatedMesh,
  onProbeNodes,
  onConnectBestNode,
  onUpsertNode,
  onRemoveNode,
}: RouteOptimizerCardProps)
{
  const [newLabel, setNewLabel] = useState<string>("");
  const [newEndpoint, setNewEndpoint] = useState<string>("");
  const [newPsk, setNewPsk] = useState<string>("");
  const [newProfile, setNewProfile] =
    useState<StealthProfile>("quic_masque_443");
  const [attachOnBest, setAttachOnBest] = useState<boolean>(false);

  const nodes = optimizer?.nodes ?? [];
  const probing = optimizer?.probing ?? false;
  const mode = optimizer?.redundancyMode ?? "adaptive";
  const activeState = optimizer?.activeRedundancy ?? "clean_single_path";
  const redBadge = formatRedundancyBadge(activeState);

  const canAttachWintun =
    (splitTunnel?.driverAvailable ?? false) &&
    (splitTunnel?.isElevated ?? false);

  const primaryNode =
    nodes.find((n) => n.id === optimizer?.primaryNodeId) ?? null;

  const handleAddNode = () =>
  {
    const ep = newEndpoint.trim();
    if (ep.length === 0)
    {
      return;
    }
    onUpsertNode({
      label: newLabel.trim(),
      endpoint: ep,
      psk: newPsk.trim().length > 0 ? newPsk.trim() : null,
      stealthProfile: newProfile,
    });
    setNewLabel("");
    setNewEndpoint("");
    setNewPsk("");
  };

  const handleConnectBest = () =>
  {
    const routeIp = primaryNode?.isSimulatedLocal
      ? "198.18.0.254"
      : splitTunnel?.candidateGameIp ?? "198.18.0.254";
    onConnectBestNode(canAttachWintun && attachOnBest, routeIp);
  };

  return (
    <section className="rounded-2xl bg-slate-900/70 border border-slate-800/90 p-5 shadow-xl">
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 mb-3">
        <div>
          <div className="flex items-center gap-2 flex-wrap">
            <GitFork className="h-4 w-4 text-cyan-400" />
            <h3 className="text-sm font-semibold text-white">
              Multi-Node Route Optimizer, Paris-Flow Prober &amp; Tetrys Causal FEC
            </h3>
            <span
              className={`inline-flex items-center gap-1.5 text-[11px] font-medium px-2.5 py-0.5 rounded-full border ${redBadge.classes}`}
            >
              {redBadge.label}
            </span>
            {optimizer?.estimatedImprovementMs !== null &&
              optimizer?.estimatedImprovementMs !== undefined &&
              optimizer.estimatedImprovementMs > 0 && (
                <span className="text-[11px] font-medium px-2 py-0.5 rounded-full bg-cyan-500/15 border border-cyan-500/35 text-cyan-300 font-mono">
                  Est. -{optimizer.estimatedImprovementMs.toFixed(1)} ms vs Direct
                </span>
              )}
          </div>
          <p className="text-xs text-slate-400 mt-1">
            {optimizer?.recommendedAction ??
              "Scores Direct vs candidate relays via ECMP-locked Paris-flow two-leg probes (Client->Relay + Relay->Game) with 0 ms causal FEC."}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={mode}
            onChange={(e) =>
              onSetRedundancyMode(e.target.value as RedundancyMode)
            }
            disabled={busy}
            aria-label="Anti-Packet-Loss Redundancy Mode"
            className="text-xs rounded-lg bg-slate-950/80 border border-slate-700 px-2.5 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500/60"
          >
            <option value="adaptive">
              Adaptive (0% Idle -&gt; FEC / Dual-Path on Loss)
            </option>
            <option value="causal_fec">
              Always Causal FEC (Tetrys Sliding XOR)
            </option>
            <option value="dual_path">
              Always Dual-Path ECMP Replication
            </option>
            <option value="off">Redundancy Off (Single-Path 0%)</option>
          </select>

          <button
            onClick={onSeedSimulatedMesh}
            disabled={busy || probing}
            className="flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg bg-indigo-500/15 hover:bg-indigo-500/25 border border-indigo-500/35 text-indigo-200 transition disabled:opacity-45 cursor-pointer"
            title="Spawn 3 live local ChaCha20-Poly1305 relays (Singapore, Mumbai, Tokyo profiles) on 127.0.0.1 and benchmark them"
          >
            <Sparkles className="h-3.5 w-3.5" />
            Simulate 3-Node Mesh
          </button>

          <button
            onClick={onProbeNodes}
            disabled={busy || probing || nodes.length === 0}
            className="flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg bg-slate-800/80 hover:bg-slate-700/80 border border-slate-700 text-slate-200 transition disabled:opacity-45 cursor-pointer"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${probing ? "animate-spin" : ""}`}
            />
            {probing ? "Probing..." : "Probe Nodes"}
          </button>

          <button
            onClick={handleConnectBest}
            disabled={busy || probing || nodes.length === 0}
            className="flex items-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-200 transition disabled:opacity-45 cursor-pointer"
          >
            <Zap className="h-3.5 w-3.5" />
            Connect Best Relay
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 mb-3">
        <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-3">
          <div className="text-[11px] text-slate-400">
            Direct ISP Baseline Score
          </div>
          <div className="text-sm font-semibold text-white mt-0.5 font-mono">
            {optimizer?.directScore !== null &&
            optimizer?.directScore !== undefined
              ? `${optimizer.directScore.toFixed(1)} pts`
              : "Awaiting Target"}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 font-mono">
            RTT{" "}
            {optimizer?.directRttMs !== null &&
            optimizer?.directRttMs !== undefined
              ? `${optimizer.directRttMs.toFixed(1)} ms`
              : "—"}{" "}
            · Loss {(optimizer?.directLossPct ?? 0).toFixed(1)}%
          </div>
        </div>

        <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-3">
          <div className="text-[11px] text-slate-400">
            Winning Primary Relay
          </div>
          <div className="text-sm font-semibold text-cyan-300 mt-0.5 truncate">
            {primaryNode ? primaryNode.label : "No Primary Ranked"}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 font-mono">
            {primaryNode && primaryNode.score !== null
              ? `${primaryNode.estimatedTotalRttMs?.toFixed(1) ?? "—"} ms · ${primaryNode.score.toFixed(1)} pts`
              : "Seed mesh or add VPS"}
          </div>
        </div>

        <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-3">
          <div className="text-[11px] text-slate-400">
            Tetrys Causal FEC (0ms Delay)
          </div>
          <div className="text-sm font-semibold text-amber-300 mt-0.5 font-mono">
            {optimizer?.fecFramesTx ?? 0} parity /{" "}
            {optimizer?.fecRecoveries ?? 0} recovered
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            Sliding XOR window (W=4, S=3)
          </div>
        </div>

        <div className="rounded-xl bg-slate-950/70 border border-slate-800/80 p-3">
          <div className="text-[11px] text-slate-400">
            Dual-Path ECMP Replication
          </div>
          <div className="text-sm font-semibold text-indigo-300 mt-0.5 font-mono">
            {optimizer?.dualPathDuplicatesTx ?? 0} dup TX /{" "}
            {optimizer?.dedupDrops ?? 0} deduped
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            64-packet first-arrival bitmap
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-12 gap-2 mb-3 p-3 rounded-xl bg-slate-950/60 border border-slate-800/80">
        <input
          type="text"
          value={newLabel}
          onChange={(e) => setNewLabel(e.target.value)}
          disabled={busy}
          placeholder="Node Label (e.g. Singapore VPS #1)"
          className="md:col-span-3 text-xs px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
        />
        <input
          type="text"
          value={newEndpoint}
          onChange={(e) => setNewEndpoint(e.target.value)}
          disabled={busy}
          placeholder="VPS IP:Port (e.g. 203.0.113.10:443)"
          className="md:col-span-3 text-xs px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
        />
        <input
          type="password"
          value={newPsk}
          onChange={(e) => setNewPsk(e.target.value)}
          disabled={busy}
          placeholder="PSK (optional dev default)"
          className="md:col-span-2 text-xs px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
        />
        <select
          value={newProfile}
          onChange={(e) => setNewProfile(e.target.value as StealthProfile)}
          disabled={busy}
          className="md:col-span-2 text-xs rounded-lg bg-slate-900 border border-slate-700 px-2 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500/60"
        >
          <option value="quic_masque_443">QUIC :443 Stealth</option>
          <option value="standard">Standard :51820</option>
        </select>
        <button
          onClick={handleAddNode}
          disabled={busy || newEndpoint.trim().length === 0}
          className="md:col-span-2 flex items-center justify-center gap-1.5 text-xs font-medium px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 transition disabled:opacity-45 cursor-pointer"
        >
          <Plus className="h-3.5 w-3.5" />
          Add Node
        </button>

        <div className="md:col-span-12 flex items-center justify-between pt-1">
          <label
            className={`inline-flex items-center gap-2 text-xs ${
              canAttachWintun
                ? "text-slate-300 cursor-pointer"
                : "text-slate-500 cursor-not-allowed"
            }`}
          >
            <input
              type="checkbox"
              checked={canAttachWintun && attachOnBest}
              onChange={(e) => setAttachOnBest(e.target.checked)}
              disabled={busy || !canAttachWintun}
              className="rounded border-slate-700 bg-slate-900 text-cyan-500"
            />
            <span>
              Auto-attach Wintun /32 route when clicking &quot;Connect Best
              Relay&quot;
            </span>
          </label>
          <span className="text-[11px] text-slate-500 flex items-center gap-1">
            <Cpu className="h-3 w-3" />
            Score = Est. RTT + 1.8×Jitter + 2.5×Loss%
          </span>
        </div>
      </div>

      {nodes.length > 0 && (
        <div className="overflow-x-auto rounded-xl border border-slate-800/80 bg-slate-950/50">
          <table className="w-full text-left text-xs">
            <thead className="text-[11px] uppercase text-slate-400 border-b border-slate-800/80 bg-slate-950/80">
              <tr>
                <th className="py-2.5 px-3">Role</th>
                <th className="py-2.5 px-3">Relay Node</th>
                <th className="py-2.5 px-3">Leg 1 (PC-&gt;Relay)</th>
                <th className="py-2.5 px-3">Leg 2 (Relay-&gt;Game)</th>
                <th className="py-2.5 px-3">Est. Total RTT</th>
                <th className="py-2.5 px-3">Jitter / Loss</th>
                <th className="py-2.5 px-3">RON Score</th>
                <th className="py-2.5 px-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {nodes.map((node) =>
              {
                const isPrimary = node.role === "Primary";
                const isBackup = node.role.startsWith("Backup");
                const isConnectedNode =
                  activeRelayEndpoint !== null &&
                  activeRelayEndpoint === node.endpoint;
                return (
                  <tr
                    key={node.id}
                    className={
                      isPrimary ? "bg-cyan-500/5" : "hover:bg-slate-900/50"
                    }
                  >
                    <td className="py-2.5 px-3">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span
                          className={`inline-block text-[11px] font-medium px-2 py-0.5 rounded-full border ${
                            isPrimary
                              ? "bg-cyan-500/15 border-cyan-500/35 text-cyan-300"
                              : isBackup
                              ? "bg-indigo-500/15 border-indigo-500/35 text-indigo-300"
                              : node.reachable
                              ? "bg-slate-800 border-slate-700 text-slate-300"
                              : "bg-rose-500/10 border-rose-500/30 text-rose-300"
                          }`}
                        >
                          {node.role}
                        </span>
                        {isConnectedNode && (
                          <span className="inline-block text-[10px] font-medium px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/35 text-emerald-300">
                            Connected
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="font-medium text-slate-100">
                        {node.label}
                      </div>
                      <div className="text-[11px] text-slate-500 font-mono">
                        {node.endpoint} ·{" "}
                        {node.stealthProfile === "quic_masque_443"
                          ? "QUIC :443"
                          : "Std :51820"}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-200">
                      {node.clientToRelayRttMs !== null
                        ? `${node.clientToRelayRttMs.toFixed(1)} ms`
                        : "—"}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-200">
                      {node.relayToTargetRttMs !== null
                        ? `${node.relayToTargetRttMs.toFixed(1)} ms`
                        : "—"}
                    </td>
                    <td className="py-2.5 px-3 font-mono font-semibold text-cyan-300">
                      {node.estimatedTotalRttMs !== null
                        ? `${node.estimatedTotalRttMs.toFixed(1)} ms`
                        : "—"}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-300">
                      {node.jitterMs !== null
                        ? `${node.jitterMs.toFixed(1)} ms`
                        : "—"}{" "}
                      / {node.lossPct.toFixed(0)}%
                    </td>
                    <td className="py-2.5 px-3 font-mono font-semibold text-emerald-300">
                      {node.score !== null ? node.score.toFixed(1) : "—"}
                    </td>
                    <td className="py-2.5 px-3 text-right">
                      <button
                        onClick={() => onRemoveNode(node.id)}
                        disabled={busy}
                        title="Remove relay node"
                        className="p-1.5 rounded-lg text-slate-400 hover:text-rose-300 hover:bg-rose-500/10 transition cursor-pointer"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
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
