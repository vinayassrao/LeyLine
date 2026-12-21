import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  Activity,
  Network,
  Settings,
  Wrench,
} from "lucide-react";
import { ActiveServerCard } from "./components/ActiveServerCard";
import { ConnectionsTable } from "./components/ConnectionsTable";
import { DnsBenchmarkCard } from "./components/DnsBenchmarkCard";
import { HeaderBar } from "./components/HeaderBar";
import { HeroBoostCard } from "./components/HeroBoostCard";
import { LatencyMetricsCard } from "./components/LatencyMetricsCard";
import { ProcessStatusCard } from "./components/ProcessStatusCard";
import { QosPriorityCard } from "./components/QosPriorityCard";
import {
  RelayTunnelCard,
  type RelayConnectOptions,
} from "./components/RelayTunnelCard";
import {
  RouteOptimizerCard,
  type UpsertRelayNodeInput,
} from "./components/RouteOptimizerCard";
import { SettingsView } from "./components/SettingsView";
import { SplitTunnelCard } from "./components/SplitTunnelCard";
import { TracerouteCard } from "./components/TracerouteCard";
import type {
  DiagnosticsSnapshot,
  RedundancyMode,
  ResetNetworkResult,
  SplitTunnelMode,
} from "./types/leyline";

type AppTab = "overview" | "routes" | "tools" | "settings";

export default function App()
{
  const [activeTab, setActiveTab] = useState<AppTab>("overview");
  const [snapshot, setSnapshot] = useState<DiagnosticsSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);
  const [qosBusy, setQosBusy] = useState(false);
  const [tunnelBusy, setTunnelBusy] = useState(false);
  const [relayBusy, setRelayBusy] = useState(false);
  const [optimizerBusy, setOptimizerBusy] = useState(false);
  const [autoBoostBusy, setAutoBoostBusy] = useState(false);
  const [dnsFlushMsg, setDnsFlushMsg] = useState<string | null>(null);
  const [tunnelLoopbackMsg, setTunnelLoopbackMsg] = useState<string | null>(null);
  const [relayPingMsg, setRelayPingMsg] = useState<string | null>(null);
  const [resetMsg, setResetMsg] = useState<string | null>(null);

  const toErrorMessage = (err: unknown): string =>
    err instanceof Error ? err.message : String(err);

  const runSnapshotCommand = useCallback(
    async (command: string, args?: Record<string, unknown>) =>
    {
      try
      {
        const next = await invoke<DiagnosticsSnapshot>(command, args);
        setSnapshot(next);
        setError(null);
      }
      catch (err)
      {
        setError(toErrorMessage(err));
      }
    },
    []
  );

  const refreshNow = useCallback(async () =>
  {
    setScanning(true);
    try
    {
      await runSnapshotCommand("get_diagnostics_snapshot");
    }
    finally
    {
      setScanning(false);
    }
  }, [runSnapshotCommand]);

  useEffect(() =>
  {
    void refreshNow();
    const unlistenPromise = listen<DiagnosticsSnapshot>(
      "leyline://diagnostics-snapshot",
      (event) =>
      {
        setSnapshot(event.payload);
        setError(null);
      }
    );

    return () =>
    {
      void unlistenPromise.then((unlisten) => unlisten());
    };
  }, [refreshNow]);

  const handleSetCustomTarget = async (ip: string | null) =>
  {
    await runSnapshotCommand("set_custom_probe_target", {
      ip,
      port: 443,
      label: ip ? `Test Target (${ip})` : null,
    });
  };

  const handleRunTraceroute = async () =>
  {
    try
    {
      await invoke("trigger_traceroute", {
        ip: snapshot?.latency.isCustomTarget
          ? snapshot.latency.targetIp
          : null,
      });
      void refreshNow();
    }
    catch (err)
    {
      setError(toErrorMessage(err));
    }
  };

  const handleQosAction = async (
    command: "enable_qos_policy" | "disable_qos_policy" | "refresh_qos_status",
    args?: Record<string, unknown>
  ) =>
  {
    setQosBusy(true);
    try
    {
      await runSnapshotCommand(command, args);
    }
    finally
    {
      setQosBusy(false);
    }
  };

  const handleRunDnsBenchmark = async (domain: string, regionLabel: string) =>
  {
    setDnsFlushMsg(null);
    try
    {
      await invoke("trigger_dns_benchmark", { domain, regionLabel });
      void refreshNow();
    }
    catch (err)
    {
      setError(toErrorMessage(err));
    }
  };

  const handleFlushDnsCache = async () =>
  {
    try
    {
      const result = await invoke<string>("flush_dns_cache");
      setDnsFlushMsg(result);
      setError(null);
    }
    catch (err)
    {
      setError(toErrorMessage(err));
    }
  };

  const handleStartSplitTunnel = async (
    targetIp: string | null,
    mode: SplitTunnelMode
  ) =>
  {
    setTunnelBusy(true);
    setTunnelLoopbackMsg(null);
    try
    {
      await runSnapshotCommand("enable_split_tunnel", { targetIp, mode });
    }
    finally
    {
      setTunnelBusy(false);
    }
  };

  const handleStopSplitTunnel = async () =>
  {
    setTunnelBusy(true);
    setTunnelLoopbackMsg(null);
    try
    {
      await runSnapshotCommand("disable_split_tunnel");
    }
    finally
    {
      setTunnelBusy(false);
    }
  };

  const handleVerifyLoopback = async () =>
  {
    setTunnelBusy(true);
    try
    {
      const msg = await invoke<string>("test_split_tunnel_loopback");
      setTunnelLoopbackMsg(msg);
      setError(null);
      void refreshNow();
    }
    catch (err)
    {
      setError(toErrorMessage(err));
    }
    finally
    {
      setTunnelBusy(false);
    }
  };

  const handleConnectRelay = async (opts: RelayConnectOptions) =>
  {
    setRelayBusy(true);
    setRelayPingMsg(null);
    try
    {
      await runSnapshotCommand("connect_relay_tunnel", {
        endpoint: opts.endpoint,
        psk: opts.psk,
        stealthProfile: opts.stealthProfile,
        useLocalTestRelay: opts.useLocalTestRelay,
        attachWintunRoute: opts.attachWintunRoute,
        routeTargetIp: opts.routeTargetIp,
      });
    }
    finally
    {
      setRelayBusy(false);
    }
  };

  const handleDisconnectRelay = async () =>
  {
    setRelayBusy(true);
    setRelayPingMsg(null);
    try
    {
      await runSnapshotCommand("disconnect_relay_tunnel");
    }
    finally
    {
      setRelayBusy(false);
    }
  };

  const handlePingRelay = async () =>
  {
    setRelayBusy(true);
    try
    {
      const msg = await invoke<string>("ping_relay_tunnel");
      setRelayPingMsg(msg);
      setError(null);
      void refreshNow();
    }
    catch (err)
    {
      setError(toErrorMessage(err));
    }
    finally
    {
      setRelayBusy(false);
    }
  };

  const handleSetRedundancyMode = async (mode: RedundancyMode) =>
  {
    setOptimizerBusy(true);
    try
    {
      await runSnapshotCommand("set_redundancy_mode", { mode });
    }
    finally
    {
      setOptimizerBusy(false);
    }
  };

  const handleSeedSimulatedMesh = async () =>
  {
    setOptimizerBusy(true);
    try
    {
      await runSnapshotCommand("seed_simulated_relay_mesh");
    }
    finally
    {
      setOptimizerBusy(false);
    }
  };

  const handleProbeRelayNodes = async () =>
  {
    try
    {
      await invoke("probe_relay_nodes");
      void refreshNow();
    }
    catch (err)
    {
      setError(toErrorMessage(err));
    }
  };

  const handleConnectBestNode = async (
    attachWintunRoute: boolean,
    routeTargetIp: string | null
  ) =>
  {
    setOptimizerBusy(true);
    setRelayPingMsg(null);
    try
    {
      await runSnapshotCommand("connect_best_relay_node", {
        attachWintunRoute,
        routeTargetIp,
      });
    }
    finally
    {
      setOptimizerBusy(false);
    }
  };

  const handleUpsertRelayNode = async (input: UpsertRelayNodeInput) =>
  {
    setOptimizerBusy(true);
    try
    {
      await runSnapshotCommand("upsert_relay_node", {
        label: input.label,
        endpoint: input.endpoint,
        psk: input.psk,
        stealthProfile: input.stealthProfile,
      });
    }
    finally
    {
      setOptimizerBusy(false);
    }
  };

  const handleRemoveRelayNode = async (nodeId: string) =>
  {
    setOptimizerBusy(true);
    try
    {
      await runSnapshotCommand("remove_relay_node", { nodeId });
    }
    finally
    {
      setOptimizerBusy(false);
    }
  };

  const handleToggleAutoBoost = async (enabled: boolean) =>
  {
    setAutoBoostBusy(true);
    try
    {
      await runSnapshotCommand("set_auto_boost_enabled", { enabled });
    }
    finally
    {
      setAutoBoostBusy(false);
    }
  };

  const handleResetNetwork = async () =>
  {
    setAutoBoostBusy(true);
    setResetMsg(null);
    try
    {
      const result = await invoke<ResetNetworkResult>("reset_network_state");
      setSnapshot(result.snapshot);
      setResetMsg(result.message);
      setError(null);
    }
    catch (err)
    {
      setError(toErrorMessage(err));
    }
    finally
    {
      setAutoBoostBusy(false);
    }
  };

  const handleMinimizeToTray = async () =>
  {
    try
    {
      await invoke("minimize_to_tray");
    }
    catch (err)
    {
      setError(toErrorMessage(err));
    }
  };

  const locator = snapshot?.locator ?? null;
  const activeRegion = locator?.activeGameServer?.geo.region ?? "unknown";
  const tabs: Array<{ id: AppTab; label: string; icon: typeof Activity }> = [
    { id: "overview", label: "Overview", icon: Activity },
    { id: "routes", label: "Routes & Relays", icon: Network },
    { id: "tools", label: "Network Tools", icon: Wrench },
    { id: "settings", label: "Settings", icon: Settings },
  ];

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-950 via-[#070d1f] to-slate-950 text-slate-100 p-6 flex flex-col gap-5">
      <HeaderBar
        isElevated={locator?.radar.isElevated ?? null}
        scanning={scanning}
        currentRttMs={snapshot?.latency.currentRttMs ?? null}
        health={snapshot?.latency.health ?? "unknown"}
        healthReason={snapshot?.latency.healthReason}
        onScanNow={() => void refreshNow()}
        onMinimizeToTray={() => void handleMinimizeToTray()}
      />

      <nav className="flex items-center gap-2 border-b border-slate-800/80 pb-3 overflow-x-auto">
        {tabs.map((tab) =>
        {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`flex items-center gap-2 text-xs font-medium px-3.5 py-2 rounded-xl border transition cursor-pointer whitespace-nowrap ${
                isActive
                  ? "bg-cyan-500/15 border-cyan-400/35 text-cyan-200"
                  : "bg-slate-900/60 border-slate-800/80 text-slate-400 hover:text-slate-200 hover:border-slate-700"
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {tab.label}
            </button>
          );
        })}
      </nav>

      {error && (
        <div className="rounded-xl bg-rose-500/10 border border-rose-500/30 px-4 py-3 text-xs text-rose-300">
          IPC Error: {error}
        </div>
      )}

      {activeTab === "overview" && (
        <div className="flex flex-col gap-5">
          <HeroBoostCard
            autoBoost={snapshot?.autoBoost ?? null}
            relay={snapshot?.relay ?? null}
            server={locator?.activeGameServer ?? null}
            gameDetected={locator?.radar.detected ?? false}
            health={snapshot?.latency.health ?? "unknown"}
            busy={autoBoostBusy || optimizerBusy || relayBusy}
            onToggleAutoBoost={(enabled) => void handleToggleAutoBoost(enabled)}
            onConnectBest={() =>
              void handleConnectBestNode(
                Boolean(locator?.radar.isElevated),
                locator?.activeGameServer?.remoteAddr ?? null
              )
            }
            onDisconnectRelay={() => void handleDisconnectRelay()}
          />

          <LatencyMetricsCard
            latency={snapshot?.latency ?? null}
            onSetCustomTarget={(ip) => void handleSetCustomTarget(ip)}
          />

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <ProcessStatusCard radar={locator?.radar ?? null} />
            <ActiveServerCard
              server={locator?.activeGameServer ?? null}
              udpCapture={locator?.udpCapture ?? null}
              gameDetected={locator?.radar.detected ?? false}
              health={snapshot?.latency.health ?? "unknown"}
              healthReason={snapshot?.latency.healthReason}
            />
          </div>
        </div>
      )}

      {activeTab === "routes" && (
        <div className="flex flex-col gap-5">
          <RouteOptimizerCard
            optimizer={snapshot?.optimizer ?? null}
            splitTunnel={snapshot?.splitTunnel ?? null}
            activeRelayEndpoint={
              snapshot?.relay.state === "connected"
                ? snapshot.relay.endpoint
                : null
            }
            busy={optimizerBusy}
            onSetRedundancyMode={(mode) => void handleSetRedundancyMode(mode)}
            onSeedSimulatedMesh={() => void handleSeedSimulatedMesh()}
            onProbeNodes={() => void handleProbeRelayNodes()}
            onConnectBestNode={(attach, ip) =>
              void handleConnectBestNode(attach, ip)
            }
            onUpsertNode={(input) => void handleUpsertRelayNode(input)}
            onRemoveNode={(id) => void handleRemoveRelayNode(id)}
          />

          <RelayTunnelCard
            relay={snapshot?.relay ?? null}
            splitTunnel={snapshot?.splitTunnel ?? null}
            busy={relayBusy}
            pingMessage={relayPingMsg}
            onConnectRelay={(opts) => void handleConnectRelay(opts)}
            onDisconnectRelay={() => void handleDisconnectRelay()}
            onPingRelay={() => void handlePingRelay()}
          />

          <SplitTunnelCard
            tunnel={snapshot?.splitTunnel ?? null}
            busy={tunnelBusy}
            loopbackMessage={tunnelLoopbackMsg}
            onStartTunnel={(targetIp, mode) =>
              void handleStartSplitTunnel(targetIp, mode)
            }
            onStopTunnel={() => void handleStopSplitTunnel()}
            onVerifyLoopback={() => void handleVerifyLoopback()}
          />
        </div>
      )}

      {activeTab === "tools" && (
        <div className="flex flex-col gap-5">
          <TracerouteCard
            report={snapshot?.traceroute ?? null}
            running={snapshot?.tracerouteRunning ?? false}
            hasTarget={Boolean(snapshot?.latency.targetIp)}
            onRunTrace={() => void handleRunTraceroute()}
          />

          <QosPriorityCard
            qos={snapshot?.qos ?? null}
            busy={qosBusy}
            onEnableQos={(dscpValue) =>
              void handleQosAction("enable_qos_policy", { dscpValue })
            }
            onDisableQos={() => void handleQosAction("disable_qos_policy")}
            onRefreshQos={() => void handleQosAction("refresh_qos_status")}
          />

          <DnsBenchmarkCard
            report={snapshot?.dnsBenchmark ?? null}
            running={snapshot?.dnsBenchmarkRunning ?? false}
            activeRegion={activeRegion}
            flushMessage={dnsFlushMsg}
            onRunBenchmark={(domain, regionLabel) =>
              void handleRunDnsBenchmark(domain, regionLabel)
            }
            onFlushDnsCache={() => void handleFlushDnsCache()}
          />

          <ConnectionsTable
            udpFlows={locator?.udpFlows ?? []}
            tcpConnections={locator?.tcpConnections ?? []}
          />
        </div>
      )}

      {activeTab === "settings" && (
        <SettingsView
          snapshot={snapshot}
          busy={autoBoostBusy}
          resetMessage={resetMsg}
          onResetNetwork={() => void handleResetNetwork()}
        />
      )}
    </div>
  );
}
