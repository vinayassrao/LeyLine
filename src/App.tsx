import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { ActiveServerCard } from "./components/ActiveServerCard";
import { ConnectionsTable } from "./components/ConnectionsTable";
import { HeaderBar } from "./components/HeaderBar";
import { LatencyMetricsCard } from "./components/LatencyMetricsCard";
import { ProcessStatusCard } from "./components/ProcessStatusCard";
import { TracerouteCard } from "./components/TracerouteCard";
import type { DiagnosticsSnapshot } from "./types/leyline";

export default function App()
{
  const [snapshot, setSnapshot] = useState<DiagnosticsSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);

  const refreshNow = useCallback(async () =>
  {
    setScanning(true);
    try
    {
      const next = await invoke<DiagnosticsSnapshot>("get_diagnostics_snapshot");
      setSnapshot(next);
      setError(null);
    }
    catch (err)
    {
      setError(err instanceof Error ? err.message : String(err));
    }
    finally
    {
      setScanning(false);
    }
  }, []);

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
    try
    {
      const next = await invoke<DiagnosticsSnapshot>("set_custom_probe_target", {
        ip,
        port: 443,
        label: ip ? `Test Target (${ip})` : null,
      });
      setSnapshot(next);
      setError(null);
    }
    catch (err)
    {
      setError(err instanceof Error ? err.message : String(err));
    }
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
      setError(err instanceof Error ? err.message : String(err));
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
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const locator = snapshot?.locator ?? null;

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

      {error && (
        <div className="rounded-xl bg-rose-500/10 border border-rose-500/30 px-4 py-3 text-xs text-rose-300">
          IPC Error: {error}
        </div>
      )}

      <ProcessStatusCard radar={locator?.radar ?? null} />

      <ActiveServerCard
        server={locator?.activeGameServer ?? null}
        udpCapture={locator?.udpCapture ?? null}
        gameDetected={locator?.radar.detected ?? false}
        health={snapshot?.latency.health ?? "unknown"}
        healthReason={snapshot?.latency.healthReason}
      />

      <LatencyMetricsCard
        latency={snapshot?.latency ?? null}
        onSetCustomTarget={(ip) => void handleSetCustomTarget(ip)}
      />

      <TracerouteCard
        report={snapshot?.traceroute ?? null}
        running={snapshot?.tracerouteRunning ?? false}
        hasTarget={Boolean(snapshot?.latency.targetIp)}
        onRunTrace={() => void handleRunTraceroute()}
      />

      <ConnectionsTable
        udpFlows={locator?.udpFlows ?? []}
        tcpConnections={locator?.tcpConnections ?? []}
      />
    </div>
  );
}
