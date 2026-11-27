import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { ActiveServerCard } from "./components/ActiveServerCard";
import { ConnectionsTable } from "./components/ConnectionsTable";
import { HeaderBar } from "./components/HeaderBar";
import { ProcessStatusCard } from "./components/ProcessStatusCard";
import type { ServerLocatorSnapshot } from "./types/leyline";

export default function App() {
  const [snapshot, setSnapshot] = useState<ServerLocatorSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);

  const refreshNow = useCallback(async () => {
    setScanning(true);
    try {
      const next = await invoke<ServerLocatorSnapshot>("get_locator_snapshot");
      setSnapshot(next);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setScanning(false);
    }
  }, []);

  useEffect(() => {
    void refreshNow();
    const unlistenPromise = listen<ServerLocatorSnapshot>(
      "leyline://locator-snapshot",
      (event) => {
        setSnapshot(event.payload);
        setError(null);
      }
    );

    return () => {
      void unlistenPromise.then((unlisten) => unlisten());
    };
  }, [refreshNow]);

  const handleMinimizeToTray = async () => {
    try {
      await invoke("minimize_to_tray");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-950 via-[#070d1f] to-slate-950 text-slate-100 p-6 flex flex-col gap-5">
      <HeaderBar
        isElevated={snapshot?.radar.isElevated ?? null}
        scanning={scanning}
        onScanNow={() => void refreshNow()}
        onMinimizeToTray={() => void handleMinimizeToTray()}
      />

      {error && (
        <div className="rounded-xl bg-rose-500/10 border border-rose-500/30 px-4 py-3 text-xs text-rose-300">
          IPC Error: {error}
        </div>
      )}

      <ProcessStatusCard radar={snapshot?.radar ?? null} />

      <ActiveServerCard
        server={snapshot?.activeGameServer ?? null}
        udpCapture={snapshot?.udpCapture ?? null}
        gameDetected={snapshot?.radar.detected ?? false}
      />

      <ConnectionsTable
        udpFlows={snapshot?.udpFlows ?? []}
        tcpConnections={snapshot?.tcpConnections ?? []}
      />
    </div>
  );
}
