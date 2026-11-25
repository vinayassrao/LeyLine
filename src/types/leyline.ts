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
