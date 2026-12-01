import type { PingSample } from "../types/leyline";
import {
  PING_GREEN_MAX_MS,
  PING_YELLOW_MAX_MS,
  rttZoneColor,
} from "../utils/format";

interface PingSparklineProps
{
  samples: PingSample[];
}

export function PingSparkline({ samples }: PingSparklineProps)
{
  const width = 560;
  const height = 110;
  const padX = 8;
  const padY = 12;

  const rtts = samples
    .map((s) => s.rttMs)
    .filter((v): v is number => v !== null);
  const maxVal = Math.max(180, ...(rtts.length ? rtts : [100])) * 1.15;

  const segments: string[][] = [];
  let currentSegment: string[] = [];
  let lastCoord: { x: number; y: number; rtt: number } | null = null;
  const lostIndices: number[] = [];
  const count = Math.max(samples.length, 2);

  for (let idx = 0; idx < samples.length; idx++)
  {
    const sample = samples[idx];
    const x =
      samples.length === 1
        ? width - padX
        : padX + (idx / (count - 1)) * (width - padX * 2);
    if (sample.rttMs === null)
    {
      lostIndices.push(x);
      if (currentSegment.length > 0)
      {
        segments.push(currentSegment);
        currentSegment = [];
      }
      continue;
    }
    const y =
      height -
      padY -
      Math.min(1, sample.rttMs / maxVal) * (height - padY * 2);
    lastCoord = { x, y, rtt: sample.rttMs };
    currentSegment.push(`${x.toFixed(1)},${y.toFixed(1)}`);
  }
  if (currentSegment.length > 0)
  {
    segments.push(currentSegment);
  }

  const yGreen =
    height - padY - (PING_GREEN_MAX_MS / maxVal) * (height - padY * 2);
  const yYellow =
    height - padY - (PING_YELLOW_MAX_MS / maxVal) * (height - padY * 2);
  const pctYellow = `${Math.max(0, Math.min(100, (yYellow / height) * 100)).toFixed(2)}%`;
  const pctGreen = `${Math.max(0, Math.min(100, (yGreen / height) * 100)).toFixed(2)}%`;

  return (
    <div className="rounded-xl bg-slate-950/75 border border-slate-800/80 p-3">
      <div className="flex items-center justify-between text-[11px] text-slate-500 mb-1.5">
        <span>Rolling 1s RTT Timeline ({samples.length} samples)</span>
        <div className="flex items-center gap-3">
          <span className="text-emerald-400/90">
            ── &le;{PING_GREEN_MAX_MS}ms Green
          </span>
          <span className="text-amber-400/90">
            ── {PING_GREEN_MAX_MS}–{PING_YELLOW_MAX_MS}ms Yellow
          </span>
          <span className="text-rose-400/90">
            ── &gt;{PING_YELLOW_MAX_MS}ms Red
          </span>
        </div>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="w-full h-28 overflow-visible"
        role="img"
        aria-label="Live ping timeline"
      >
        <defs>
          <linearGradient
            id="leyline-ping-zone-gradient"
            gradientUnits="userSpaceOnUse"
            x1="0"
            y1="0"
            x2="0"
            y2={height}
          >
            <stop offset="0%" stopColor="#fb7185" />
            <stop offset={pctYellow} stopColor="#fb7185" />
            <stop offset={pctYellow} stopColor="#fbbf24" />
            <stop offset={pctGreen} stopColor="#fbbf24" />
            <stop offset={pctGreen} stopColor="#34d399" />
            <stop offset="100%" stopColor="#34d399" />
          </linearGradient>
        </defs>

        <line
          x1={padX}
          y1={yGreen}
          x2={width - padX}
          y2={yGreen}
          stroke="rgba(52, 211, 153, 0.25)"
          strokeDasharray="4 4"
        />
        <line
          x1={padX}
          y1={yYellow}
          x2={width - padX}
          y2={yYellow}
          stroke="rgba(251, 191, 36, 0.25)"
          strokeDasharray="4 4"
        />

        {lostIndices.map((x, i) => (
          <line
            key={`${x}-${i}`}
            x1={x}
            y1={padY}
            x2={x}
            y2={height - padY}
            stroke="rgba(244, 63, 94, 0.55)"
            strokeWidth="2"
          />
        ))}

        {segments.map(
          (seg, idx) =>
            seg.length >= 2 && (
              <polyline
                key={`seg-${idx}`}
                fill="none"
                stroke="url(#leyline-ping-zone-gradient)"
                strokeWidth="2.4"
                strokeLinejoin="round"
                strokeLinecap="round"
                points={seg.join(" ")}
              />
            )
        )}

        {lastCoord && (
          <circle
            cx={lastCoord.x}
            cy={lastCoord.y}
            r="3.5"
            fill={rttZoneColor(lastCoord.rtt)}
          />
        )}
      </svg>
    </div>
  );
}
