import { useRef, useState } from "react";
import type { PingSample, ProbeMethod } from "../types/leyline";
import {
  PING_GREEN_MAX_MS,
  PING_YELLOW_MAX_MS,
  rttZoneColor,
} from "../utils/format";

interface PingSparklineProps
{
  samples: PingSample[];
}

interface PlotPoint
{
  idx: number;
  x: number;
  y: number;
  rtt: number;
  method: ProbeMethod;
}

const SVG_WIDTH = 640;
const SVG_HEIGHT = 165;
const PLOT_LEFT = 48;
const PLOT_RIGHT = 628;
const PLOT_TOP = 12;
const PLOT_BOTTOM = 142;
const PLOT_WIDTH = PLOT_RIGHT - PLOT_LEFT;
const PLOT_HEIGHT = PLOT_BOTTOM - PLOT_TOP;

function buildSmoothSplinePath(points: PlotPoint[]): string
{
  if (points.length === 0)
  {
    return "";
  }
  if (points.length === 1)
  {
    return `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  }

  let path = `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  for (let i = 0; i < points.length - 1; i++)
  {
    const p0 = points[Math.max(0, i - 1)];
    const p1 = points[i];
    const p2 = points[i + 1];
    const p3 = points[Math.min(points.length - 1, i + 2)];

    const cp1x = p1.x + (p2.x - p0.x) / 6;
    const cp1y = Math.max(
      PLOT_TOP,
      Math.min(PLOT_BOTTOM, p1.y + (p2.y - p0.y) / 6)
    );
    const cp2x = p2.x - (p3.x - p1.x) / 6;
    const cp2y = Math.max(
      PLOT_TOP,
      Math.min(PLOT_BOTTOM, p2.y - (p3.y - p1.y) / 6)
    );

    path += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
  }
  return path;
}

function formatMethodLabel(method: ProbeMethod): string
{
  switch (method)
  {
    case "icmp":
      return "ICMP";
    case "tcp_connect":
      return "TCP";
    default:
      return "None";
  }
}

export function PingSparkline({ samples }: PingSparklineProps)
{
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const rtts = samples
    .map((s) => s.rttMs)
    .filter((v): v is number => v !== null);
  const rawMax = Math.max(190, ...(rtts.length ? rtts : [100])) * 1.15;
  const maxVal = Math.ceil(rawMax / 20) * 20;

  const yGreen =
    PLOT_BOTTOM - (PING_GREEN_MAX_MS / maxVal) * PLOT_HEIGHT;
  const yYellow =
    PLOT_BOTTOM - (PING_YELLOW_MAX_MS / maxVal) * PLOT_HEIGHT;

  const pctYellow = `${Math.max(
    0,
    Math.min(100, ((yYellow - PLOT_TOP) / PLOT_HEIGHT) * 100)
  ).toFixed(2)}%`;
  const pctGreen = `${Math.max(
    0,
    Math.min(100, ((yGreen - PLOT_TOP) / PLOT_HEIGHT) * 100)
  ).toFixed(2)}%`;

  const segments: PlotPoint[][] = [];
  let currentSegment: PlotPoint[] = [];
  let lastCoord: PlotPoint | null = null;
  const lostMarkers: Array<{ x: number; idx: number }> = [];
  const allCoords: Array<{
    idx: number;
    x: number;
    y: number | null;
    rtt: number | null;
    method: ProbeMethod;
  }> = [];

  const count = Math.max(samples.length, 2);

  for (let idx = 0; idx < samples.length; idx++)
  {
    const sample = samples[idx];
    const x =
      samples.length === 1
        ? PLOT_RIGHT
        : PLOT_LEFT + (idx / (count - 1)) * PLOT_WIDTH;

    if (sample.rttMs === null)
    {
      lostMarkers.push({ x, idx });
      allCoords.push({
        idx,
        x,
        y: null,
        rtt: null,
        method: sample.method,
      });
      if (currentSegment.length > 0)
      {
        segments.push(currentSegment);
        currentSegment = [];
      }
      continue;
    }

    const y =
      PLOT_BOTTOM - Math.min(1, sample.rttMs / maxVal) * PLOT_HEIGHT;
    const pt: PlotPoint = {
      idx,
      x,
      y,
      rtt: sample.rttMs,
      method: sample.method,
    };
    allCoords.push(pt);
    lastCoord = pt;
    currentSegment.push(pt);
  }
  if (currentSegment.length > 0)
  {
    segments.push(currentSegment);
  }

  const updateHoverFromClientX = (clientX: number) =>
  {
    const svg = svgRef.current;
    if (!svg || samples.length === 0)
    {
      return;
    }
    const rect = svg.getBoundingClientRect();
    if (!rect.width)
    {
      return;
    }
    const svgX = ((clientX - rect.left) / rect.width) * SVG_WIDTH;
    const ratio = Math.max(0, Math.min(1, (svgX - PLOT_LEFT) / PLOT_WIDTH));
    const idx =
      samples.length === 1
        ? 0
        : Math.round(ratio * (samples.length - 1));
    setHoverIdx(idx);
  };

  const hovered = hoverIdx !== null ? allCoords[hoverIdx] ?? null : null;
  const oldestLabel =
    samples.length > 1 ? `-${samples.length - 1}s` : "Start";
  const midLabel =
    samples.length >= 6 ? `-${Math.round((samples.length - 1) / 2)}s` : "";

  return (
    <div className="rounded-xl bg-slate-950/75 border border-slate-800/80 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400 mb-2">
        <div className="flex items-center gap-2.5 flex-wrap">
          <span className="text-slate-300 font-medium">
            Rolling 1s RTT Timeline ({samples.length} samples)
          </span>
          {hovered && (
            <span
              className="font-mono px-2 py-0.5 rounded bg-slate-900 border border-slate-700/80"
              style={{
                color:
                  hovered.rtt !== null ? rttZoneColor(hovered.rtt) : "#fb7185",
              }}
            >
              {samples.length - 1 - hovered.idx === 0
                ? "Now"
                : `-${samples.length - 1 - hovered.idx}s`}{" "}
              ·{" "}
              {hovered.rtt !== null
                ? `${hovered.rtt.toFixed(1)} ms (${formatMethodLabel(hovered.method)})`
                : "Timed Out"}
            </span>
          )}
        </div>

        <div className="flex items-center gap-3">
          <span className="inline-flex items-center gap-1.5 text-emerald-400/90">
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
            &le;{PING_GREEN_MAX_MS}ms Green
          </span>
          <span className="inline-flex items-center gap-1.5 text-amber-400/90">
            <span className="h-2 w-2 rounded-full bg-amber-400" />
            {PING_GREEN_MAX_MS}–{PING_YELLOW_MAX_MS}ms Yellow
          </span>
          <span className="inline-flex items-center gap-1.5 text-rose-400/90">
            <span className="h-2 w-2 rounded-full bg-rose-400" />
            &gt;{PING_YELLOW_MAX_MS}ms Red
          </span>
        </div>
      </div>

      <svg
        ref={svgRef}
        viewBox={`0 0 ${SVG_WIDTH} ${SVG_HEIGHT}`}
        className="w-full h-36 overflow-visible select-none"
        role="img"
        aria-label="Live ping timeline"
      >
        <defs>
          <linearGradient
            id="leyline-ping-zone-gradient"
            gradientUnits="userSpaceOnUse"
            x1="0"
            y1={PLOT_TOP}
            x2="0"
            y2={PLOT_BOTTOM}
          >
            <stop offset="0%" stopColor="#fb7185" />
            <stop offset={pctYellow} stopColor="#fb7185" />
            <stop offset={pctYellow} stopColor="#fbbf24" />
            <stop offset={pctGreen} stopColor="#fbbf24" />
            <stop offset={pctGreen} stopColor="#34d399" />
            <stop offset="100%" stopColor="#34d399" />
          </linearGradient>

          <linearGradient
            id="leyline-ping-area-gradient"
            gradientUnits="userSpaceOnUse"
            x1="0"
            y1={PLOT_TOP}
            x2="0"
            y2={PLOT_BOTTOM}
          >
            <stop offset="0%" stopColor="#fb7185" stopOpacity="0.22" />
            <stop offset={pctYellow} stopColor="#fb7185" stopOpacity="0.16" />
            <stop offset={pctYellow} stopColor="#fbbf24" stopOpacity="0.15" />
            <stop offset={pctGreen} stopColor="#fbbf24" stopOpacity="0.12" />
            <stop offset={pctGreen} stopColor="#34d399" stopOpacity="0.18" />
            <stop offset="100%" stopColor="#34d399" stopOpacity="0.02" />
          </linearGradient>

          <filter
            id="leyline-soft-glow"
            x="-10%"
            y="-20%"
            width="120%"
            height="140%"
          >
            <feGaussianBlur stdDeviation="2" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* Subtle threshold severity background bands */}
        <rect
          x={PLOT_LEFT}
          y={PLOT_TOP}
          width={PLOT_WIDTH}
          height={Math.max(0, yYellow - PLOT_TOP)}
          fill="rgba(251, 113, 133, 0.045)"
          rx="3"
        />
        <rect
          x={PLOT_LEFT}
          y={yYellow}
          width={PLOT_WIDTH}
          height={Math.max(0, yGreen - yYellow)}
          fill="rgba(251, 191, 36, 0.04)"
        />
        <rect
          x={PLOT_LEFT}
          y={yGreen}
          width={PLOT_WIDTH}
          height={Math.max(0, PLOT_BOTTOM - yGreen)}
          fill="rgba(52, 211, 153, 0.045)"
          rx="3"
        />

        {/* Grid & threshold dashed lines */}
        <line
          x1={PLOT_LEFT}
          y1={PLOT_TOP}
          x2={PLOT_RIGHT}
          y2={PLOT_TOP}
          stroke="rgba(148, 163, 184, 0.1)"
        />
        <line
          x1={PLOT_LEFT}
          y1={yYellow}
          x2={PLOT_RIGHT}
          y2={yYellow}
          stroke="rgba(251, 191, 36, 0.35)"
          strokeDasharray="4 4"
        />
        <line
          x1={PLOT_LEFT}
          y1={yGreen}
          x2={PLOT_RIGHT}
          y2={yGreen}
          stroke="rgba(52, 211, 153, 0.35)"
          strokeDasharray="4 4"
        />
        <line
          x1={PLOT_LEFT}
          y1={PLOT_BOTTOM}
          x2={PLOT_RIGHT}
          y2={PLOT_BOTTOM}
          stroke="rgba(148, 163, 184, 0.16)"
        />

        {/* Y-axis scale labels */}
        <text
          x={PLOT_LEFT - 6}
          y={PLOT_TOP + 4}
          textAnchor="end"
          fill="#94a3b8"
          fontSize="11"
          fontFamily="ui-monospace, monospace"
        >
          {maxVal}
        </text>
        <text
          x={PLOT_LEFT - 6}
          y={yYellow + 4}
          textAnchor="end"
          fill="#fbbf24"
          fontSize="11"
          fontFamily="ui-monospace, monospace"
        >
          {PING_YELLOW_MAX_MS}
        </text>
        <text
          x={PLOT_LEFT - 6}
          y={yGreen + 4}
          textAnchor="end"
          fill="#34d399"
          fontSize="11"
          fontFamily="ui-monospace, monospace"
        >
          {PING_GREEN_MAX_MS}
        </text>
        <text
          x={PLOT_LEFT - 6}
          y={PLOT_BOTTOM + 3}
          textAnchor="end"
          fill="#64748b"
          fontSize="11"
          fontFamily="ui-monospace, monospace"
        >
          0ms
        </text>

        {/* X-axis markers */}
        <text
          x={PLOT_LEFT}
          y={SVG_HEIGHT - 4}
          textAnchor="start"
          fill="#64748b"
          fontSize="11"
          fontFamily="ui-monospace, monospace"
        >
          {oldestLabel}
        </text>
        {midLabel && (
          <text
            x={PLOT_LEFT + PLOT_WIDTH / 2}
            y={SVG_HEIGHT - 4}
            textAnchor="middle"
            fill="#64748b"
            fontSize="11"
            fontFamily="ui-monospace, monospace"
          >
            {midLabel}
          </text>
        )}
        <text
          x={PLOT_RIGHT}
          y={SVG_HEIGHT - 4}
          textAnchor="end"
          fill="#94a3b8"
          fontSize="11"
          fontFamily="ui-monospace, monospace"
        >
          Now
        </text>

        {/* Packet-loss vertical bars */}
        {lostMarkers.map((drop) => (
          <rect
            key={`drop-${drop.idx}`}
            x={drop.x - 2}
            y={PLOT_TOP}
            width="4"
            height={PLOT_HEIGHT}
            rx="2"
            fill="rgba(244, 63, 94, 0.5)"
          />
        ))}

        {/* Gradient area fills + smoothed curves */}
        {segments.map((seg, idx) =>
        {
          if (seg.length === 1)
          {
            const onlyPt = seg[0];
            if (lastCoord && onlyPt.idx === lastCoord.idx)
            {
              return null;
            }
            return (
              <circle
                key={`seg-dot-${idx}`}
                cx={onlyPt.x}
                cy={onlyPt.y}
                r="2.8"
                fill={rttZoneColor(onlyPt.rtt)}
              />
            );
          }
          const linePath = buildSmoothSplinePath(seg);
          const firstPt = seg[0];
          const lastPt = seg[seg.length - 1];
          const areaPath = `${linePath} L ${lastPt.x.toFixed(1)} ${PLOT_BOTTOM} L ${firstPt.x.toFixed(1)} ${PLOT_BOTTOM} Z`;

          return (
            <g key={`seg-${idx}`}>
              <path d={areaPath} fill="url(#leyline-ping-area-gradient)" />
              <path
                d={linePath}
                fill="none"
                stroke="url(#leyline-ping-zone-gradient)"
                strokeWidth="2.5"
                strokeLinejoin="round"
                strokeLinecap="round"
                filter="url(#leyline-soft-glow)"
              />
            </g>
          );
        })}

        {/* Hover crosshair */}
        {hovered && (
          <>
            <line
              x1={hovered.x}
              y1={PLOT_TOP}
              x2={hovered.x}
              y2={PLOT_BOTTOM}
              stroke="rgba(226, 232, 240, 0.35)"
              strokeDasharray="3 3"
            />
            {hovered.y !== null && hovered.rtt !== null && (
              <circle
                cx={hovered.x}
                cy={hovered.y}
                r="4.5"
                fill={rttZoneColor(hovered.rtt)}
                stroke="#ffffff"
                strokeWidth="1.5"
              />
            )}
          </>
        )}

        {/* Pulsing live sample tip */}
        {lastCoord && (
          <>
            <circle
              className="leyline-live-pulse"
              cx={lastCoord.x}
              cy={lastCoord.y}
              r="4.5"
              fill={rttZoneColor(lastCoord.rtt)}
            />
            <circle
              cx={lastCoord.x}
              cy={lastCoord.y}
              r="3.8"
              fill={rttZoneColor(lastCoord.rtt)}
              stroke="#ffffff"
              strokeWidth="1.5"
            />
          </>
        )}

        {samples.length === 0 && (
          <text
            x={PLOT_LEFT + PLOT_WIDTH / 2}
            y={PLOT_TOP + PLOT_HEIGHT / 2 + 4}
            textAnchor="middle"
            fill="#64748b"
            fontSize="12"
          >
            Waiting for first latency sample...
          </text>
        )}

        {/* Interactive pointer target */}
        <rect
          x={PLOT_LEFT}
          y={PLOT_TOP - 2}
          width={PLOT_WIDTH}
          height={PLOT_HEIGHT + 4}
          fill="transparent"
          className="cursor-crosshair"
          onMouseMove={(e) => updateHoverFromClientX(e.clientX)}
          onTouchMove={(e) =>
          {
            if (e.touches[0])
            {
              updateHoverFromClientX(e.touches[0].clientX);
            }
          }}
          onMouseLeave={() => setHoverIdx(null)}
        />
      </svg>
    </div>
  );
}
