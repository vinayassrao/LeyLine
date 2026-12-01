import type { ServerHealthStatus } from "../types/leyline";
import { HEALTH_STYLES } from "../utils/format";

interface ServerHealthBadgeProps
{
  health: ServerHealthStatus;
  reason?: string;
}

export function ServerHealthBadge({ health, reason }: ServerHealthBadgeProps)
{
  const style = HEALTH_STYLES[health];
  return (
    <span
      className={`inline-flex items-center gap-2 text-[11px] font-medium px-2.5 py-1 rounded-full border ${style.container}`}
      title={reason}
    >
      <span className={`h-2 w-2 rounded-full ${style.dot}`} />
      <span>{style.label}</span>
    </span>
  );
}
