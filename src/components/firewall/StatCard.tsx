import { cn } from "@/lib/utils";
import type { LucideIcon } from "lucide-react";

interface Props {
  label: string;
  value: string | number;
  icon: LucideIcon;
  hint?: string;
  tone?: "default" | "danger" | "warn" | "ok";
}

export function StatCard({ label, value, icon: Icon, hint, tone = "default" }: Props) {
  const toneCls =
    tone === "danger" ? "text-risk-high"
    : tone === "warn" ? "text-risk-medium"
    : tone === "ok" ? "text-risk-low"
    : "text-primary";
  return (
    <div className="rounded-xl border border-border bg-surface/60 p-5 hover:bg-surface transition-colors">
      <div className="flex items-center justify-between">
        <span className="font-mono text-[10px] uppercase tracking-[0.2em] text-muted-foreground">
          {label}
        </span>
        <Icon className={cn("h-4 w-4", toneCls)} />
      </div>
      <div className={cn("mt-3 font-mono text-3xl font-bold tabular-nums", toneCls)}>{value}</div>
      {hint && <div className="mt-1 text-xs text-muted-foreground">{hint}</div>}
    </div>
  );
}