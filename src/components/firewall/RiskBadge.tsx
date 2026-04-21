import { cn } from "@/lib/utils";
import { ShieldAlert, ShieldCheck, ShieldQuestion } from "lucide-react";

interface Props {
  level: "low" | "medium" | "high";
  score: number;
  size?: "sm" | "lg";
}

const map = {
  low: { label: "Baixo", color: "text-risk-low", bg: "bg-risk-low/15", border: "border-risk-low/40", Icon: ShieldCheck },
  medium: { label: "Médio", color: "text-risk-medium", bg: "bg-risk-medium/15", border: "border-risk-medium/40", Icon: ShieldQuestion },
  high: { label: "Alto", color: "text-risk-high", bg: "bg-risk-high/15", border: "border-risk-high/40", Icon: ShieldAlert },
} as const;

export function RiskBadge({ level, score, size = "sm" }: Props) {
  const { label, color, bg, border, Icon } = map[level];
  if (size === "lg") {
    return (
      <div className={cn("rounded-2xl border p-6 flex items-center gap-5", bg, border)}>
        <Icon className={cn("h-12 w-12", color)} strokeWidth={1.8} />
        <div>
          <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-muted-foreground">
            Classificação de risco
          </div>
          <div className={cn("font-mono text-3xl font-bold", color)}>{label.toUpperCase()}</div>
          <div className="font-mono text-xs text-muted-foreground mt-1">Score: {score}/100</div>
        </div>
      </div>
    );
  }
  return (
    <span className={cn("inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border font-mono text-xs font-semibold", bg, border, color)}>
      <Icon className="h-3.5 w-3.5" />
      {label}
    </span>
  );
}