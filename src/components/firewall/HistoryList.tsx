import { useEffect, useState } from "react";
import { supabase } from "@/integrations/supabase/client";
import { getSessionId } from "@/lib/log-parser";
import { History, Trash2, FileText } from "lucide-react";
import { RiskBadge } from "./RiskBadge";
import { toast } from "sonner";

interface HistoryItem {
  id: string;
  filename: string;
  format: string;
  total_events: number;
  denied_count: number;
  suspicious_ips: number;
  risk_level: "low" | "medium" | "high";
  risk_score: number;
  created_at: string;
}

interface Props {
  refreshKey: number;
  onSelect: (id: string) => void;
}

export function HistoryList({ refreshKey, onSelect }: Props) {
  const [items, setItems] = useState<HistoryItem[]>([]);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    const sid = getSessionId();
    setLoading(true);
    const { data, error } = await supabase
      .from("log_analyses")
      .select("id,filename,format,total_events,denied_count,suspicious_ips,risk_level,risk_score,created_at")
      .eq("session_id", sid)
      .order("created_at", { ascending: false })
      .limit(20);
    if (error) {
      toast.error("Erro ao carregar histórico.");
    } else if (data) {
      setItems(data as HistoryItem[]);
    }
    setLoading(false);
  };

  useEffect(() => {
    void load();
  }, [refreshKey]);

  const remove = async (id: string) => {
    const { error } = await supabase.from("log_analyses").delete().eq("id", id);
    if (error) {
      toast.error("Erro ao excluir análise.");
      return;
    }
    setItems((prev) => prev.filter((p) => p.id !== id));
  };

  if (loading) return <div className="font-mono text-xs text-muted-foreground">Carregando histórico…</div>;
  if (items.length === 0) {
    return (
      <div className="rounded-xl border border-dashed border-border bg-surface/30 p-6 text-center">
        <History className="h-6 w-6 text-muted-foreground mx-auto mb-2" />
        <p className="font-mono text-xs text-muted-foreground">
          Nenhuma análise salva ainda. Envie um log para começar.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-2">
      {items.map((it) => (
        <div
          key={it.id}
          className="group rounded-lg border border-border bg-surface/60 hover:bg-surface px-4 py-3 flex items-center gap-4 cursor-pointer transition-colors"
          onClick={() => onSelect(it.id)}
        >
          <FileText className="h-4 w-4 text-primary shrink-0" />
          <div className="flex-1 min-w-0">
            <div className="font-mono text-sm font-semibold truncate">{it.filename}</div>
            <div className="font-mono text-[10px] text-muted-foreground mt-0.5">
              {new Date(it.created_at).toLocaleString("pt-BR")} · {it.total_events} eventos · {it.denied_count} negados
            </div>
          </div>
          <RiskBadge level={it.risk_level} score={it.risk_score} />
          <button
            onClick={(e) => { e.stopPropagation(); void remove(it.id); }}
            className="opacity-0 group-hover:opacity-100 p-1.5 rounded hover:bg-risk-high/20 text-muted-foreground hover:text-risk-high transition-all"
            aria-label="Excluir"
          >
            <Trash2 className="h-4 w-4" />
          </button>
        </div>
      ))}
    </div>
  );
}