import { createFileRoute } from "@tanstack/react-router";
import { useState } from "react";
import { toast } from "sonner";
import { FirewallHeader } from "@/components/firewall/Header";
import { UploadZone } from "@/components/firewall/UploadZone";
import { Dashboard } from "@/components/firewall/Dashboard";
import { HistoryList } from "@/components/firewall/HistoryList";
import { Toaster } from "@/components/ui/sonner";
import { analyzeEvents, parseLogText, getSessionId, type AnalysisSummary } from "@/lib/log-parser";
import { supabase } from "@/integrations/supabase/client";
import { Terminal, ShieldAlert, Activity } from "lucide-react";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "FireWatch — Análise de Logs de Firewall" },
      { name: "description", content: "Faça upload de logs (.txt/.csv) e descubra IPs suspeitos, padrões de ataque e classificação de risco em segundos." },
      { property: "og:title", content: "FireWatch — Análise de Logs de Firewall" },
      { property: "og:description", content: "Análise instantânea de logs com dashboard de risco, detecção de port scan, brute force e DDoS." },
    ],
  }),
  component: Index,
});

function Index() {
  const [loading, setLoading] = useState(false);
  const [filename, setFilename] = useState<string | null>(null);
  const [summary, setSummary] = useState<AnalysisSummary | null>(null);
  const [fileHash, setFileHash] = useState<string | null>(null);
  const [fileSize, setFileSize] = useState<number | null>(null);
  const [historyKey, setHistoryKey] = useState(0);

  const handleFile = async (file: File) => {
    if (file.size > 25 * 1024 * 1024) {
      toast.error("Arquivo muito grande. Limite de 25 MB.");
      return;
    }
    setLoading(true);
    try {
      const buf = await file.arrayBuffer();
      const hashBuf = await crypto.subtle.digest("SHA-256", buf);
      const hashHex = Array.from(new Uint8Array(hashBuf))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
      const text = new TextDecoder("utf-8", { fatal: false }).decode(buf);
      const { events, format } = parseLogText(text);
      if (events.length === 0) {
        toast.error("Não foi possível extrair eventos do arquivo.");
        setLoading(false);
        return;
      }
      const result = analyzeEvents(events, format);
      setSummary(result);
      setFilename(file.name);
      setFileHash(hashHex);
      setFileSize(file.size);

      // Persist summary
      const { error } = await supabase.from("log_analyses").insert([
        {
          session_id: getSessionId(),
          filename: file.name,
          format: result.format,
          total_events: result.total,
          denied_count: result.denied,
          accepted_count: result.accepted,
          unique_ips: result.uniqueIps,
          suspicious_ips: result.suspiciousIps.length,
          risk_level: result.riskLevel,
          risk_score: result.riskScore,
          summary: JSON.parse(JSON.stringify({
            patterns: result.patterns,
            topPorts: result.topPorts,
            topActions: result.topActions,
            timeline: result.timeline,
            suspiciousIps: result.suspiciousIps,
          })),
        },
      ]);
      if (error) console.error(error);
      setHistoryKey((k) => k + 1);
      toast.success(`Análise concluída — risco ${result.riskLevel.toUpperCase()}`);
    } catch (e) {
      console.error(e);
      toast.error("Erro ao processar o arquivo.");
    } finally {
      setLoading(false);
    }
  };

  const loadHistory = async (id: string) => {
    const { data, error } = await supabase
      .from("log_analyses")
      .select("*")
      .eq("id", id)
      .single();
    if (error || !data) {
      toast.error("Não foi possível carregar a análise.");
      return;
    }
    const s = data.summary as Record<string, unknown>;
    setSummary({
      format: data.format as AnalysisSummary["format"],
      total: data.total_events,
      denied: data.denied_count,
      accepted: data.accepted_count,
      uniqueIps: data.unique_ips,
      suspiciousIps: (s.suspiciousIps as AnalysisSummary["suspiciousIps"]) ?? [],
      topPorts: (s.topPorts as AnalysisSummary["topPorts"]) ?? [],
      topActions: (s.topActions as AnalysisSummary["topActions"]) ?? [],
      timeline: (s.timeline as AnalysisSummary["timeline"]) ?? [],
      patterns: (s.patterns as AnalysisSummary["patterns"]) ?? [],
      riskLevel: data.risk_level as AnalysisSummary["riskLevel"],
      riskScore: data.risk_score,
    });
    setFilename(data.filename);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  return (
    <div className="min-h-screen flex flex-col">
      <FirewallHeader />
      <main className="flex-1 max-w-7xl w-full mx-auto px-6 py-10">
        {!summary ? (
          <>
            <section className="mb-10 text-center max-w-3xl mx-auto">
              <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-primary/30 bg-primary/10 mb-6">
                <Terminal className="h-3.5 w-3.5 text-primary" />
                <span className="font-mono text-[10px] uppercase tracking-[0.2em] text-primary">
                  Análise local · sem expor seus logs
                </span>
              </div>
              <h1 className="font-mono text-4xl md:text-5xl font-bold leading-tight mb-4">
                Detecte <span className="text-primary text-glow-ember">ameaças</span><br />nos seus logs de firewall
              </h1>
              <p className="text-muted-foreground text-lg max-w-2xl mx-auto">
                Envie um arquivo <span className="font-mono text-foreground">.txt</span> ou{" "}
                <span className="font-mono text-foreground">.csv</span>. Identificamos IPs suspeitos, tentativas de
                acesso negado e padrões de ataque com classificação automática de risco.
              </p>
            </section>

            <UploadZone onFile={handleFile} loading={loading} />

            <section className="grid md:grid-cols-3 gap-4 mt-10">
              <Feature
                Icon={ShieldAlert}
                title="IPs suspeitos"
                desc="Score por volume, ratio de bloqueios, fan-out de portas e alvos."
              />
              <Feature
                Icon={Activity}
                title="Padrões de ataque"
                desc="Detecta port scan, brute force, volume anômalo e indícios de DDoS."
              />
              <Feature
                Icon={Terminal}
                title="Multi-formato"
                desc="iptables, pfSense, Cisco ASA, FortiGate e CSV genérico."
              />
            </section>

            <section className="mt-12">
              <h2 className="font-mono text-sm uppercase tracking-[0.2em] text-muted-foreground mb-4">
                Histórico de análises
              </h2>
              <HistoryList refreshKey={historyKey} onSelect={loadHistory} />
            </section>
          </>
        ) : (
          <Dashboard
            filename={filename ?? "log.txt"}
            summary={summary}
            fileHash={fileHash}
            fileSize={fileSize}
            onReset={() => { setSummary(null); setFilename(null); setFileHash(null); setFileSize(null); }}
          />
        )}

        <footer className="mt-16 pt-6 border-t border-border/60 text-center font-mono text-[10px] uppercase tracking-[0.2em] text-muted-foreground">
          FireWatch · Charcoal & Ember Edition
        </footer>
      </main>
      <Toaster />
    </div>
  );
}

function Feature({ Icon, title, desc }: { Icon: React.ComponentType<{ className?: string }>; title: string; desc: string }) {
  return (
    <div className="rounded-xl border border-border bg-surface/40 p-5 hover:border-primary/40 transition-colors">
      <Icon className="h-5 w-5 text-primary mb-3" />
      <h3 className="font-mono text-sm font-bold mb-1">{title}</h3>
      <p className="text-sm text-muted-foreground">{desc}</p>
    </div>
  );
}
