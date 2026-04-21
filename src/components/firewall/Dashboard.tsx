import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  AreaChart,
  Area,
  PieChart,
  Pie,
  Cell,
  Legend,
} from "recharts";
import { Activity, Ban, Globe2, ShieldAlert, AlertTriangle, Network, FileDown, Loader2, SlidersHorizontal, ShieldCheck, Check, X, UploadCloud } from "lucide-react";
import { useRef, useState, useMemo, useCallback } from "react";
import { toast } from "sonner";
import type { AnalysisSummary } from "@/lib/log-parser";
import { RiskBadge } from "./RiskBadge";
import { StatCard } from "./StatCard";
import { cn } from "@/lib/utils";
import { exportAnalysisPdf, type PdfExportFilters } from "@/lib/pdf-export";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Slider } from "@/components/ui/slider";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";

interface Props {
  filename: string;
  summary: AnalysisSummary;
  fileHash?: string | null;
  fileSize?: number | null;
  onReset: () => void;
}

const ACTION_COLORS: Record<string, string> = {
  accept: "var(--risk-low)",
  deny: "var(--risk-high)",
  drop: "var(--risk-high)",
  reject: "var(--risk-medium)",
  unknown: "var(--muted-foreground)",
};

const FORMAT_LABEL: Record<string, string> = {
  iptables: "iptables / pfSense",
  cisco_asa: "Cisco ASA",
  fortinet: "Fortinet / FortiGate",
  generic: "Genérico CSV/TXT",
};

export function Dashboard({ filename, summary, fileHash, fileSize, onReset }: Props) {
  const denyRate = summary.total > 0 ? Math.round((summary.denied / summary.total) * 100) : 0;
  const chartsRef = useRef<HTMLDivElement>(null);
  const [exporting, setExporting] = useState(false);
  const [filterOpen, setFilterOpen] = useState(false);
  const [minScore, setMinScore] = useState(0);
  const [sevHigh, setSevHigh] = useState(true);
  const [sevMedium, setSevMedium] = useState(true);
  const [sevLow, setSevLow] = useState(true);
  const [includeCharts, setIncludeCharts] = useState(true);
  const [includeEvidence, setIncludeEvidence] = useState(true);
  // Hash verification
  const [verifyOpen, setVerifyOpen] = useState(false);
  const [pdfHashInput, setPdfHashInput] = useState("");
  const [externalHash, setExternalHash] = useState<string | null>(null);
  const [externalName, setExternalName] = useState<string | null>(null);
  const [hashing, setHashing] = useState(false);
  const verifyFileRef = useRef<HTMLInputElement>(null);

  const normalizeHash = (s: string) =>
    s.replace(/^sha-?256[:\s]*/i, "").replace(/[^0-9a-f]/gi, "").toLowerCase();

  const expectedHash = useMemo(() => normalizeHash(pdfHashInput), [pdfHashInput]);
  const compareTarget = externalHash ?? fileHash ?? null;
  const isValidHash = expectedHash.length === 64;
  const matches =
    isValidHash && compareTarget ? expectedHash === compareTarget.toLowerCase() : null;

  const computeHash = useCallback(async (file: File) => {
    const buf = await file.arrayBuffer();
    const hashBuf = await crypto.subtle.digest("SHA-256", buf);
    return Array.from(new Uint8Array(hashBuf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }, []);

  const handleVerifyFile = async (file: File | undefined) => {
    if (!file) return;
    setHashing(true);
    try {
      const h = await computeHash(file);
      setExternalHash(h);
      setExternalName(file.name);
    } catch (e) {
      console.error(e);
      toast.error("Falha ao calcular hash do arquivo.");
    } finally {
      setHashing(false);
    }
  };

  const resetVerify = () => {
    setPdfHashInput("");
    setExternalHash(null);
    setExternalName(null);
  };

  const filteredCount = useMemo(
    () => summary.suspiciousIps.filter((s) => s.score >= minScore).length,
    [summary.suspiciousIps, minScore],
  );
  const filteredPatterns = useMemo(() => {
    const sev: Array<"low" | "medium" | "high"> = [];
    if (sevHigh) sev.push("high");
    if (sevMedium) sev.push("medium");
    if (sevLow) sev.push("low");
    return summary.patterns.filter((p) => sev.includes(p.severity)).length;
  }, [summary.patterns, sevHigh, sevMedium, sevLow]);

  const handleExport = async (filters?: PdfExportFilters) => {
    setExporting(true);
    setFilterOpen(false);
    try {
      await exportAnalysisPdf({
        filename,
        summary,
        chartsEl: chartsRef.current,
        filters,
        fileHash: fileHash ?? null,
        fileSize: fileSize ?? null,
      });
      toast.success("Relatório PDF gerado.");
    } catch (e) {
      console.error(e);
      toast.error("Falha ao gerar PDF.");
    } finally {
      setExporting(false);
    }
  };

  const handleFilteredExport = () => {
    const severities: Array<"low" | "medium" | "high"> = [];
    if (sevHigh) severities.push("high");
    if (sevMedium) severities.push("medium");
    if (sevLow) severities.push("low");
    handleExport({ minScore, severities, includeCharts, includeEvidence });
  };

  return (
    <div className="space-y-8">
      {/* Header bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-muted-foreground">
            Análise concluída
          </div>
          <h2 className="font-mono text-2xl font-bold mt-1 break-all">{filename}</h2>
          <div className="font-mono text-xs text-muted-foreground mt-1">
            Formato detectado: <span className="text-primary">{FORMAT_LABEL[summary.format]}</span>
          </div>
        </div>
        <div className="flex flex-wrap gap-2 self-start">
          <button
            onClick={() => handleExport()}
            disabled={exporting}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-60 disabled:cursor-not-allowed font-mono text-xs uppercase tracking-wider transition-colors"
          >
            {exporting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FileDown className="h-3.5 w-3.5" />}
            {exporting ? "Gerando…" : "Exportar PDF"}
          </button>
          <button
            onClick={() => setFilterOpen(true)}
            disabled={exporting}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md border border-border hover:border-primary/60 hover:bg-primary/10 disabled:opacity-60 font-mono text-xs uppercase tracking-wider transition-colors"
            title="Exportar PDF com filtros"
          >
            <SlidersHorizontal className="h-3.5 w-3.5" />
            Filtros
          </button>
          <button
            onClick={() => setVerifyOpen(true)}
            disabled={!fileHash}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md border border-border hover:border-primary/60 hover:bg-primary/10 disabled:opacity-40 disabled:cursor-not-allowed font-mono text-xs uppercase tracking-wider transition-colors"
            title={fileHash ? "Comparar SHA-256" : "Carregue um arquivo nesta sessão para verificar"}
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            Verificar hash
          </button>
          <button
            onClick={onReset}
            className="px-4 py-2 rounded-md border border-border hover:border-primary/60 hover:bg-primary/10 font-mono text-xs uppercase tracking-wider transition-colors"
          >
            Nova análise
          </button>
        </div>
      </div>

      {/* Risk + key metrics */}
      <div className="grid lg:grid-cols-3 gap-4">
        <div className="lg:col-span-1">
          <RiskBadge level={summary.riskLevel} score={summary.riskScore} size="lg" />
        </div>
        <div className="lg:col-span-2 grid grid-cols-2 gap-4">
          <StatCard label="Total de eventos" value={summary.total.toLocaleString("pt-BR")} icon={Activity} />
          <StatCard label="Acessos negados" value={summary.denied.toLocaleString("pt-BR")} icon={Ban} tone="danger" hint={`${denyRate}% do total`} />
          <StatCard label="IPs únicos" value={summary.uniqueIps.toLocaleString("pt-BR")} icon={Globe2} />
          <StatCard label="IPs suspeitos" value={summary.suspiciousIps.length} icon={ShieldAlert} tone="warn" />
        </div>
      </div>

      {/* Charts */}
      <div ref={chartsRef} className="grid lg:grid-cols-3 gap-4 bg-background">
        <div className="lg:col-span-2 rounded-xl border border-border bg-surface/60 p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="font-mono text-sm font-semibold">Linha do tempo (últimas 24 janelas)</h3>
            <span className="font-mono text-[10px] text-muted-foreground">por hora UTC</span>
          </div>
          <ResponsiveContainer width="100%" height={260}>
            <AreaChart data={summary.timeline}>
              <defs>
                <linearGradient id="gAllowed" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="oklch(0.72 0.16 150)" stopOpacity={0.5} />
                  <stop offset="100%" stopColor="oklch(0.72 0.16 150)" stopOpacity={0.05} />
                </linearGradient>
                <linearGradient id="gDenied" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="oklch(0.68 0.19 38)" stopOpacity={0.6} />
                  <stop offset="100%" stopColor="oklch(0.68 0.19 38)" stopOpacity={0.05} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="oklch(0.30 0.008 40)" />
              <XAxis dataKey="bucket" stroke="oklch(0.68 0.01 50)" fontSize={10} tickFormatter={(v: string) => v.slice(5, 13)} />
              <YAxis stroke="oklch(0.68 0.01 50)" fontSize={10} />
              <Tooltip
                contentStyle={{ background: "oklch(0.20 0.006 40)", border: "1px solid oklch(0.30 0.008 40)", borderRadius: 8, fontFamily: "JetBrains Mono", fontSize: 12 }}
                labelStyle={{ color: "oklch(0.96 0.005 60)" }}
              />
              <Area type="monotone" dataKey="allowed" name="Permitido" stroke="oklch(0.72 0.16 150)" fill="url(#gAllowed)" strokeWidth={2} />
              <Area type="monotone" dataKey="denied" name="Negado" stroke="oklch(0.68 0.19 38)" fill="url(#gDenied)" strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        <div className="rounded-xl border border-border bg-surface/60 p-5">
          <h3 className="font-mono text-sm font-semibold mb-4">Distribuição de ações</h3>
          <ResponsiveContainer width="100%" height={260}>
            <PieChart>
              <Pie
                data={summary.topActions}
                dataKey="count"
                nameKey="action"
                innerRadius={55}
                outerRadius={90}
                paddingAngle={3}
                stroke="oklch(0.16 0.005 30)"
                strokeWidth={2}
              >
                {summary.topActions.map((entry) => (
                  <Cell key={entry.action} fill={ACTION_COLORS[entry.action] ?? "var(--muted-foreground)"} />
                ))}
              </Pie>
              <Legend wrapperStyle={{ fontFamily: "JetBrains Mono", fontSize: 11 }} />
              <Tooltip contentStyle={{ background: "oklch(0.20 0.006 40)", border: "1px solid oklch(0.30 0.008 40)", borderRadius: 8, fontFamily: "JetBrains Mono", fontSize: 12 }} />
            </PieChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Top ports */}
      {summary.topPorts.length > 0 && (
        <div className="rounded-xl border border-border bg-surface/60 p-5">
          <div className="flex items-center gap-2 mb-4">
            <Network className="h-4 w-4 text-primary" />
            <h3 className="font-mono text-sm font-semibold">Portas mais acessadas</h3>
          </div>
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={summary.topPorts}>
              <CartesianGrid strokeDasharray="3 3" stroke="oklch(0.30 0.008 40)" />
              <XAxis dataKey="port" stroke="oklch(0.68 0.01 50)" fontSize={11} fontFamily="JetBrains Mono" />
              <YAxis stroke="oklch(0.68 0.01 50)" fontSize={11} />
              <Tooltip contentStyle={{ background: "oklch(0.20 0.006 40)", border: "1px solid oklch(0.30 0.008 40)", borderRadius: 8, fontFamily: "JetBrains Mono", fontSize: 12 }} />
              <Bar dataKey="count" fill="oklch(0.68 0.19 38)" radius={[6, 6, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}

      {/* Patterns */}
      {summary.patterns.length > 0 && (
        <div>
          <div className="flex items-center gap-2 mb-4">
            <AlertTriangle className="h-4 w-4 text-primary" />
            <h3 className="font-mono text-sm font-semibold uppercase tracking-wider">Padrões de ataque detectados</h3>
          </div>
          <div className="grid md:grid-cols-2 gap-3">
            {summary.patterns.map((p, i) => (
              <div
                key={i}
                className={cn(
                  "rounded-xl border p-4",
                  p.severity === "high" ? "border-risk-high/40 bg-risk-high/5"
                  : p.severity === "medium" ? "border-risk-medium/40 bg-risk-medium/5"
                  : "border-border bg-surface/60",
                )}
              >
                <div className="flex items-start justify-between gap-3 mb-2">
                  <h4 className="font-mono text-base font-bold">{p.type}</h4>
                  <RiskBadge level={p.severity} score={0} />
                </div>
                <p className="text-sm text-muted-foreground mb-3">{p.description}</p>
                <ul className="space-y-1">
                  {p.evidence.map((e, idx) => (
                    <li key={idx} className="font-mono text-xs text-foreground/90 bg-background/40 px-2 py-1 rounded">
                      → {e}
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Suspicious IPs table */}
      {summary.suspiciousIps.length > 0 && (
        <div className="rounded-xl border border-border bg-surface/60 overflow-hidden">
          <div className="px-5 py-4 border-b border-border flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-primary" />
            <h3 className="font-mono text-sm font-semibold uppercase tracking-wider">IPs suspeitos</h3>
            <span className="ml-auto font-mono text-xs text-muted-foreground">
              {summary.suspiciousIps.length} encontrados
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-background/40">
                <tr className="font-mono text-[10px] uppercase tracking-[0.15em] text-muted-foreground">
                  <th className="text-left px-5 py-3">IP de origem</th>
                  <th className="text-right px-3 py-3">Eventos</th>
                  <th className="text-right px-3 py-3">Negados</th>
                  <th className="text-right px-3 py-3">Portas</th>
                  <th className="text-left px-3 py-3">Motivos</th>
                  <th className="text-right px-5 py-3">Score</th>
                </tr>
              </thead>
              <tbody>
                {summary.suspiciousIps.map((s) => (
                  <tr key={s.ip} className="border-t border-border/60 hover:bg-background/30">
                    <td className="px-5 py-3 font-mono text-primary font-semibold">{s.ip}</td>
                    <td className="px-3 py-3 text-right font-mono tabular-nums">{s.total}</td>
                    <td className="px-3 py-3 text-right font-mono tabular-nums text-risk-high">{s.denied}</td>
                    <td className="px-3 py-3 text-right font-mono tabular-nums">{s.uniquePorts}</td>
                    <td className="px-3 py-3 text-xs text-muted-foreground">{s.reasons.join(" · ")}</td>
                    <td className="px-5 py-3 text-right">
                      <span className={cn(
                        "inline-block px-2 py-0.5 rounded-md font-mono text-xs font-bold",
                        s.score >= 60 ? "bg-risk-high/20 text-risk-high"
                        : s.score >= 30 ? "bg-risk-medium/20 text-risk-medium"
                        : "bg-risk-low/20 text-risk-low",
                      )}>
                        {s.score}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Export filters dialog */}
      <Dialog open={filterOpen} onOpenChange={setFilterOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="font-mono">Filtros do relatório</DialogTitle>
            <DialogDescription>
              Refine o conteúdo do PDF antes da exportação.
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-6 py-2">
            {/* Min score */}
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <Label className="font-mono text-xs uppercase tracking-wider">
                  Score mínimo dos IPs
                </Label>
                <span className="font-mono text-sm font-bold text-primary tabular-nums">
                  {minScore}
                </span>
              </div>
              <Slider
                value={[minScore]}
                min={0}
                max={100}
                step={5}
                onValueChange={(v) => setMinScore(v[0])}
              />
              <p className="font-mono text-[10px] text-muted-foreground">
                {filteredCount} de {summary.suspiciousIps.length} IP(s) serão incluídos
              </p>
            </div>

            {/* Severities */}
            <div className="space-y-3">
              <Label className="font-mono text-xs uppercase tracking-wider">
                Severidade dos padrões
              </Label>
              <div className="space-y-2">
                <label className="flex items-center gap-3 cursor-pointer">
                  <Checkbox checked={sevHigh} onCheckedChange={(v) => setSevHigh(!!v)} />
                  <span className="font-mono text-xs">
                    <span className="text-risk-high font-bold">Alto</span> — apenas crítico
                  </span>
                </label>
                <label className="flex items-center gap-3 cursor-pointer">
                  <Checkbox checked={sevMedium} onCheckedChange={(v) => setSevMedium(!!v)} />
                  <span className="font-mono text-xs">
                    <span className="text-risk-medium font-bold">Médio</span>
                  </span>
                </label>
                <label className="flex items-center gap-3 cursor-pointer">
                  <Checkbox checked={sevLow} onCheckedChange={(v) => setSevLow(!!v)} />
                  <span className="font-mono text-xs">
                    <span className="text-risk-low font-bold">Baixo</span>
                  </span>
                </label>
              </div>
              <p className="font-mono text-[10px] text-muted-foreground">
                {filteredPatterns} de {summary.patterns.length} padrão(ões) serão incluídos
              </p>
            </div>

            {/* Sections */}
            <div className="space-y-3">
              <Label className="font-mono text-xs uppercase tracking-wider">Seções</Label>
              <div className="space-y-2">
                <label className="flex items-center gap-3 cursor-pointer">
                  <Checkbox checked={includeCharts} onCheckedChange={(v) => setIncludeCharts(!!v)} />
                  <span className="font-mono text-xs">Incluir gráficos</span>
                </label>
                <label className="flex items-center gap-3 cursor-pointer">
                  <Checkbox
                    checked={includeEvidence}
                    onCheckedChange={(v) => setIncludeEvidence(!!v)}
                  />
                  <span className="font-mono text-xs">Incluir anexo de evidências</span>
                </label>
              </div>
            </div>
          </div>

          <DialogFooter className="gap-2 sm:gap-2">
            <button
              onClick={() => {
                setMinScore(60);
                setSevHigh(true);
                setSevMedium(false);
                setSevLow(false);
              }}
              className="px-3 py-2 rounded-md border border-border hover:border-primary/60 hover:bg-primary/10 font-mono text-[10px] uppercase tracking-wider transition-colors"
            >
              Apenas alto risco
            </button>
            <button
              onClick={handleFilteredExport}
              disabled={exporting || (filteredCount === 0 && filteredPatterns === 0)}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-60 disabled:cursor-not-allowed font-mono text-xs uppercase tracking-wider transition-colors"
            >
              {exporting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FileDown className="h-3.5 w-3.5" />}
              Exportar filtrado
            </button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Hash verification dialog */}
      <Dialog
        open={verifyOpen}
        onOpenChange={(open) => {
          setVerifyOpen(open);
          if (!open) resetVerify();
        }}
      >
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle className="font-mono flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-primary" />
              Verificar SHA-256
            </DialogTitle>
            <DialogDescription>
              Cole o hash impresso no PDF ou recarregue o arquivo de log para conferir
              se é exatamente o mesmo conteúdo, byte a byte.
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-5 py-2">
            {/* Current session hash */}
            <div className="space-y-2">
              <Label className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                Hash da análise atual ({filename})
              </Label>
              <div className="font-mono text-[10px] break-all bg-background/40 border border-border rounded-md px-3 py-2 text-primary">
                {fileHash ?? "—"}
              </div>
            </div>

            {/* Pasted hash from PDF */}
            <div className="space-y-2">
              <Label className="font-mono text-xs uppercase tracking-wider">
                Hash do PDF (cole abaixo)
              </Label>
              <Textarea
                value={pdfHashInput}
                onChange={(e) => setPdfHashInput(e.target.value)}
                placeholder="ex.: a3f5...c9b2 (64 caracteres hexadecimais)"
                className="font-mono text-xs min-h-[72px]"
              />
              <p className="font-mono text-[10px] text-muted-foreground">
                {expectedHash.length}/64 caracteres hex
                {!isValidHash && expectedHash.length > 0 && (
                  <span className="text-risk-medium"> · hash incompleto</span>
                )}
              </p>
            </div>

            {/* Optional: re-hash an external file */}
            <div className="space-y-2">
              <Label className="font-mono text-xs uppercase tracking-wider">
                Ou recalcular a partir de um arquivo
              </Label>
              <input
                ref={verifyFileRef}
                type="file"
                className="hidden"
                onChange={(e) => handleVerifyFile(e.target.files?.[0])}
              />
              <button
                onClick={() => verifyFileRef.current?.click()}
                disabled={hashing}
                className="w-full inline-flex items-center justify-center gap-2 px-3 py-2 rounded-md border border-dashed border-border hover:border-primary/60 hover:bg-primary/10 disabled:opacity-60 font-mono text-xs transition-colors"
              >
                {hashing ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <UploadCloud className="h-3.5 w-3.5" />
                )}
                {hashing ? "Calculando…" : externalName ? `Trocar (${externalName})` : "Selecionar arquivo"}
              </button>
              {externalHash && (
                <div className="font-mono text-[10px] break-all bg-background/40 border border-border rounded-md px-3 py-2 text-foreground/80">
                  <span className="text-muted-foreground">Hash recalculado: </span>
                  {externalHash}
                </div>
              )}
            </div>

            {/* Verdict */}
            {isValidHash && compareTarget && (
              <div
                className={cn(
                  "rounded-lg border-2 p-4 flex items-start gap-3",
                  matches
                    ? "border-risk-low/60 bg-risk-low/10"
                    : "border-risk-high/60 bg-risk-high/10",
                )}
              >
                <div
                  className={cn(
                    "h-8 w-8 rounded-full flex items-center justify-center shrink-0",
                    matches ? "bg-risk-low/20" : "bg-risk-high/20",
                  )}
                >
                  {matches ? (
                    <Check className="h-5 w-5 text-risk-low" />
                  ) : (
                    <X className="h-5 w-5 text-risk-high" />
                  )}
                </div>
                <div className="space-y-1 min-w-0">
                  <div
                    className={cn(
                      "font-mono text-sm font-bold uppercase tracking-wider",
                      matches ? "text-risk-low" : "text-risk-high",
                    )}
                  >
                    {matches ? "Hashes idênticos" : "Hashes divergentes"}
                  </div>
                  <p className="font-mono text-[10px] text-muted-foreground">
                    {matches
                      ? `O arquivo ${externalName ? `"${externalName}"` : "atual"} confere byte a byte com o relatório.`
                      : "Os hashes não coincidem — o conteúdo do arquivo difere do que gerou o PDF."}
                  </p>
                  {!matches && (
                    <div className="font-mono text-[9px] mt-2 space-y-0.5 break-all">
                      <div>
                        <span className="text-muted-foreground">PDF:    </span>
                        <span className="text-risk-high">{expectedHash}</span>
                      </div>
                      <div>
                        <span className="text-muted-foreground">Atual:  </span>
                        <span className="text-primary">{compareTarget}</span>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>

          <DialogFooter className="gap-2 sm:gap-2">
            <button
              onClick={resetVerify}
              className="px-3 py-2 rounded-md border border-border hover:border-primary/60 hover:bg-primary/10 font-mono text-[10px] uppercase tracking-wider transition-colors"
            >
              Limpar
            </button>
            <button
              onClick={() => setVerifyOpen(false)}
              className="px-4 py-2 rounded-md bg-primary text-primary-foreground hover:bg-primary/90 font-mono text-xs uppercase tracking-wider transition-colors"
            >
              Fechar
            </button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}