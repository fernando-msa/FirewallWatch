import jsPDF from "jspdf";
import html2canvas from "html2canvas";
import type { AnalysisSummary } from "./log-parser";
import { PARSER_VERSION, PARSER_RULES } from "./log-parser";

const FORMAT_LABEL: Record<string, string> = {
  iptables: "iptables / pfSense",
  cisco_asa: "Cisco ASA",
  fortinet: "Fortinet / FortiGate",
  generic: "Genérico CSV/TXT",
};

const CATEGORY_LABEL: Record<string, string> = {
  format: "FORMATO",
  detection: "DETECÇÃO",
  scoring: "SCORE",
  pattern: "PADRÃO",
};

const RISK_LABEL: Record<string, string> = {
  low: "BAIXO",
  medium: "MÉDIO",
  high: "ALTO",
};

// Charcoal & Ember palette translated to RGB for jsPDF
const COLORS = {
  bg: [22, 22, 22] as const,
  surface: [38, 38, 38] as const,
  border: [64, 64, 64] as const,
  text: [240, 235, 228] as const,
  muted: [163, 158, 150] as const,
  ember: [232, 93, 58] as const,
  riskHigh: [232, 73, 58] as const,
  riskMedium: [232, 168, 58] as const,
  riskLow: [120, 200, 130] as const,
};

function setFill(pdf: jsPDF, c: readonly [number, number, number]) {
  pdf.setFillColor(c[0], c[1], c[2]);
}
function setText(pdf: jsPDF, c: readonly [number, number, number]) {
  pdf.setTextColor(c[0], c[1], c[2]);
}
function setDraw(pdf: jsPDF, c: readonly [number, number, number]) {
  pdf.setDrawColor(c[0], c[1], c[2]);
}

function riskColor(level: string) {
  if (level === "high") return COLORS.riskHigh;
  if (level === "medium") return COLORS.riskMedium;
  return COLORS.riskLow;
}

export interface PdfExportFilters {
  minScore: number;
  severities: Array<"low" | "medium" | "high">;
  includeCharts: boolean;
  includeEvidence: boolean;
}

export async function exportAnalysisPdf(opts: {
  filename: string;
  summary: AnalysisSummary;
  chartsEl: HTMLElement | null;
  filters?: PdfExportFilters;
  fileHash?: string | null;
  fileSize?: number | null;
}) {
  const { filename, chartsEl, fileHash = null, fileSize = null } = opts;
  const f: PdfExportFilters = opts.filters ?? {
    minScore: 0,
    severities: ["low", "medium", "high"],
    includeCharts: true,
    includeEvidence: true,
  };

  // Apply filters to a shallow copy of the summary
  const summary: AnalysisSummary = {
    ...opts.summary,
    suspiciousIps: opts.summary.suspiciousIps.filter((s) => s.score >= f.minScore),
    patterns: opts.summary.patterns.filter((p) => f.severities.includes(p.severity)),
  };

  const pdf = new jsPDF({ unit: "pt", format: "a4" });
  const W = pdf.internal.pageSize.getWidth();
  const H = pdf.internal.pageSize.getHeight();
  const M = 40;

  // Background
  setFill(pdf, COLORS.bg);
  pdf.rect(0, 0, W, H, "F");

  // Header band
  setFill(pdf, COLORS.ember);
  pdf.rect(0, 0, W, 6, "F");

  // Title
  setText(pdf, COLORS.text);
  pdf.setFont("helvetica", "bold");
  pdf.setFontSize(20);
  pdf.text("FireWatch · Relatório de Análise", M, 50);

  setText(pdf, COLORS.muted);
  pdf.setFont("helvetica", "normal");
  pdf.setFontSize(9);
  pdf.text(`Arquivo: ${filename}`, M, 68);
  pdf.text(
    `Formato: ${FORMAT_LABEL[summary.format] ?? summary.format}   ·   Gerado em ${new Date().toLocaleString("pt-BR")}`,
    M,
    82,
  );

  // File integrity (SHA-256)
  if (fileHash) {
    const sizeStr = fileSize != null ? ` · ${(fileSize / 1024).toFixed(1)} KB` : "";
    pdf.setFont("courier", "normal");
    pdf.setFontSize(7);
    setText(pdf, COLORS.muted);
    pdf.text(`SHA-256: ${fileHash}${sizeStr}`, M, 94);
  }

  // Active filter summary
  const filterParts: string[] = [];
  if (f.minScore > 0) filterParts.push(`score ≥ ${f.minScore}`);
  if (f.severities.length < 3)
    filterParts.push(
      `severidade: ${f.severities.map((s) => RISK_LABEL[s] ?? s).join(", ")}`,
    );
  if (!f.includeCharts) filterParts.push("sem gráficos");
  if (!f.includeEvidence) filterParts.push("sem evidências");
  if (filterParts.length > 0) {
    setText(pdf, COLORS.ember);
    pdf.setFont("helvetica", "bold");
    pdf.setFontSize(8);
    pdf.text(`Filtros: ${filterParts.join(" · ")}`, M, 96);
  }

  // Risk badge
  const rc = riskColor(summary.riskLevel);
  setFill(pdf, rc);
  pdf.roundedRect(W - M - 160, 38, 160, 56, 8, 8, "F");
  setText(pdf, [20, 20, 20]);
  pdf.setFont("helvetica", "bold");
  pdf.setFontSize(10);
  pdf.text("NÍVEL DE RISCO", W - M - 150, 56);
  pdf.setFontSize(22);
  pdf.text(RISK_LABEL[summary.riskLevel] ?? summary.riskLevel.toUpperCase(), W - M - 150, 80);
  pdf.setFontSize(10);
  pdf.text(`Score: ${summary.riskScore}/100`, W - M - 60, 80);

  // Stat cards
  const cardsY = 110;
  const cardW = (W - M * 2 - 18) / 4;
  const stats = [
    { label: "Total de eventos", value: summary.total.toLocaleString("pt-BR") },
    { label: "Acessos negados", value: summary.denied.toLocaleString("pt-BR") },
    { label: "IPs únicos", value: summary.uniqueIps.toLocaleString("pt-BR") },
    { label: "IPs suspeitos", value: String(summary.suspiciousIps.length) },
  ];
  stats.forEach((s, i) => {
    const x = M + i * (cardW + 6);
    setFill(pdf, COLORS.surface);
    setDraw(pdf, COLORS.border);
    pdf.roundedRect(x, cardsY, cardW, 60, 6, 6, "FD");
    setText(pdf, COLORS.muted);
    pdf.setFont("helvetica", "normal");
    pdf.setFontSize(8);
    pdf.text(s.label.toUpperCase(), x + 10, cardsY + 18);
    setText(pdf, COLORS.text);
    pdf.setFont("helvetica", "bold");
    pdf.setFontSize(18);
    pdf.text(s.value, x + 10, cardsY + 44);
  });

  let y = cardsY + 80;

  // Charts snapshot
  if (chartsEl && f.includeCharts) {
    try {
      // Force a wide, fixed render width so ResponsiveContainer charts
      // don't squish and clip legends/axis labels in narrow layouts.
      const RENDER_WIDTH = 1400;
      const prevWidth = chartsEl.style.width;
      const prevMaxWidth = chartsEl.style.maxWidth;
      chartsEl.style.width = `${RENDER_WIDTH}px`;
      chartsEl.style.maxWidth = "none";

      // Let recharts re-measure and re-render at the new width.
      window.dispatchEvent(new Event("resize"));
      await new Promise((r) => requestAnimationFrame(() => r(null)));
      await new Promise((r) => setTimeout(r, 350));

      let canvas: HTMLCanvasElement;
      try {
        canvas = await html2canvas(chartsEl, {
          backgroundColor: "#161616",
          scale: 3, // higher DPI for crisp text
          logging: false,
          useCORS: true,
          windowWidth: RENDER_WIDTH,
          width: RENDER_WIDTH,
          height: chartsEl.scrollHeight,
          scrollX: 0,
          scrollY: 0,
        });
      } finally {
        chartsEl.style.width = prevWidth;
        chartsEl.style.maxWidth = prevMaxWidth;
        window.dispatchEvent(new Event("resize"));
      }

      setText(pdf, COLORS.text);
      pdf.setFont("helvetica", "bold");
      pdf.setFontSize(12);
      pdf.text("Visualizações", M, y);
      y += 12;

      const imgW = W - M * 2;
      const fullImgH = (canvas.height * imgW) / canvas.width;
      const availableH = H - y - M;

      if (fullImgH <= availableH) {
        // Fits on the current page at native aspect ratio — no scaling, no cropping.
        const imgData = canvas.toDataURL("image/png");
        pdf.addImage(imgData, "PNG", M, y, imgW, fullImgH);
      } else {
        // Split the tall capture across multiple PDF pages, slicing the
        // source canvas so nothing gets squashed or cut mid-chart.
        // Page-height in source-canvas pixels:
        const pxPerPdfPt = canvas.width / imgW;
        let sourceY = 0;
        let firstPage = true;
        while (sourceY < canvas.height) {
          const pageAvailH = firstPage ? availableH : H - M * 2;
          const sliceH = Math.min(canvas.height - sourceY, pageAvailH * pxPerPdfPt);

          const slice = document.createElement("canvas");
          slice.width = canvas.width;
          slice.height = sliceH;
          const ctx = slice.getContext("2d");
          if (ctx) {
            ctx.fillStyle = "#161616";
            ctx.fillRect(0, 0, slice.width, slice.height);
            ctx.drawImage(
              canvas,
              0,
              sourceY,
              canvas.width,
              sliceH,
              0,
              0,
              canvas.width,
              sliceH,
            );
          }
          const sliceData = slice.toDataURL("image/png");
          const sliceHpt = (sliceH / canvas.width) * imgW;
          const drawY = firstPage ? y : M;
          pdf.addImage(sliceData, "PNG", M, drawY, imgW, sliceHpt);

          sourceY += sliceH;
          if (sourceY < canvas.height) {
            pdf.addPage();
            setFill(pdf, COLORS.bg);
            pdf.rect(0, 0, W, H, "F");
            setFill(pdf, COLORS.ember);
            pdf.rect(0, 0, W, 6, "F");
          }
          firstPage = false;
        }
      }
    } catch (e) {
      console.error("chart capture failed", e);
    }
  }

  // Patterns page
  if (summary.patterns.length > 0) {
    pdf.addPage();
    setFill(pdf, COLORS.bg);
    pdf.rect(0, 0, W, H, "F");
    setFill(pdf, COLORS.ember);
    pdf.rect(0, 0, W, 6, "F");

    setText(pdf, COLORS.text);
    pdf.setFont("helvetica", "bold");
    pdf.setFontSize(16);
    pdf.text("Padrões de ataque detectados", M, 50);

    let py = 80;
    for (const p of summary.patterns) {
      if (py > H - 120) {
        pdf.addPage();
        setFill(pdf, COLORS.bg);
        pdf.rect(0, 0, W, H, "F");
        py = 50;
      }
      const sc = riskColor(p.severity);
      setFill(pdf, COLORS.surface);
      setDraw(pdf, sc);
      pdf.setLineWidth(1);
      const boxH = 40 + Math.min(p.evidence.length, 4) * 12;
      pdf.roundedRect(M, py, W - M * 2, boxH, 6, 6, "FD");

      setText(pdf, COLORS.text);
      pdf.setFont("helvetica", "bold");
      pdf.setFontSize(12);
      pdf.text(p.type, M + 12, py + 18);

      setFill(pdf, sc);
      const sevLabel = (RISK_LABEL[p.severity] ?? p.severity).toUpperCase();
      const sw = pdf.getTextWidth(sevLabel) + 16;
      pdf.roundedRect(W - M - sw - 12, py + 8, sw, 14, 3, 3, "F");
      setText(pdf, [20, 20, 20]);
      pdf.setFontSize(8);
      pdf.text(sevLabel, W - M - sw - 4, py + 18);

      setText(pdf, COLORS.muted);
      pdf.setFont("helvetica", "normal");
      pdf.setFontSize(9);
      const descLines = pdf.splitTextToSize(p.description, W - M * 2 - 24);
      pdf.text(descLines.slice(0, 2), M + 12, py + 32);

      setText(pdf, COLORS.text);
      pdf.setFontSize(8);
      p.evidence.slice(0, 4).forEach((e, idx) => {
        const line = pdf.splitTextToSize(`→ ${e}`, W - M * 2 - 24)[0];
        pdf.text(line, M + 16, py + 48 + idx * 12);
      });

      py += boxH + 10;
    }
  }

  // Evidence appendix — raw log excerpts per pattern
  const patternsWithSamples = f.includeEvidence
    ? summary.patterns.filter((p) => p.rawSamples && p.rawSamples.length > 0)
    : [];
  if (patternsWithSamples.length > 0) {
    pdf.addPage();
    setFill(pdf, COLORS.bg);
    pdf.rect(0, 0, W, H, "F");
    setFill(pdf, COLORS.ember);
    pdf.rect(0, 0, W, 6, "F");

    setText(pdf, COLORS.text);
    pdf.setFont("helvetica", "bold");
    pdf.setFontSize(16);
    pdf.text("Anexo · Evidências do log", M, 50);
    setText(pdf, COLORS.muted);
    pdf.setFont("helvetica", "normal");
    pdf.setFontSize(9);
    pdf.text("Trechos brutos do arquivo que dispararam cada padrão detectado.", M, 66);

    let ay = 90;
    for (const p of patternsWithSamples) {
      const samples = p.rawSamples ?? [];
      // Section header
      if (ay > H - 80) {
        pdf.addPage();
        setFill(pdf, COLORS.bg);
        pdf.rect(0, 0, W, H, "F");
        ay = 50;
      }
      const sc = riskColor(p.severity);
      setFill(pdf, sc);
      pdf.rect(M, ay - 10, 3, 16, "F");
      setText(pdf, COLORS.text);
      pdf.setFont("helvetica", "bold");
      pdf.setFontSize(12);
      pdf.text(p.type, M + 10, ay + 2);
      setText(pdf, COLORS.muted);
      pdf.setFont("helvetica", "normal");
      pdf.setFontSize(8);
      pdf.text(`${samples.length} amostra(s)`, W - M - 80, ay + 2);
      ay += 16;

      for (let i = 0; i < samples.length; i++) {
        const raw = samples[i];
        const lines = pdf.splitTextToSize(raw, W - M * 2 - 20);
        const blockH = lines.length * 10 + 8;

        if (ay + blockH > H - 40) {
          pdf.addPage();
          setFill(pdf, COLORS.bg);
          pdf.rect(0, 0, W, H, "F");
          ay = 50;
          pdf.setFont("courier", "normal");
          pdf.setFontSize(8);
        }

        setFill(pdf, COLORS.surface);
        setDraw(pdf, COLORS.border);
        pdf.setLineWidth(0.3);
        pdf.roundedRect(M, ay, W - M * 2, blockH, 3, 3, "FD");

        // Index marker
        setText(pdf, COLORS.ember);
        pdf.setFont("helvetica", "bold");
        pdf.setFontSize(7);
        pdf.text(`#${i + 1}`, M + 6, ay + 10);

        // Raw content
        setText(pdf, COLORS.text);
        pdf.setFont("courier", "normal");
        pdf.setFontSize(8);
        lines.forEach((ln: string, idx: number) => {
          pdf.text(ln, M + 24, ay + 10 + idx * 10);
        });

        ay += blockH + 4;
      }
      ay += 10;
    }
  }

  // Suspicious IPs page
  if (summary.suspiciousIps.length > 0) {
    pdf.addPage();
    setFill(pdf, COLORS.bg);
    pdf.rect(0, 0, W, H, "F");
    setFill(pdf, COLORS.ember);
    pdf.rect(0, 0, W, 6, "F");

    setText(pdf, COLORS.text);
    pdf.setFont("helvetica", "bold");
    pdf.setFontSize(16);
    pdf.text("IPs suspeitos", M, 50);
    setText(pdf, COLORS.muted);
    pdf.setFont("helvetica", "normal");
    pdf.setFontSize(9);
    pdf.text(`${summary.suspiciousIps.length} encontrados`, M, 66);

    // Table header
    let ty = 90;
    const cols = [
      { label: "IP", x: M, w: 110 },
      { label: "Eventos", x: M + 110, w: 60 },
      { label: "Negados", x: M + 170, w: 60 },
      { label: "Portas", x: M + 230, w: 50 },
      { label: "Score", x: M + 280, w: 50 },
      { label: "Motivos", x: M + 330, w: W - M * 2 - 330 },
    ];
    setFill(pdf, COLORS.surface);
    pdf.rect(M, ty - 14, W - M * 2, 18, "F");
    setText(pdf, COLORS.muted);
    pdf.setFont("helvetica", "bold");
    pdf.setFontSize(8);
    cols.forEach((c) => pdf.text(c.label.toUpperCase(), c.x + 4, ty - 2));
    ty += 8;

    pdf.setFont("helvetica", "normal");
    pdf.setFontSize(9);
    for (const s of summary.suspiciousIps) {
      if (ty > H - 40) {
        pdf.addPage();
        setFill(pdf, COLORS.bg);
        pdf.rect(0, 0, W, H, "F");
        ty = 50;
      }
      setDraw(pdf, COLORS.border);
      pdf.setLineWidth(0.3);
      pdf.line(M, ty + 12, W - M, ty + 12);

      setText(pdf, COLORS.ember);
      pdf.setFont("helvetica", "bold");
      pdf.text(s.ip, cols[0].x + 4, ty + 6);

      setText(pdf, COLORS.text);
      pdf.setFont("helvetica", "normal");
      pdf.text(String(s.total), cols[1].x + 4, ty + 6);

      setText(pdf, COLORS.riskHigh);
      pdf.text(String(s.denied), cols[2].x + 4, ty + 6);

      setText(pdf, COLORS.text);
      pdf.text(String(s.uniquePorts), cols[3].x + 4, ty + 6);

      const rc2 = s.score >= 60 ? COLORS.riskHigh : s.score >= 30 ? COLORS.riskMedium : COLORS.riskLow;
      setText(pdf, rc2);
      pdf.setFont("helvetica", "bold");
      pdf.text(String(s.score), cols[4].x + 4, ty + 6);

      setText(pdf, COLORS.muted);
      pdf.setFont("helvetica", "normal");
      pdf.setFontSize(8);
      const reasons = pdf.splitTextToSize(s.reasons.join(" · "), cols[5].w - 4)[0] ?? "";
      pdf.text(reasons, cols[5].x + 4, ty + 6);
      pdf.setFontSize(9);

      ty += 18;
    }
  }

  // Audit page — parser version, format detected, rules applied
  pdf.addPage();
  setFill(pdf, COLORS.bg);
  pdf.rect(0, 0, W, H, "F");
  setFill(pdf, COLORS.ember);
  pdf.rect(0, 0, W, 6, "F");

  setText(pdf, COLORS.text);
  pdf.setFont("helvetica", "bold");
  pdf.setFontSize(16);
  pdf.text("Auditoria · Parâmetros da análise", M, 50);
  setText(pdf, COLORS.muted);
  pdf.setFont("helvetica", "normal");
  pdf.setFontSize(9);
  pdf.text(
    "Resumo dos parâmetros e regras aplicadas pelo parser nesta execução.",
    M,
    66,
  );

  // Meta block
  const metaY = 84;
  setFill(pdf, COLORS.surface);
  setDraw(pdf, COLORS.border);
  pdf.setLineWidth(0.5);
  const sizeKb = fileSize != null ? `${(fileSize / 1024).toFixed(1)} KB` : "—";
  const metaItems: Array<{ k: string; v: string; mono?: boolean }> = [
    { k: "Versão do parser", v: `v${PARSER_VERSION}` },
    { k: "Formato detectado", v: FORMAT_LABEL[summary.format] ?? summary.format },
    { k: "Arquivo analisado", v: `${filename}  ·  ${sizeKb}` },
    { k: "SHA-256 do arquivo", v: fileHash ?? "indisponível (carregue um arquivo nesta sessão)", mono: true },
    { k: "Eventos processados", v: summary.total.toLocaleString("pt-BR") },
    { k: "Score de risco", v: `${summary.riskScore}/100 (${RISK_LABEL[summary.riskLevel] ?? summary.riskLevel})` },
    { k: "Filtros aplicados", v: filterParts.length > 0 ? filterParts.join(" · ") : "nenhum" },
    { k: "Gerado em", v: new Date().toLocaleString("pt-BR") },
  ];

  // Dynamic box height (hash item gets an extra line for the value)
  const lineH = 11;
  const boxH = 12 + metaItems.reduce((acc, it) => acc + (it.mono ? lineH * 2 : lineH), 0) + 6;
  pdf.roundedRect(M, metaY, W - M * 2, boxH, 6, 6, "FD");

  let mY = metaY + 16;
  const colLabelX = M + 14;
  const colValueX = M + 150;
  pdf.setFontSize(8);
  metaItems.forEach((it) => {
    setText(pdf, COLORS.muted);
    pdf.setFont("helvetica", "bold");
    pdf.text(it.k.toUpperCase(), colLabelX, mY);
    if (it.mono) {
      // Render the value on its own line in monospace so the full hash fits.
      setText(pdf, COLORS.ember);
      pdf.setFont("courier", "normal");
      pdf.setFontSize(8);
      pdf.text(it.v, colLabelX, mY + lineH);
      pdf.setFont("helvetica", "normal");
      pdf.setFontSize(8);
      mY += lineH * 2;
    } else {
      setText(pdf, COLORS.text);
      pdf.setFont("helvetica", "normal");
      const valLines = pdf.splitTextToSize(it.v, W - colValueX - M - 14);
      pdf.text(valLines.slice(0, 1), colValueX, mY);
      mY += lineH;
    }
  });

  // Rules table
  let ry = metaY + boxH + 24;
  setText(pdf, COLORS.text);
  pdf.setFont("helvetica", "bold");
  pdf.setFontSize(12);
  pdf.text(`Regras do parser (${PARSER_RULES.length})`, M, ry);
  ry += 14;

  for (const rule of PARSER_RULES) {
    // Page break if needed
    if (ry > H - 70) {
      pdf.addPage();
      setFill(pdf, COLORS.bg);
      pdf.rect(0, 0, W, H, "F");
      setFill(pdf, COLORS.ember);
      pdf.rect(0, 0, W, 6, "F");
      setText(pdf, COLORS.text);
      pdf.setFont("helvetica", "bold");
      pdf.setFontSize(12);
      pdf.text("Auditoria · Regras (continuação)", M, 50);
      ry = 70;
    }

    // Estimate height: name + desc lines + threshold
    const descLines = pdf.splitTextToSize(rule.description, W - M * 2 - 24);
    const thrLines = pdf.splitTextToSize(`Limiar: ${rule.threshold}`, W - M * 2 - 24);
    const blockH = 22 + descLines.length * 10 + thrLines.length * 10 + 8;

    setFill(pdf, COLORS.surface);
    setDraw(pdf, COLORS.border);
    pdf.setLineWidth(0.3);
    pdf.roundedRect(M, ry, W - M * 2, blockH, 4, 4, "FD");

    // Category chip
    const cat = CATEGORY_LABEL[rule.category] ?? rule.category.toUpperCase();
    setFill(pdf, COLORS.ember);
    pdf.setFontSize(7);
    const chipW = pdf.getTextWidth(cat) + 12;
    pdf.roundedRect(M + 10, ry + 8, chipW, 12, 2, 2, "F");
    setText(pdf, [20, 20, 20]);
    pdf.setFont("helvetica", "bold");
    pdf.text(cat, M + 16, ry + 16);

    // Rule name
    setText(pdf, COLORS.text);
    pdf.setFont("helvetica", "bold");
    pdf.setFontSize(10);
    pdf.text(rule.name, M + 16 + chipW, ry + 16);

    // Rule id (right side)
    setText(pdf, COLORS.muted);
    pdf.setFont("courier", "normal");
    pdf.setFontSize(7);
    const idText = rule.id;
    pdf.text(idText, W - M - pdf.getTextWidth(idText) - 10, ry + 16);

    // Description
    setText(pdf, COLORS.text);
    pdf.setFont("helvetica", "normal");
    pdf.setFontSize(8);
    descLines.forEach((ln: string, idx: number) => {
      pdf.text(ln, M + 12, ry + 30 + idx * 10);
    });

    // Threshold
    setText(pdf, COLORS.ember);
    pdf.setFont("helvetica", "bold");
    pdf.setFontSize(8);
    thrLines.forEach((ln: string, idx: number) => {
      pdf.text(ln, M + 12, ry + 30 + descLines.length * 10 + idx * 10);
    });

    ry += blockH + 6;
  }

  // Footer on every page
  const pageCount = pdf.getNumberOfPages();
  for (let i = 1; i <= pageCount; i++) {
    pdf.setPage(i);
    setText(pdf, COLORS.muted);
    pdf.setFont("helvetica", "normal");
    pdf.setFontSize(8);
    pdf.text("FireWatch · Charcoal & Ember Edition", M, H - 18);
    pdf.text(`Página ${i} / ${pageCount}`, W - M - 60, H - 18);
  }

  const safeName = filename.replace(/[^a-z0-9._-]+/gi, "_");
  pdf.save(`firewatch_${safeName}_${Date.now()}.pdf`);
}