export type LogFormat = "iptables" | "cisco_asa" | "fortinet" | "generic";

export const PARSER_VERSION = "1.3.0";

export interface ParserRule {
  id: string;
  name: string;
  description: string;
  threshold: string;
  category: "detection" | "scoring" | "format" | "pattern";
}

export const PARSER_RULES: ParserRule[] = [
  {
    id: "fmt-detect",
    name: "Detecção de formato",
    description: "Identifica iptables, Cisco ASA, Fortinet ou genérico via heurística sobre os primeiros 5KB.",
    threshold: "regex sobre amostra inicial",
    category: "format",
  },
  {
    id: "ip-private-skip",
    name: "Exclusão de IPs privados",
    description: "Ignora IPs RFC1918, loopback e link-local na análise de origem.",
    threshold: "10/8, 172.16/12, 192.168/16, 127/8, 169.254/16",
    category: "detection",
  },
  {
    id: "susp-deny-volume",
    name: "Volume de bloqueios por IP",
    description: "Marca o IP quando acumula muitos eventos negados.",
    threshold: "≥ 10 negados (+ até 40 pts)",
    category: "scoring",
  },
  {
    id: "susp-deny-ratio",
    name: "Proporção de bloqueios",
    description: "Sinaliza IPs cuja maioria das tentativas é negada.",
    threshold: "ratio > 60% e total ≥ 5 (+20 pts)",
    category: "scoring",
  },
  {
    id: "susp-port-fanout",
    name: "Fan-out de portas",
    description: "Sinaliza IPs que tocaram muitas portas distintas.",
    threshold: "≥ 10 portas únicas (+25 pts)",
    category: "scoring",
  },
  {
    id: "susp-target-fanout",
    name: "Fan-out de alvos",
    description: "Sinaliza IPs que atingiram muitos destinos diferentes.",
    threshold: "≥ 10 alvos únicos (+15 pts)",
    category: "scoring",
  },
  {
    id: "susp-volume",
    name: "Volume total alto",
    description: "Sinaliza IPs com alto número de requisições.",
    threshold: "≥ 100 eventos (+15 pts)",
    category: "scoring",
  },
  {
    id: "susp-cutoff",
    name: "Limiar de suspeita",
    description: "Score mínimo para incluir um IP na lista de suspeitos.",
    threshold: "score ≥ 20",
    category: "scoring",
  },
  {
    id: "pat-port-scan",
    name: "Padrão · Port Scan",
    description: "Detecta varredura horizontal de portas a partir do mesmo IP.",
    threshold: "≥ 10 portas únicas por IP",
    category: "pattern",
  },
  {
    id: "pat-brute-force",
    name: "Padrão · Brute Force",
    description: "Detecta tentativas falhas em portas de autenticação (SSH/RDP/FTP/DB).",
    threshold: "≥ 15 negados em portas 22/23/21/25/110/143/445/1433/3306/3389/5432",
    category: "pattern",
  },
  {
    id: "pat-deny-spike",
    name: "Padrão · Volume anômalo de bloqueios",
    description: "Sinaliza quando a taxa global de negação ultrapassa o normal.",
    threshold: "denied/total > 40%",
    category: "pattern",
  },
  {
    id: "pat-ddos",
    name: "Padrão · Possível DDoS",
    description: "Sinaliza muitas origens distintas sobre a mesma porta.",
    threshold: "≥ 50 IPs únicos por porta",
    category: "pattern",
  },
];

export interface LogEvent {
  timestamp: Date | null;
  src_ip: string | null;
  dst_ip: string | null;
  port: number | null;
  action: "accept" | "deny" | "drop" | "reject" | "unknown";
  protocol: string | null;
  raw: string;
}

export interface AnalysisSummary {
  format: LogFormat;
  total: number;
  denied: number;
  accepted: number;
  uniqueIps: number;
  suspiciousIps: SuspiciousIp[];
  topPorts: { port: number; count: number }[];
  topActions: { action: string; count: number }[];
  timeline: { bucket: string; allowed: number; denied: number }[];
  patterns: AttackPattern[];
  riskLevel: "low" | "medium" | "high";
  riskScore: number;
}

export interface SuspiciousIp {
  ip: string;
  total: number;
  denied: number;
  uniquePorts: number;
  reasons: string[];
  score: number;
}

export interface AttackPattern {
  type: string;
  description: string;
  severity: "low" | "medium" | "high";
  evidence: string[];
  count: number;
  rawSamples?: string[];
}

const IP_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const PRIVATE_RE = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|0\.0\.0\.0|255\.255\.255\.255)/;

export function detectFormat(sample: string): LogFormat {
  const s = sample.slice(0, 5000).toLowerCase();
  if (/%asa-/i.test(sample) || /cisco/i.test(s)) return "cisco_asa";
  if (/devname=|fortigate|srcip=|dstip=/i.test(sample)) return "fortinet";
  if (/iptables|ufw |kernel:.*\bsrc=|\bspt=|\bdpt=|in=.*out=/i.test(sample)) return "iptables";
  return "generic";
}

function pickAction(line: string): LogEvent["action"] {
  const l = line.toLowerCase();
  if (/\b(deny|denied)\b/.test(l)) return "deny";
  if (/\b(drop|dropped|blocked|block)\b/.test(l)) return "drop";
  if (/\b(reject|rejected)\b/.test(l)) return "reject";
  if (/\b(accept|allowed|allow|permit|permitted|pass)\b/.test(l)) return "accept";
  return "unknown";
}

function parseTimestamp(line: string): Date | null {
  // ISO 8601
  const iso = line.match(/\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})/);
  if (iso) {
    const d = new Date(iso[1].replace(" ", "T"));
    if (!isNaN(d.getTime())) return d;
  }
  // Syslog: "Jan  2 15:04:05"
  const sys = line.match(/\b([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\b/);
  if (sys) {
    const year = new Date().getFullYear();
    const d = new Date(`${sys[1]} ${sys[2]} ${year} ${sys[3]}`);
    if (!isNaN(d.getTime())) return d;
  }
  return null;
}

function parseLine(line: string, fmt: LogFormat): LogEvent | null {
  if (!line.trim()) return null;
  const ips = line.match(IP_RE) ?? [];
  let src: string | null = null;
  let dst: string | null = null;
  let port: number | null = null;
  let proto: string | null = null;

  // Key=value style (iptables / fortinet)
  const kvSrc = line.match(/\b(?:src|srcip|src_ip|source)=\s*((?:\d{1,3}\.){3}\d{1,3})/i);
  const kvDst = line.match(/\b(?:dst|dstip|dst_ip|destination)=\s*((?:\d{1,3}\.){3}\d{1,3})/i);
  const kvDpt = line.match(/\b(?:dpt|dstport|dport)=\s*(\d{1,5})/i);
  const kvProto = line.match(/\bproto(?:col)?=\s*([a-zA-Z0-9_]+)/i);
  if (kvSrc) src = kvSrc[1];
  if (kvDst) dst = kvDst[1];
  if (kvDpt) port = Number(kvDpt[1]);
  if (kvProto) proto = kvProto[1].toUpperCase();

  // Cisco ASA: "src outside:1.2.3.4/443 dst inside:..."
  if (!src) {
    const cisco = line.match(/((?:\d{1,3}\.){3}\d{1,3})\/(\d{1,5})\s+(?:to|->|dst)/i);
    if (cisco) { src = cisco[1]; }
  }
  if (!port) {
    const dport = line.match(/(?:to|->|dst)\s+\S*?((?:\d{1,3}\.){3}\d{1,3})\/(\d{1,5})/i);
    if (dport) { dst = dst ?? dport[1]; port = Number(dport[2]); }
  }

  // Generic CSV
  if (!src && line.includes(",")) {
    const parts = line.split(",").map((p) => p.trim());
    for (const p of parts) {
      if (!p) continue;
      if (!src && /^(\d{1,3}\.){3}\d{1,3}$/.test(p)) { src = p; continue; }
      if (src && !dst && /^(\d{1,3}\.){3}\d{1,3}$/.test(p)) { dst = p; continue; }
      if (!port && /^\d{1,5}$/.test(p)) { const n = Number(p); if (n > 0 && n <= 65535) port = n; }
      if (!proto && /^(tcp|udp|icmp)$/i.test(p)) proto = p.toUpperCase();
    }
  }

  if (!src && ips.length > 0) src = ips[0] ?? null;
  if (!dst && ips.length > 1) dst = ips[1] ?? null;

  const action = pickAction(line);
  return {
    timestamp: parseTimestamp(line),
    src_ip: src,
    dst_ip: dst,
    port,
    action,
    protocol: proto,
    raw: line.length > 400 ? line.slice(0, 400) + "…" : line,
  };
}

export function parseLogText(text: string): { events: LogEvent[]; format: LogFormat } {
  const format = detectFormat(text);
  const lines = text.split(/\r?\n/);
  const events: LogEvent[] = [];
  for (const line of lines) {
    const e = parseLine(line, format);
    if (e) events.push(e);
  }
  return { events, format };
}

export function analyzeEvents(events: LogEvent[], format: LogFormat): AnalysisSummary {
  const ipMap = new Map<string, { total: number; denied: number; ports: Set<number>; targets: Set<string> }>();
  const portMap = new Map<number, number>();
  const actionMap = new Map<string, number>();
  const timeMap = new Map<string, { allowed: number; denied: number }>();

  let denied = 0;
  let accepted = 0;

  for (const e of events) {
    actionMap.set(e.action, (actionMap.get(e.action) ?? 0) + 1);
    const isDenied = e.action === "deny" || e.action === "drop" || e.action === "reject";
    if (isDenied) denied++;
    if (e.action === "accept") accepted++;

    if (e.src_ip && !PRIVATE_RE.test(e.src_ip)) {
      const m = ipMap.get(e.src_ip) ?? { total: 0, denied: 0, ports: new Set<number>(), targets: new Set<string>() };
      m.total++;
      if (isDenied) m.denied++;
      if (e.port) m.ports.add(e.port);
      if (e.dst_ip) m.targets.add(e.dst_ip);
      ipMap.set(e.src_ip, m);
    }

    if (e.port) portMap.set(e.port, (portMap.get(e.port) ?? 0) + 1);

    if (e.timestamp) {
      const bucket = `${e.timestamp.getUTCFullYear()}-${String(e.timestamp.getUTCMonth() + 1).padStart(2, "0")}-${String(e.timestamp.getUTCDate()).padStart(2, "0")} ${String(e.timestamp.getUTCHours()).padStart(2, "0")}:00`;
      const t = timeMap.get(bucket) ?? { allowed: 0, denied: 0 };
      if (isDenied) t.denied++;
      else if (e.action === "accept") t.allowed++;
      timeMap.set(bucket, t);
    }
  }

  const suspicious: SuspiciousIp[] = [];
  for (const [ip, m] of ipMap.entries()) {
    const reasons: string[] = [];
    let score = 0;
    const denyRatio = m.total > 0 ? m.denied / m.total : 0;
    if (m.denied >= 10) { score += Math.min(40, m.denied); reasons.push(`${m.denied} acessos negados`); }
    if (denyRatio > 0.6 && m.total >= 5) { score += 20; reasons.push("Alta proporção de bloqueios"); }
    if (m.ports.size >= 10) { score += 25; reasons.push(`Varredura em ${m.ports.size} portas`); }
    if (m.targets.size >= 10) { score += 15; reasons.push(`${m.targets.size} alvos distintos`); }
    if (m.total >= 100) { score += 15; reasons.push("Alto volume de requisições"); }
    if (score >= 20) {
      suspicious.push({
        ip,
        total: m.total,
        denied: m.denied,
        uniquePorts: m.ports.size,
        reasons,
        score,
      });
    }
  }
  suspicious.sort((a, b) => b.score - a.score);

  const patterns: AttackPattern[] = [];

  const sampleFor = (predicate: (e: LogEvent) => boolean, limit = 6): string[] => {
    const out: string[] = [];
    for (const e of events) {
      if (predicate(e)) {
        out.push(e.raw);
        if (out.length >= limit) break;
      }
    }
    return out;
  };

  // Port scan
  const scanners = suspicious.filter((s) => s.uniquePorts >= 10);
  if (scanners.length > 0) {
    const scannerIps = new Set(scanners.map((s) => s.ip));
    patterns.push({
      type: "Port Scan",
      description: "Varredura de portas detectada — IPs sondando múltiplas portas em um curto período.",
      severity: scanners.length > 3 ? "high" : "medium",
      evidence: scanners.slice(0, 5).map((s) => `${s.ip} → ${s.uniquePorts} portas`),
      count: scanners.length,
      rawSamples: sampleFor((e) => !!e.src_ip && scannerIps.has(e.src_ip)),
    });
  }

  // Brute force on common ports
  const bfPorts = new Set([22, 23, 3389, 21, 25, 110, 143, 445, 1433, 3306, 5432]);
  const bf = Array.from(ipMap.entries()).filter(
    ([, m]) => m.denied >= 15 && Array.from(m.ports).some((p) => bfPorts.has(p)),
  );
  if (bf.length > 0) {
    const bfIps = new Set(bf.map(([ip]) => ip));
    patterns.push({
      type: "Brute Force",
      description: "Múltiplas tentativas falhas em portas de autenticação (SSH/RDP/FTP/DB).",
      severity: "high",
      evidence: bf.slice(0, 5).map(([ip, m]) => `${ip} → ${m.denied} bloqueios`),
      count: bf.length,
      rawSamples: sampleFor(
        (e) =>
          !!e.src_ip &&
          bfIps.has(e.src_ip) &&
          (e.action === "deny" || e.action === "drop" || e.action === "reject") &&
          !!e.port &&
          bfPorts.has(e.port),
      ),
    });
  }

  // High denied volume overall
  if (denied > 0 && events.length > 0 && denied / events.length > 0.4) {
    patterns.push({
      type: "Volume anômalo de bloqueios",
      description: "Mais de 40% dos eventos foram negados — possível ataque distribuído ou regra mal configurada.",
      severity: "medium",
      evidence: [`${denied} de ${events.length} eventos`],
      count: denied,
      rawSamples: sampleFor(
        (e) => e.action === "deny" || e.action === "drop" || e.action === "reject",
      ),
    });
  }

  // DDoS-ish: many distinct IPs hitting same port
  const ddosByPort = new Map<number, Set<string>>();
  for (const e of events) {
    if (e.port && e.src_ip) {
      const set = ddosByPort.get(e.port) ?? new Set<string>();
      set.add(e.src_ip);
      ddosByPort.set(e.port, set);
    }
  }
  for (const [port, ipSet] of ddosByPort.entries()) {
    if (ipSet.size >= 50) {
      patterns.push({
        type: "Possível DDoS",
        description: `${ipSet.size} IPs distintos atingiram a porta ${port}.`,
        severity: "high",
        evidence: [`Porta ${port} • ${ipSet.size} IPs únicos`],
        count: ipSet.size,
        rawSamples: sampleFor((e) => e.port === port),
      });
    }
  }

  // Risk score
  let riskScore = 0;
  riskScore += Math.min(30, suspicious.length * 3);
  riskScore += patterns.reduce((acc, p) => acc + (p.severity === "high" ? 25 : p.severity === "medium" ? 12 : 5), 0);
  if (events.length > 0) riskScore += Math.min(20, Math.round((denied / events.length) * 20));
  riskScore = Math.min(100, riskScore);
  const riskLevel: "low" | "medium" | "high" = riskScore >= 60 ? "high" : riskScore >= 30 ? "medium" : "low";

  const topPorts = Array.from(portMap.entries())
    .map(([port, count]) => ({ port, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 8);

  const topActions = Array.from(actionMap.entries())
    .map(([action, count]) => ({ action, count }))
    .sort((a, b) => b.count - a.count);

  const timeline = Array.from(timeMap.entries())
    .map(([bucket, v]) => ({ bucket, ...v }))
    .sort((a, b) => a.bucket.localeCompare(b.bucket))
    .slice(-24);

  return {
    format,
    total: events.length,
    denied,
    accepted,
    uniqueIps: ipMap.size,
    suspiciousIps: suspicious.slice(0, 25),
    topPorts,
    topActions,
    timeline,
    patterns,
    riskLevel,
    riskScore,
  };
}

export function getSessionId(): string {
  if (typeof window === "undefined") return "ssr-placeholder-id";
  const KEY = "fw_session_id";
  let id = localStorage.getItem(KEY);
  if (!id) {
    id = crypto.randomUUID();
    localStorage.setItem(KEY, id);
  }
  return id;
}