<p align="center">
  <img src="https://img.shields.io/badge/React-19-61DAFB?style=for-the-badge&logo=react&logoColor=white" alt="React 19" />
  <img src="https://img.shields.io/badge/TypeScript-5.8-3178C6?style=for-the-badge&logo=typescript&logoColor=white" alt="TypeScript 5.8" />
  <img src="https://img.shields.io/badge/TanStack_Start-1.x-EF4444?style=for-the-badge&logo=router&logoColor=white" alt="TanStack Start" />
  <img src="https://img.shields.io/badge/Supabase-2.x-3FCF8E?style=for-the-badge&logo=supabase&logoColor=white" alt="Supabase" />
  <img src="https://img.shields.io/badge/Cloudflare_Workers-F48120?style=for-the-badge&logo=cloudflare&logoColor=white" alt="Cloudflare Workers" />
  <img src="https://img.shields.io/badge/Vite-7-646CFF?style=for-the-badge&logo=vite&logoColor=white" alt="Vite 7" />
</p>

<h1 align="center">FireWatch</h1>

<p align="center">
  <strong>Firewall Log Analysis Platform</strong><br/>
  Upload firewall logs, detect threats, and visualize risk — all in seconds.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Parser-v1.3.0-blue" alt="Parser v1.3.0" />
  <img src="https://img.shields.io/badge/License-MIT-green" alt="MIT License" />
  <img src="https://img.shields.io/badge/Status-Production--ready-brightgreen" alt="Production ready" />
</p>

---

## Overview

**FireWatch** is a full-stack web application for **automated firewall log analysis**. It parses logs from multiple firewall vendors (iptables/pfSense, Cisco ASA, Fortinet/FortiGate, and generic CSV), detects suspicious IPs and attack patterns, computes a risk score (0-100), and presents results in an interactive dashboard with PDF report export.

### Key Capabilities

- **Multi-format parsing** — iptables, pfSense, Cisco ASA, Fortinet/FortiGate, generic CSV
- **Threat detection** — Port Scan, Brute Force, DDoS indicators, anomalous deny volume
- **Risk scoring** — Weighted algorithm (0-100) with low/medium/high classification
- **Interactive dashboard** — Timeline charts, action distribution, top ports, suspicious IP table
- **PDF reports** — Multi-page branded exports with chart snapshots, evidence appendixes, and SHA-256 integrity verification
- **Backend-first architecture** — All parsing and analysis runs server-side (Supabase Edge Functions), no sensitive logic exposed to the browser

---

## Architecture

```
Browser (React 19)              Supabase Edge (Deno)           PostgreSQL
┌──────────────┐               ┌────────────────────┐        ┌──────────────┐
│  UploadZone  │──FormData───▶ │  analyze-log       │        │ log_analyses │
│              │               │  ├─ validate        │        │              │
│  Dashboard   │◀──JSON───────│  ├─ parseLogText()  │──RLS──▶│  (RLS by     │
│  HistoryList │               │  ├─ analyzeEvents() │        │  session_id) │
│  PDF Export  │               │  └─ INSERT (svc key)│        └──────────────┘
└──────────────┘               └────────────────────┘
     Vite 7 + TanStack Start         Deno Runtime
     Cloudflare Workers              Supabase Platform
```

| Layer | Technology | Purpose |
|-------|-----------|---------|
| **Frontend** | React 19, TanStack Start/Router, Tailwind CSS 4, shadcn/ui | SSR-capable SPA with file-based routing |
| **Charts** | Recharts | Timeline, pie, and bar chart visualizations |
| **PDF** | jsPDF 4 + html2canvas | Multi-page branded report generation |
| **Backend** | Supabase Edge Functions (Deno) | Serverless log parsing and analysis |
| **Database** | Supabase PostgreSQL with RLS | Persistent storage with row-level security |
| **Deploy** | Cloudflare Workers (via Wrangler) | Edge-deployed frontend |
| **Styling** | Tailwind CSS 4, "Charcoal & Ember" design system | Dark-only theme with oklch colors |

---

## Project Structure

```
firewallwatch/
├── src/
│   ├── routes/
│   │   ├── __root.tsx          # Root layout (HTML shell, meta, 404)
│   │   └── index.tsx           # Main page: upload → dashboard → history
│   ├── components/
│   │   ├── firewall/           # Domain components
│   │   │   ├── Dashboard.tsx   # Results: charts, tables, PDF, hash verification
│   │   │   ├── Header.tsx      # Navigation bar
│   │   │   ├── HistoryList.tsx # Past analyses list
│   │   │   ├── RiskBadge.tsx   # Risk level indicator
│   │   │   ├── StatCard.tsx    # Metric card
│   │   │   └── UploadZone.tsx  # Drag-and-drop file upload
│   │   └── ui/                 # shadcn/ui component library
│   ├── lib/
│   │   ├── log-parser.ts       # Parser engine, types, session management
│   │   ├── pdf-export.ts       # PDF generation with chart capture
│   │   └── utils.ts            # Utilities (cn, tailwind-merge)
│   ├── integrations/
│   │   └── supabase/
│   │       ├── client.ts       # Browser Supabase client
│   │       └── types.ts        # Auto-generated DB types
│   ├── hooks/
│   │   └── use-mobile.tsx      # Responsive breakpoint hook
│   ├── router.tsx              # TanStack Router setup
│   └── styles.css              # Tailwind + design tokens
├── supabase/
│   ├── functions/
│   │   └── analyze-log/
│   │       └── index.ts        # Edge Function: parse → analyze → persist
│   └── migrations/
│       └── *.sql               # Database schema + RLS policies
├── vite.config.ts              # Vite 7 + TanStack + Cloudflare config
├── wrangler.jsonc              # Cloudflare Workers config
└── package.json
```

---

## Getting Started

### Prerequisites

- **Node.js** 18+ or **Bun**
- **Supabase** project ([supabase.com](https://supabase.com))
- **Supabase CLI** — `npm install -g supabase`

### 1. Clone and install

```bash
git clone https://github.com/fernando-msa/firewallwatch.git
cd firewallwatch
npm install
```

### 2. Environment setup

```bash
cp .env.example .env
```

Fill in your Supabase credentials:

```env
# Frontend (public, safe to expose)
VITE_SUPABASE_URL=https://your-project.supabase.co
VITE_SUPABASE_PUBLISHABLE_KEY=eyJ...
VITE_SUPABASE_PROJECT_ID=your-project-ref
```

### 3. Deploy Edge Function

```bash
supabase login
supabase link --project-ref <your-project-ref>
supabase functions deploy analyze-log
```

### 4. Run locally

```bash
npm run dev
```

Open [http://localhost:5173](http://localhost:5173) and upload a firewall log file.

---

## How It Works

### User Flow

1. **Upload** — User drags or selects a `.txt`/`.csv` firewall log file
2. **Process** — File is sent to a Supabase Edge Function which validates, parses, and analyzes it
3. **Visualize** — Dashboard renders risk score, suspicious IPs, attack patterns, and charts
4. **Export** — Generate a multi-page PDF report with optional filters and SHA-256 integrity hash
5. **History** — Past analyses are saved and accessible from the session history

### Threat Detection Engine

| Pattern | Detection Logic | Severity |
|---------|----------------|----------|
| **Port Scan** | IP accessing 10+ unique ports | Medium (High if >3 scanners) |
| **Brute Force** | 15+ denied events on auth ports (22, 3389, 21, etc.) | High |
| **DDoS Indicator** | 50+ unique IPs hitting the same port | High |
| **Anomalous Deny Volume** | >40% of events are denied | Medium |

### Risk Score Algorithm

```
riskScore = min(30, suspiciousIPs × 3)
          + Σ patternSeverity (high=25, medium=12, low=5)
          + min(20, denyRatio × 20)
          → capped at 100

riskLevel: ≥60 = high | ≥30 = medium | <30 = low
```

### Supported Log Formats

| Format | Detection Heuristic |
|--------|-------------------|
| **iptables / pfSense** | `iptables`, `ufw`, `kernel:.*src=`, `spt=`, `dpt=` |
| **Cisco ASA** | `%asa-`, `cisco` |
| **Fortinet / FortiGate** | `devname=`, `fortigate`, `srcip=`, `dstip=` |
| **Generic CSV** | Fallback — comma-separated with IP/port/protocol extraction |

---

## Security

### Implemented

- **Row Level Security (RLS)** — Policies enforce session-based data isolation on all CRUD operations
- **Backend-first processing** — No parsing logic exposed to the browser; all sensitive computation runs server-side
- **Service-role isolation** — Database writes use `SUPABASE_SERVICE_ROLE_KEY` (never sent to the client)
- **File validation** — Extension whitelist (`.txt`, `.csv`), 25MB size limit, UUID format enforcement
- **Filename sanitization** — Stored filenames are sanitized to prevent injection
- **CORS configuration** — Configurable `ALLOWED_ORIGIN` environment variable
- **SHA-256 integrity** — File hash computed client-side and embedded in PDF reports for verification
- **Secrets management** — `.env` is gitignored; no hardcoded credentials in source code

### Roadmap

- [ ] User authentication via Supabase Auth (email/OAuth)
- [ ] RLS policies scoped by `auth.uid()` for true per-user isolation
- [ ] Rate limiting on Edge Function to prevent abuse
- [ ] Shared parser library to eliminate frontend/backend code duplication

---

## Design System

**"Charcoal & Ember"** — A dark-only design system built with Tailwind CSS 4 and `oklch` color space.

| Element | Value |
|---------|-------|
| Background | `oklch(0.145 0 0)` — deep charcoal |
| Surface | `oklch(0.18 0 0)` — elevated panels |
| Primary | `oklch(0.65 0.18 30)` — ember orange |
| Risk High | `oklch(0.6 0.2 25)` — red-orange |
| Risk Medium | `oklch(0.7 0.15 65)` — amber |
| Risk Low | `oklch(0.65 0.15 155)` — teal |
| Typography | JetBrains Mono (mono) + Work Sans (sans) |

---

## Tech Stack Summary

| Category | Technology |
|----------|-----------|
| Framework | React 19 + TanStack Start + TanStack Router |
| Build | Vite 7 + Cloudflare Plugin |
| Language | TypeScript 5.8 (strict mode) |
| Styling | Tailwind CSS 4 + shadcn/ui (Radix UI primitives) |
| Charts | Recharts |
| PDF | jsPDF 4 + html2canvas |
| Backend | Supabase Edge Functions (Deno) |
| Database | Supabase PostgreSQL with RLS |
| Deployment | Cloudflare Workers |
| Linting | ESLint 9 + Prettier |
| Package Manager | Bun / npm |

---

## License

This project is licensed under the **MIT License**.

---

<p align="center">
  Built with precision by <strong>Fernando S. De Santana Junior</strong><br/>
  <em>FireWatch — Charcoal & Ember Edition</em>
</p>
