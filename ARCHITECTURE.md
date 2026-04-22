# FirewallWatch — Arquitetura Técnica

## Visão geral

O FirewallWatch usa uma arquitetura **backend-first**: o frontend é apenas uma interface de apresentação. Todo o processamento sensível (parse, análise, persistência) ocorre em uma **Supabase Edge Function** executada server-side.

```
Browser                    Supabase Edge (Deno)        Supabase DB
──────                     ────────────────────        ───────────
[UploadZone]
  │ FormData (file, session_id)
  ▼
supabase.functions.invoke("analyze-log")
  │
  │ HTTP POST multipart/form-data
  ▼
[analyze-log/index.ts]
  ├─ Validação (tipo, tamanho)
  ├─ parseLogText()          ← lógica portada de log-parser.ts
  ├─ analyzeEvents()         ←
  ├─ INSERT log_analyses     → service_role key (bypassa RLS)
  └─ Retorna AnalysisSummary JSON
  │
  ▼
[Dashboard] renderiza o resumo
```

---

## Componentes

### `supabase/functions/analyze-log/index.ts`
Edge Function Deno que:
- Aceita `POST multipart/form-data` com campos `file` e `session_id`
- Valida extensão (`.txt`, `.csv`), tamanho (≤ 25 MB) e formato de UUID do `session_id`
- Executa parse e análise dos eventos internamente (lógica espelhada de `src/lib/log-parser.ts`)
- Persiste o resultado na tabela `log_analyses` via `SUPABASE_SERVICE_ROLE_KEY` (sem expor segredos ao browser)
- Retorna o JSON compatível com `AnalysisSummary`

### `src/routes/index.tsx`
Rota principal. Agora:
- **Não chama** `parseLogText()` ou `analyzeEvents()` no browser
- Envia o arquivo via `supabase.functions.invoke("analyze-log", { body: formData })`
- Calcula o hash SHA-256 **apenas** client-side (fins de display/verificação, não segurança)
- Lê o `AnalysisSummary` da resposta da função

### `src/lib/log-parser.ts`
Mantido intacto para:
- Tipos compartilhados (`AnalysisSummary`, `LogEvent`, etc.)
- Função `getSessionId()` usada no frontend
- Histórico: `loadHistory()` continua lendo direto do Supabase com a anon key

---

## Variáveis de ambiente

| Variável | Onde é usada | Quem deve ter acesso |
|---|---|---|
| `VITE_SUPABASE_URL` | Frontend (Vite build) | Público (anon ok) |
| `VITE_SUPABASE_PUBLISHABLE_KEY` | Frontend (Vite build) | Público (anon key) |
| `SUPABASE_URL` | SSR / Edge Function | Servidor apenas |
| `SUPABASE_PUBLISHABLE_KEY` | SSR | Servidor apenas |
| `SUPABASE_SERVICE_ROLE_KEY` | Edge Function | **Nunca expor ao browser** |

Copie `.env.example` para `.env` e preencha com os valores reais.  
O arquivo `.env` está em `.gitignore` e **não deve ser commitado**.

---

## Supabase — configuração manual necessária

### 1. Deploy da Edge Function

```bash
# Instale o Supabase CLI (caso não tenha)
npm install -g supabase

# Faça login
supabase login

# Link ao projeto (use o project-ref do Dashboard)
supabase link --project-ref <your-project-ref>

# Deploy
supabase functions deploy analyze-log
```

### 2. Variáveis de ambiente da função

Na função, `SUPABASE_URL` e `SUPABASE_SERVICE_ROLE_KEY` são injetadas automaticamente pelo Supabase. Nenhuma configuração extra de secrets é necessária para essas variáveis.

Se precisar de outros segredos:
```bash
supabase secrets set MINHA_VARIAVEL=valor
```

### 3. CORS

A função já define os cabeçalhos CORS corretos (`Access-Control-Allow-Origin: *`). Para restringir a origens específicas em produção, edite `CORS_HEADERS` em `supabase/functions/analyze-log/index.ts`.

### 4. RLS (Row Level Security)

As políticas atuais permitem que qualquer usuário anon leia e delete registros com `session_id` válido. O insert é feito pela Edge Function com a service role key (bypassa RLS).

**Para uma futura adoção de autenticação:**
- Adicione `auth.uid()` às políticas de leitura/exclusão
- Passe o JWT do usuário autenticado no cabeçalho `Authorization` da chamada à função
- Dentro da função, use o token recebido ao criar o cliente Supabase para respeitar RLS

---

## Como testar localmente

### Pré-requisitos
- Node.js 18+ / Bun
- Supabase CLI
- Deno 1.40+ (para desenvolver a função localmente)

### Frontend

```bash
cp .env.example .env
# Preencha .env com os valores reais do seu projeto Supabase

npm install   # ou: bun install
npm run dev   # Acesse http://localhost:5173
```

### Edge Function (local)

```bash
supabase start                          # Inicia o stack local do Supabase
supabase functions serve analyze-log    # Serve a função em http://localhost:54321/functions/v1/analyze-log
```

Teste com cURL:
```bash
curl -X POST http://localhost:54321/functions/v1/analyze-log \
  -H "Authorization: Bearer <anon-key>" \
  -F "file=@/caminho/para/firewall.txt" \
  -F "session_id=00000000-0000-0000-0000-000000000001"
```

---

## O que foi criado

| Arquivo | O quê |
|---|---|
| `supabase/functions/analyze-log/index.ts` | Edge Function com toda a lógica de parse/análise/persistência |
| `.env.example` | Template de variáveis de ambiente |
| `ARCHITECTURE.md` | Este documento |

## O que foi alterado

| Arquivo | Mudança |
|---|---|
| `src/routes/index.tsx` | `handleFile()` agora chama `supabase.functions.invoke()` em vez de chamar parser local; sem mais insert direto ao DB |
| `src/components/firewall/UploadZone.tsx` | Removido `.log` dos tipos aceitos (alinhado com validação do backend) |
| `.gitignore` | Adicionado `.env` para impedir commit de segredos |

## O que ainda falta (pendente de configuração manual)

- [ ] `supabase functions deploy analyze-log` — deploy da função no projeto Supabase
- [ ] Autenticação de usuários (Supabase Auth) e RLS por `auth.uid()` (futuro)
- [ ] Restringir `Access-Control-Allow-Origin` à URL de produção do frontend (opcional, melhora segurança)
- [ ] Remoção da lógica duplicada de parse/análise: considerar uma biblioteca NPM/JSR compartilhada entre frontend e Edge Function para eliminar a duplicação em `src/lib/log-parser.ts` vs `supabase/functions/analyze-log/index.ts`
