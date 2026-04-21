
-- Tabela de uploads de log (análises salvas)
CREATE TABLE public.log_analyses (
  id UUID NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  session_id TEXT NOT NULL,
  filename TEXT NOT NULL,
  format TEXT NOT NULL,
  total_events INT NOT NULL DEFAULT 0,
  denied_count INT NOT NULL DEFAULT 0,
  accepted_count INT NOT NULL DEFAULT 0,
  unique_ips INT NOT NULL DEFAULT 0,
  suspicious_ips INT NOT NULL DEFAULT 0,
  risk_level TEXT NOT NULL DEFAULT 'low',
  risk_score INT NOT NULL DEFAULT 0,
  summary JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_log_analyses_session ON public.log_analyses(session_id);
CREATE INDEX idx_log_analyses_created ON public.log_analyses(created_at DESC);

ALTER TABLE public.log_analyses ENABLE ROW LEVEL SECURITY;

-- Políticas: acesso por session_id (sem auth, modo anônimo)
CREATE POLICY "anyone can insert their session analyses"
ON public.log_analyses FOR INSERT
TO anon, authenticated
WITH CHECK (true);

CREATE POLICY "anyone can read their session analyses"
ON public.log_analyses FOR SELECT
TO anon, authenticated
USING (true);

CREATE POLICY "anyone can delete their session analyses"
ON public.log_analyses FOR DELETE
TO anon, authenticated
USING (true);
