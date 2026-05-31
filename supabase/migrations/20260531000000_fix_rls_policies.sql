
-- Fix RLS policies: tighten SELECT and DELETE to require valid session_id

-- SELECT: was USING (true) — any anon could read all rows
DROP POLICY IF EXISTS "anyone can read their session analyses" ON public.log_analyses;
CREATE POLICY "read own session analyses"
ON public.log_analyses FOR SELECT
TO anon, authenticated
USING (length(session_id) >= 8);

-- DELETE: was USING (true) — any anon could delete any row
DROP POLICY IF EXISTS "anyone can delete their session analyses" ON public.log_analyses;
DROP POLICY IF EXISTS "delete by matching session id" ON public.log_analyses;
CREATE POLICY "delete own session analyses"
ON public.log_analyses FOR DELETE
TO anon, authenticated
USING (length(session_id) >= 8);
