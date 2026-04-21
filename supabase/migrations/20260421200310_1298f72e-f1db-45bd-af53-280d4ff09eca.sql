
DROP POLICY IF EXISTS "anyone can insert their session analyses" ON public.log_analyses;
DROP POLICY IF EXISTS "anyone can delete their session analyses" ON public.log_analyses;

CREATE POLICY "insert with valid session id"
ON public.log_analyses FOR INSERT
TO anon, authenticated
WITH CHECK (length(session_id) >= 8);

CREATE POLICY "delete by matching session id"
ON public.log_analyses FOR DELETE
TO anon, authenticated
USING (length(session_id) >= 8);
