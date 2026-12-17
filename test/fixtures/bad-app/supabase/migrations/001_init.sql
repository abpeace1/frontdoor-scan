CREATE TABLE public.profiles (
  id uuid PRIMARY KEY,
  email text,
  full_name text
);

CREATE TABLE public.notes (
  id uuid PRIMARY KEY,
  user_id uuid,
  content text
);

-- RLS enabled but no policies
ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;

-- Open policy
CREATE POLICY "public_read" ON public.profiles
  FOR SELECT
  USING (true);

-- Storage public
CREATE POLICY "Public Access" ON storage.objects
  FOR SELECT USING (true);
