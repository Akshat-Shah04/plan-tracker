-- Plan Tracker: one table holds each user's encrypted plans and progress.
-- Run this once in Supabase: Dashboard > SQL Editor > New query > paste > Run.
--
-- The app encrypts every row on the device before sending it. The server only ever sees:
--   doc_id  a 64-character hash (or the word 'vault' for the one row used to check the passphrase)
--   data    {iv, ct}: AES-GCM ciphertext
-- Even someone with full access to this database cannot read the plans or progress.

create table if not exists public.tracker_docs (
  user_id    uuid        not null references auth.users (id) on delete cascade,
  doc_id     text        not null check (doc_id ~ '^([0-9a-f]{64}|vault)$'),
  data       jsonb       not null check (octet_length(data::text) <= 600000),
  updated_at timestamptz not null default now(),
  primary key (user_id, doc_id)
);

alter table public.tracker_docs enable row level security;
alter table public.tracker_docs force row level security;

-- Nobody who is not signed in can touch the table.
revoke all on public.tracker_docs from anon;
grant select, insert, update, delete on public.tracker_docs to authenticated;

-- Each signed-in user can read and write only their own rows.
create policy "own rows: select" on public.tracker_docs for select to authenticated using (auth.uid() = user_id);
create policy "own rows: insert" on public.tracker_docs for insert to authenticated with check (auth.uid() = user_id);
create policy "own rows: update" on public.tracker_docs for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "own rows: delete" on public.tracker_docs for delete to authenticated using (auth.uid() = user_id);
