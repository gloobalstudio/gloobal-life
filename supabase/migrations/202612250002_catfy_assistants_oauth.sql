-- =====================================================================
-- Catfy 0.3.7 — Assistentes: token separado por assistente + OAuth
-- =====================================================================
-- Idempotente e aditiva: pode rodar em banco que já tem o schema
-- 202612240001 (+ grants 202612250001) e pode rodar de novo sem erro.
-- Nenhum custo novo: só tabelas/colunas no mesmo projeto gratuito.
--
-- O que muda:
--   * mcp_tokens ganha `assistant` (claude|muse|gpt|outro) e `kind`
--     (manual|oauth). Token manual é SEPARADO por assistente: no
--     máximo um manual ativo por (usuário, assistente) — índice
--     único parcial; duplicados antigos são revogados mantendo o
--     mais recente de cada assistente.
--   * OAuth 2.1 (PKCE S256) para agentes MCP (GPT/Claude/Muse):
--     registro dinâmico de cliente (RFC 7591), código de autorização
--     de uso único e curta duração, refresh token rotativo e access
--     token guardado como linha kind='oauth' em mcp_tokens (só hash),
--     para a função catfy-mcp aceitar os dois caminhos e o aplicativo
--     listar/revogar tudo num lugar só.
--   * oauth_grants é a "conexão" que o aplicativo lista em Suas
--     conexões: revogar a concessão revoga, por trigger, todos os
--     access/refresh tokens dela na hora.
--   * Segredo nunca em texto puro: código, refresh, access e segredo
--     de cliente confidencial ficam só como SHA-256 hex.
--   * RLS: clientes/códigos/refresh são só do service_role (Edge
--     Function catfy-oauth); a pessoa só lê/revoga as próprias
--     concessões. `anon` não acessa nada.
-- =====================================================================

-- ---------------------------------------------------------------------
-- mcp_tokens: assistente + tipo + vínculo com a concessão OAuth
-- ---------------------------------------------------------------------
alter table public.mcp_tokens
  add column if not exists assistant text not null default 'outro',
  add column if not exists kind text not null default 'manual',
  add column if not exists oauth_client_id text,
  add column if not exists oauth_grant_id uuid;

-- Backfill do assistente a partir do nome já gravado (linhas antigas).
update public.mcp_tokens
   set assistant = case
         when lower(name) like '%claude%' then 'claude'
         when lower(name) like '%muse%' then 'muse'
         when lower(name) like '%gpt%' then 'gpt'
         else 'outro'
       end
 where assistant = 'outro';

do $$
begin
  if not exists (
    select 1 from pg_constraint where conname = 'mcp_tokens_assistant_check'
  ) then
    alter table public.mcp_tokens
      add constraint mcp_tokens_assistant_check
      check (assistant in ('claude', 'muse', 'gpt', 'outro'));
  end if;
  if not exists (
    select 1 from pg_constraint where conname = 'mcp_tokens_kind_check'
  ) then
    alter table public.mcp_tokens
      add constraint mcp_tokens_kind_check
      check (kind in ('manual', 'oauth'));
  end if;
end $$;

-- Um token manual ativo por assistente: revoga duplicados antigos
-- (mantém o mais recente de cada assistente) antes do índice único.
with ranked as (
  select id,
         row_number() over (
           partition by user_id, assistant
           order by created_at desc, id desc
         ) as rn
    from public.mcp_tokens
   where kind = 'manual' and revoked_at is null
)
update public.mcp_tokens t
   set revoked_at = now()
  from ranked r
 where t.id = r.id and r.rn > 1;

create unique index if not exists mcp_tokens_one_manual_per_assistant_idx
  on public.mcp_tokens (user_id, assistant)
  where kind = 'manual' and revoked_at is null;

create index if not exists mcp_tokens_assistant_idx
  on public.mcp_tokens (user_id, assistant, created_at desc);

-- ---------------------------------------------------------------------
-- OAuth: clientes (registro dinâmico), concessões, códigos, refresh
-- ---------------------------------------------------------------------
create table if not exists public.oauth_clients (
  client_id          text primary key
                     check (char_length(client_id) between 8 and 128),
  -- Só para cliente confidencial; público (PKCE) fica nulo.
  client_secret_hash text
                     check (client_secret_hash is null
                            or client_secret_hash ~ '^[0-9a-f]{64}$'),
  client_name        text not null default ''
                     check (char_length(client_name) <= 120),
  -- Assistente reconhecido no registro (nome/host do redirect).
  assistant          text not null default 'outro'
                     check (assistant in ('claude', 'muse', 'gpt', 'outro')),
  redirect_uris      text[] not null
                     check (cardinality(redirect_uris) between 1 and 10),
  grant_types        text[] not null
                     default array['authorization_code', 'refresh_token'],
  response_types     text[] not null default array['code'],
  token_endpoint_auth_method text not null default 'none'
                     check (token_endpoint_auth_method in
                       ('none', 'client_secret_post', 'client_secret_basic')),
  scope              text not null default 'catfy'
                     check (char_length(scope) <= 200),
  created_at         timestamptz not null default now(),
  updated_at         timestamptz not null default now()
);

create table if not exists public.oauth_grants (
  id          uuid primary key default gen_random_uuid(),
  user_id     uuid not null references auth.users (id) on delete cascade,
  client_id   text not null references public.oauth_clients (client_id)
              on delete cascade,
  assistant   text not null default 'outro'
              check (assistant in ('claude', 'muse', 'gpt', 'outro')),
  scope       text not null default 'catfy'
              check (char_length(scope) <= 200),
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  last_used_at timestamptz,
  revoked_at  timestamptz
);

create index if not exists oauth_grants_user_idx
  on public.oauth_grants (user_id, created_at desc);
-- Uma concessão ativa por (usuário, cliente): reconectar reusa a mesma.
create unique index if not exists oauth_grants_one_active_idx
  on public.oauth_grants (user_id, client_id)
  where revoked_at is null;

create table if not exists public.oauth_authorization_codes (
  code_hash             text primary key
                        check (code_hash ~ '^[0-9a-f]{64}$'),
  client_id             text not null
                        references public.oauth_clients (client_id)
                        on delete cascade,
  user_id               uuid not null references auth.users (id)
                        on delete cascade,
  grant_id              uuid not null references public.oauth_grants (id)
                        on delete cascade,
  redirect_uri          text not null
                        check (char_length(redirect_uri) <= 2048),
  code_challenge        text not null
                        check (char_length(code_challenge) between 43 and 128),
  code_challenge_method text not null default 'S256'
                        check (code_challenge_method = 'S256'),
  scope                 text not null default 'catfy',
  resource              text check (resource is null
                                   or char_length(resource) <= 2048),
  created_at            timestamptz not null default now(),
  expires_at            timestamptz not null
                        default (now() + interval '10 minutes'),
  used_at               timestamptz
);

create table if not exists public.oauth_refresh_tokens (
  id          uuid primary key default gen_random_uuid(),
  token_hash  text not null unique check (token_hash ~ '^[0-9a-f]{64}$'),
  client_id   text not null references public.oauth_clients (client_id)
              on delete cascade,
  user_id     uuid not null references auth.users (id) on delete cascade,
  grant_id    uuid not null references public.oauth_grants (id)
              on delete cascade,
  -- Família: reuso de refresh já rotacionado revoga a família inteira.
  family_id   uuid not null default gen_random_uuid(),
  scope       text not null default 'catfy',
  resource    text check (resource is null or char_length(resource) <= 2048),
  created_at  timestamptz not null default now(),
  expires_at  timestamptz not null
              default (now() + interval '90 days'),
  last_used_at timestamptz,
  revoked_at  timestamptz,
  replaced_by uuid references public.oauth_refresh_tokens (id)
              on delete set null
);

create index if not exists oauth_refresh_grant_idx
  on public.oauth_refresh_tokens (grant_id, created_at desc);
create index if not exists oauth_codes_expires_idx
  on public.oauth_authorization_codes (expires_at);

-- Vínculo do access token OAuth com a concessão (FK adiada para cá
-- porque oauth_grants nasce nesta migration).
do $$
begin
  if not exists (
    select 1 from pg_constraint
     where conname = 'mcp_tokens_oauth_grant_fk'
  ) then
    alter table public.mcp_tokens
      add constraint mcp_tokens_oauth_grant_fk
      foreign key (oauth_grant_id)
      references public.oauth_grants (id) on delete set null;
  end if;
end $$;

create index if not exists mcp_tokens_oauth_grant_idx
  on public.mcp_tokens (oauth_grant_id)
  where oauth_grant_id is not null;

-- ---------------------------------------------------------------------
-- Revogar a concessão revoga access + refresh dela na hora.
-- ---------------------------------------------------------------------
create or replace function public.catfy_oauth_grant_revoked()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if new.revoked_at is not null and old.revoked_at is null then
    update public.mcp_tokens
       set revoked_at = new.revoked_at
     where oauth_grant_id = new.id and revoked_at is null;
    update public.oauth_refresh_tokens
       set revoked_at = new.revoked_at
     where grant_id = new.id and revoked_at is null;
    update public.oauth_authorization_codes
       set used_at = coalesce(used_at, new.revoked_at)
     where grant_id = new.id and used_at is null;
  end if;
  return new;
end;
$$;

drop trigger if exists oauth_grants_revoked on public.oauth_grants;
create trigger oauth_grants_revoked
  after update of revoked_at on public.oauth_grants
  for each row execute function public.catfy_oauth_grant_revoked();

revoke all on function public.catfy_oauth_grant_revoked() from public;

-- ---------------------------------------------------------------------
-- Limpeza de códigos/refresh/access OAuth expirados (agendamento
-- futuro ou chamada manual; nenhum cliente pode executá-la).
-- ---------------------------------------------------------------------
create or replace function public.catfy_purge_oauth()
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  delete from public.oauth_authorization_codes
   where expires_at < now() - interval '1 day';
  delete from public.oauth_refresh_tokens
   where expires_at < now() - interval '30 days';
  delete from public.mcp_tokens
   where kind = 'oauth'
     and expires_at is not null
     and expires_at < now() - interval '30 days';
end;
$$;

revoke all on function public.catfy_purge_oauth() from public;

-- ---------------------------------------------------------------------
-- RLS + grants
-- ---------------------------------------------------------------------
alter table public.oauth_clients enable row level security;
alter table public.oauth_clients force row level security;
alter table public.oauth_grants enable row level security;
alter table public.oauth_grants force row level security;
alter table public.oauth_authorization_codes enable row level security;
alter table public.oauth_authorization_codes force row level security;
alter table public.oauth_refresh_tokens enable row level security;
alter table public.oauth_refresh_tokens force row level security;

-- A pessoa só lê e revoga (update) as próprias concessões; criar
-- concessão é só da Edge Function depois do login+consentimento.
drop policy if exists oauth_grants_select_own on public.oauth_grants;
create policy oauth_grants_select_own on public.oauth_grants
  for select to authenticated using (auth.uid() = user_id);
drop policy if exists oauth_grants_update_own on public.oauth_grants;
create policy oauth_grants_update_own on public.oauth_grants
  for update to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

revoke all on
  public.oauth_clients, public.oauth_grants,
  public.oauth_authorization_codes, public.oauth_refresh_tokens
from anon;
revoke all on
  public.oauth_clients, public.oauth_authorization_codes,
  public.oauth_refresh_tokens
from authenticated;
grant select, update on public.oauth_grants to authenticated;
grant select, insert, update, delete on
  public.oauth_clients, public.oauth_grants,
  public.oauth_authorization_codes, public.oauth_refresh_tokens
to service_role;

comment on table public.oauth_clients is
  'Clientes OAuth MCP registrados dinamicamente (RFC 7591); segredo só como SHA-256.';
comment on table public.oauth_grants is
  'Conexões OAuth por assistente; revogar aqui revoga access/refresh por trigger.';
comment on table public.oauth_authorization_codes is
  'Códigos de autorização OAuth de uso único (PKCE S256), só hash, 10 minutos.';
comment on table public.oauth_refresh_tokens is
  'Refresh tokens OAuth rotativos, só hash; reuso revoga a família.';
comment on column public.mcp_tokens.assistant is
  'Assistente dono do token: claude, muse, gpt ou outro. Manual é separado por assistente.';
comment on column public.mcp_tokens.kind is
  'manual = token gerado no aplicativo; oauth = access token emitido pela catfy-oauth.';
