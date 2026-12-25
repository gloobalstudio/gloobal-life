-- =====================================================================
-- Catfy — schema inicial (Supabase / PostgreSQL)
-- =====================================================================
-- ESTADO: arquivo pronto para aplicar num projeto Supabase NOVO e
-- SEPARADO, só do Catfy. Nada disto está ativo: nenhum projeto foi
-- criado por esta entrega e o projeto do Gloobal Life NÃO deve ser
-- reutilizado (banco, Auth e limites do plano gratuito são separados).
--
-- Regras que este schema garante por construção:
--   * nenhuma música/áudio, nenhuma URL de stream, nenhum cookie e
--     nenhuma senha são guardados aqui. Senha é assunto exclusivo do
--     Supabase Auth (auth.users, com hash próprio). As tabelas guardam
--     só identificadores opacos de faixa/artista + metadados de
--     exibição (título, capa pública, duração) dentro de `data`.
--   * RLS (Row Level Security) em todas as tabelas: cada pessoa só lê
--     e escreve as próprias linhas (auth.uid() = user_id). O papel
--     `anon` não tem acesso a tabela nenhuma.
--   * sincronização sem perda: toda linha sincronizável tem
--     `updated_at` (relógio do cliente, para merge last-write-wins) e
--     `deleted_at` (tombstone: excluir marca, não apaga a linha, para
--     a exclusão propagar entre aparelhos sem ressuscitar dado).
--   * tokens MCP guardados só como hash SHA-256; comandos MCP numa
--     fila com expiração curta, inseridos só pela Edge Function
--     (service_role), nunca direto pelo cliente autenticado.
--
-- Aplicar: SQL Editor do projeto novo, ou `supabase db push` com a CLI
-- ligada ao projeto do Catfy. É idempotente o suficiente para rodar
-- uma vez num banco vazio; não foi feito para rodar por cima de um
-- schema diferente.
-- =====================================================================

create extension if not exists pgcrypto;

-- ---------------------------------------------------------------------
-- Funções auxiliares
-- ---------------------------------------------------------------------

-- Mantém updated_at coerente sem quebrar o merge do cliente:
--  * se o cliente mandou um updated_at novo (diferente do guardado),
--    ele é respeitado — é o carimbo da edição, base do merge;
--  * se não mandou (igual ao guardado), o servidor carimba agora;
--  * carimbo absurdamente no futuro (relógio do aparelho errado) é
--    limitado a agora + 5 min, para não envenenar o merge para sempre.
create or replace function public.catfy_touch_updated_at()
returns trigger
language plpgsql
as $$
begin
  if tg_op = 'UPDATE' and new.updated_at is not distinct from old.updated_at then
    new.updated_at := now();
  end if;
  if new.updated_at is null then
    new.updated_at := now();
  end if;
  if new.updated_at > now() + interval '5 minutes' then
    new.updated_at := now();
  end if;
  return new;
end;
$$;

-- ---------------------------------------------------------------------
-- Tabelas sincronizáveis (uma linha por item, chave composta
-- (user_id, id) com id estável gerado no cliente — os ids locais atuais
-- do Catfy, ex. playlists "own-...", são preservados como estão).
-- `data` é o payload JSON do item (metadados de exibição); as colunas
-- nomeadas são os campos consultáveis/ordenáveis mais importantes.
-- ---------------------------------------------------------------------

-- Perfil público futuro + identidade da conta. Uma linha por pessoa.
create table public.profiles (
  user_id     uuid primary key references auth.users (id) on delete cascade,
  username    text,
  display_name text not null default '',
  bio         text not null default '',
  avatar_url  text,
  banner_url  text,
  data        jsonb not null default '{}'::jsonb,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  deleted_at  timestamptz,
  constraint profiles_username_format
    check (username is null or username ~ '^[a-z0-9_]{3,30}$'),
  constraint profiles_display_name_len check (char_length(display_name) <= 80),
  constraint profiles_bio_len check (char_length(bio) <= 500),
  constraint profiles_data_object check (jsonb_typeof(data) = 'object')
);
create unique index profiles_username_unique
  on public.profiles (username)
  where username is not null and deleted_at is null;

-- Preferências da conta (tema, reprodução, privacidade...). O conteúdo
-- exato vive em `data`, versionado pelo cliente (ex.: {"v":1,...}).
create table public.preferences (
  user_id    uuid primary key references auth.users (id) on delete cascade,
  data       jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  deleted_at timestamptz,
  constraint preferences_data_object check (jsonb_typeof(data) = 'object')
);

-- Histórico de escuta agregado por faixa+contexto (id determinístico
-- do cliente, ex.: "<track_ref>:<context_key>"). Sem áudio, sem URL de
-- stream: track_ref é o identificador opaco da faixa na fonte.
create table public.listening_history (
  user_id         uuid not null references auth.users (id) on delete cascade,
  id              text not null,
  track_ref       text not null,
  context_key     text not null default 'geral',
  play_count      integer not null default 0 check (play_count >= 0),
  completed_count integer not null default 0 check (completed_count >= 0),
  last_position_ms bigint not null default 0 check (last_position_ms >= 0),
  last_played_at  timestamptz,
  data            jsonb not null default '{}'::jsonb,
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now(),
  deleted_at      timestamptz,
  primary key (user_id, id),
  constraint listening_history_data_object check (jsonb_typeof(data) = 'object')
);

create table public.liked_tracks (
  user_id    uuid not null references auth.users (id) on delete cascade,
  id         text not null,
  track_ref  text not null,
  liked_at   timestamptz not null default now(),
  data       jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  deleted_at timestamptz,
  primary key (user_id, id),
  constraint liked_tracks_data_object check (jsonb_typeof(data) = 'object')
);
-- Uma curtida viva por faixa (tombstones podem coexistir p/ o merge).
create unique index liked_tracks_one_alive_per_track
  on public.liked_tracks (user_id, track_ref)
  where deleted_at is null;

create table public.playlists (
  user_id     uuid not null references auth.users (id) on delete cascade,
  id          text not null,
  name        text not null default '',
  description text not null default '',
  privacy     text not null default 'privada'
              check (privacy in ('privada', 'pública')),
  tags        text[] not null default '{}',
  cover_url   text,
  data        jsonb not null default '{}'::jsonb,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  deleted_at  timestamptz,
  primary key (user_id, id),
  constraint playlists_name_len check (char_length(name) <= 120),
  constraint playlists_description_len check (char_length(description) <= 1000),
  constraint playlists_data_object check (jsonb_typeof(data) = 'object')
);

-- Faixas de uma playlist própria. id determinístico do cliente
-- (ex.: "<playlist_id>:<track_ref>"). A FK composta garante que a
-- faixa só entra em playlist da mesma pessoa; a ordem de sincronização
-- do cliente envia playlists antes de playlist_tracks.
create table public.playlist_tracks (
  user_id     uuid not null references auth.users (id) on delete cascade,
  id          text not null,
  playlist_id text not null,
  track_ref   text not null,
  position    integer not null default 0 check (position >= 0),
  added_at    timestamptz not null default now(),
  data        jsonb not null default '{}'::jsonb,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  deleted_at  timestamptz,
  primary key (user_id, id),
  foreign key (user_id, playlist_id)
    references public.playlists (user_id, id) on delete cascade,
  constraint playlist_tracks_data_object check (jsonb_typeof(data) = 'object')
);
create unique index playlist_tracks_one_alive_per_track
  on public.playlist_tracks (user_id, playlist_id, track_ref)
  where deleted_at is null;

create table public.following_artists (
  user_id     uuid not null references auth.users (id) on delete cascade,
  id          text not null,
  artist_ref  text not null,
  artist_name text not null default '',
  data        jsonb not null default '{}'::jsonb,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  deleted_at  timestamptz,
  primary key (user_id, id),
  constraint following_artists_data_object check (jsonb_typeof(data) = 'object')
);
create unique index following_artists_one_alive_per_artist
  on public.following_artists (user_id, artist_ref)
  where deleted_at is null;

-- Tags livres da pessoa (sobre faixa, artista, playlist ou soltas).
create table public.user_tags (
  user_id     uuid not null references auth.users (id) on delete cascade,
  id          text not null,
  tag         text not null,
  target_type text check (target_type in ('track', 'artist', 'playlist', 'album')),
  target_ref  text,
  data        jsonb not null default '{}'::jsonb,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  deleted_at  timestamptz,
  primary key (user_id, id),
  constraint user_tags_tag_len check (char_length(tag) between 1 and 60),
  constraint user_tags_data_object check (jsonb_typeof(data) = 'object')
);

-- Posts da rede social futura. NASCEM PRIVADOS na prática: a RLS abaixo
-- só deixa o dono ler, mesmo com visibility = 'publico'. Abrir leitura
-- pública/seguidores é uma migration futura, decidida no lançamento da
-- camada social — nada fica exposto por acidente antes disso.
create table public.posts (
  user_id     uuid not null references auth.users (id) on delete cascade,
  id          text not null,
  body        text not null default '',
  track_ref   text,
  artist_ref  text,
  visibility  text not null default 'privado'
              check (visibility in ('privado', 'seguidores', 'publico')),
  data        jsonb not null default '{}'::jsonb,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  deleted_at  timestamptz,
  primary key (user_id, id),
  constraint posts_body_len check (char_length(body) <= 2000),
  constraint posts_data_object check (jsonb_typeof(data) = 'object')
);

-- ---------------------------------------------------------------------
-- MCP: tokens revogáveis (só hash) + fila de comandos com expiração.
-- O token puro é mostrado uma única vez no aplicativo e nunca chega
-- ao banco; a Edge Function compara o SHA-256 do token apresentado.
-- ---------------------------------------------------------------------
create table public.mcp_tokens (
  id           uuid primary key default gen_random_uuid(),
  user_id      uuid not null references auth.users (id) on delete cascade,
  name         text not null default '',
  token_hash   text not null unique
               check (token_hash ~ '^[0-9a-f]{64}$'),
  -- Sem escopos/permissões separadas: conectar já entra com todas
  -- as capacidades padrão. A coluna fica só por compatibilidade
  -- com linhas antigas e não limita ferramenta nenhuma.
  scopes       text[] not null default array['padrao'],
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now(),
  expires_at   timestamptz,
  revoked_at   timestamptz,
  last_used_at timestamptz,
  constraint mcp_tokens_name_len check (char_length(name) <= 80)
);

create table public.mcp_commands (
  id          uuid primary key default gen_random_uuid(),
  user_id     uuid not null references auth.users (id) on delete cascade,
  token_id    uuid references public.mcp_tokens (id) on delete set null,
  action      text not null
              check (action in (
                'play', 'play_artist', 'play_album', 'play_playlist',
                'pause', 'resume', 'next', 'previous',
                'like', 'unlike', 'queue_add', 'queue_next',
                'create_playlist', 'playlist_add', 'search'
              )),
  query       text not null default '',
  status      text not null default 'pending'
              check (status in ('pending', 'consumed', 'expired', 'cancelled')),
  device_id   text,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  expires_at  timestamptz not null default (now() + interval '10 minutes'),
  consumed_at timestamptz,
  constraint mcp_commands_query_len check (char_length(query) <= 300),
  constraint mcp_commands_query_needed
    check (
      action not in (
        'play', 'play_artist', 'play_album', 'play_playlist',
        'queue_add', 'queue_next', 'create_playlist',
        'playlist_add', 'search'
      )
      or char_length(btrim(query)) > 0
    )
);

-- ---------------------------------------------------------------------
-- Índices de sincronização e de fila
-- ---------------------------------------------------------------------
create index listening_history_sync_idx
  on public.listening_history (user_id, updated_at);
create index listening_history_last_played_idx
  on public.listening_history (user_id, last_played_at desc)
  where deleted_at is null;
create index liked_tracks_sync_idx
  on public.liked_tracks (user_id, updated_at);
create index playlists_sync_idx
  on public.playlists (user_id, updated_at);
create index playlist_tracks_sync_idx
  on public.playlist_tracks (user_id, updated_at);
create index playlist_tracks_order_idx
  on public.playlist_tracks (user_id, playlist_id, position)
  where deleted_at is null;
create index following_artists_sync_idx
  on public.following_artists (user_id, updated_at);
create index user_tags_sync_idx
  on public.user_tags (user_id, updated_at);
create index user_tags_tag_idx
  on public.user_tags (user_id, lower(tag))
  where deleted_at is null;
create index posts_sync_idx
  on public.posts (user_id, updated_at);
create index posts_recent_idx
  on public.posts (user_id, created_at desc)
  where deleted_at is null;
create index mcp_tokens_user_idx
  on public.mcp_tokens (user_id, created_at desc);
-- Fila quente: só pendentes, por pessoa e expiração.
create index mcp_commands_pending_idx
  on public.mcp_commands (user_id, expires_at)
  where status = 'pending';

-- ---------------------------------------------------------------------
-- Trigger de updated_at + trava anti-segredo no payload `data`:
-- mesmo que um cliente com bug tente gravar senha/cookie/token/URL de
-- stream dentro do JSON, o banco recusa a linha.
-- ---------------------------------------------------------------------
do $$
declare
  t text;
begin
  foreach t in array array[
    'profiles', 'preferences', 'listening_history', 'liked_tracks',
    'playlists', 'playlist_tracks', 'following_artists', 'user_tags',
    'posts', 'mcp_tokens', 'mcp_commands'
  ]
  loop
    execute format(
      'create trigger %I_touch before insert or update on public.%I
         for each row execute function public.catfy_touch_updated_at()',
      t, t
    );
  end loop;

  foreach t in array array[
    'profiles', 'preferences', 'listening_history', 'liked_tracks',
    'playlists', 'playlist_tracks', 'following_artists', 'user_tags',
    'posts'
  ]
  loop
    execute format(
      'alter table public.%I add constraint %I_no_secrets check (
         not (data ?| array[
           ''password'', ''senha'', ''cookie'', ''cookies'',
           ''access_token'', ''refresh_token'', ''token'',
           ''audio_url'', ''stream_url'', ''download_url''
         ])
         and octet_length(data::text) <= 65536
       )',
      t, t
    );
  end loop;
end;
$$;

-- ---------------------------------------------------------------------
-- RLS: cada pessoa só enxerga e mexe nas próprias linhas.
-- ---------------------------------------------------------------------
do $$
declare
  t text;
begin
  foreach t in array array[
    'profiles', 'preferences', 'listening_history', 'liked_tracks',
    'playlists', 'playlist_tracks', 'following_artists', 'user_tags',
    'posts', 'mcp_tokens', 'mcp_commands'
  ]
  loop
    execute format('alter table public.%I enable row level security', t);
    execute format('alter table public.%I force row level security', t);
    execute format(
      'create policy %I_select_own on public.%I
         for select to authenticated
         using (auth.uid() = user_id)',
      t, t
    );
    execute format(
      'create policy %I_update_own on public.%I
         for update to authenticated
         using (auth.uid() = user_id)
         with check (auth.uid() = user_id)',
      t, t
    );
    execute format(
      'create policy %I_delete_own on public.%I
         for delete to authenticated
         using (auth.uid() = user_id)',
      t, t
    );
  end loop;

  -- INSERT direto pelo cliente em tudo, EXCETO mcp_commands: comando só
  -- nasce pela Edge Function MCP (service_role, que ignora RLS) depois
  -- de validar o token. Assim, nem um cliente comprometido forja
  -- comando "de assistente" na própria fila sem passar pela função.
  foreach t in array array[
    'profiles', 'preferences', 'listening_history', 'liked_tracks',
    'playlists', 'playlist_tracks', 'following_artists', 'user_tags',
    'posts', 'mcp_tokens'
  ]
  loop
    execute format(
      'create policy %I_insert_own on public.%I
         for insert to authenticated
         with check (auth.uid() = user_id)',
      t, t
    );
  end loop;
end;
$$;

-- Privilégios de tabela (a RLS continua valendo por cima disto).
revoke all on
  public.profiles, public.preferences, public.listening_history,
  public.liked_tracks, public.playlists, public.playlist_tracks,
  public.following_artists, public.user_tags, public.posts,
  public.mcp_tokens, public.mcp_commands
from anon;
grant select, insert, update, delete on
  public.profiles, public.preferences, public.listening_history,
  public.liked_tracks, public.playlists, public.playlist_tracks,
  public.following_artists, public.user_tags, public.posts,
  public.mcp_tokens
to authenticated;
-- Sem insert em mcp_commands para o cliente (ver acima).
grant select, update, delete on public.mcp_commands to authenticated;
-- service_role (chave secreta da Edge Function) ignora RLS, mas NÃO
-- ignora GRANT. Projetos novos do Supabase não concedem mais acesso
-- automático às tabelas públicas; sem esta linha, validar o token em
-- mcp_tokens e inserir em mcp_commands falha no PostgREST (42501).
grant select, insert, update, delete on
  public.profiles, public.preferences, public.listening_history,
  public.liked_tracks, public.playlists, public.playlist_tracks,
  public.following_artists, public.user_tags, public.posts,
  public.mcp_tokens, public.mcp_commands
to service_role;

-- ---------------------------------------------------------------------
-- Perfil + preferências nascem com a conta (trigger no Auth).
-- security definer com search_path fixo; só insere as duas linhas da
-- própria pessoa recém-criada, nada além disso.
-- ---------------------------------------------------------------------
create or replace function public.catfy_handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.profiles (user_id, display_name)
  values (
    new.id,
    left(coalesce(new.raw_user_meta_data ->> 'display_name', ''), 80)
  )
  on conflict (user_id) do nothing;
  insert into public.preferences (user_id)
  values (new.id)
  on conflict (user_id) do nothing;
  return new;
end;
$$;

create trigger catfy_on_auth_user_created
  after insert on auth.users
  for each row execute function public.catfy_handle_new_user();

-- ---------------------------------------------------------------------
-- Limpeza da fila: marca expirados e apaga comandos velhos já
-- resolvidos. Pensada para um agendamento futuro (pg_cron) ou chamada
-- manual no painel; nenhum cliente pode executá-la.
-- ---------------------------------------------------------------------
create or replace function public.catfy_purge_mcp_commands()
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  update public.mcp_commands
     set status = 'expired'
   where status = 'pending' and expires_at <= now();
  delete from public.mcp_commands
   where status in ('consumed', 'expired', 'cancelled')
     and created_at < now() - interval '30 days';
end;
$$;

revoke all on function public.catfy_purge_mcp_commands() from public;
revoke all on function public.catfy_handle_new_user() from public;
revoke all on function public.catfy_touch_updated_at() from public;

comment on table public.mcp_tokens is
  'Tokens MCP do Catfy: só o SHA-256, nunca o token puro. Revogar = revoked_at.';
comment on table public.mcp_commands is
  'Fila de comandos de assistentes (MCP) com expiração curta; o aplicativo consome e marca consumed.';
comment on table public.posts is
  'Posts futuros da rede social do Catfy; RLS só-do-dono até o lançamento social.';

-- ---------------------------------------------------------------------
-- Administração do Catfy (base segura; painel vem depois)
-- ---------------------------------------------------------------------
-- Quem é admin vive só nesta tabela, sem policy de cliente: ninguém se
-- promove pelo aplicativo. O primeiro dono é inserido uma única vez
-- pelo SQL Editor do painel Supabase (service_role), depois de criar a
-- própria conta — nenhum e-mail/ID fica gravado nesta migration.
create table public.admin_users (
  user_id    uuid primary key references auth.users (id) on delete cascade,
  role       text not null default 'admin'
             check (role in ('owner', 'admin')),
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- Presença para online/offline no painel futuro: só último sinal,
-- versão e plataforma. Sem localização, sem IP, sem conteúdo.
create table public.user_presence (
  user_id      uuid primary key references auth.users (id) on delete cascade,
  last_seen_at timestamptz not null default now(),
  app_version  text not null default '' check (char_length(app_version) <= 40),
  platform     text not null default '' check (char_length(platform) <= 40),
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now()
);
create index user_presence_last_seen_idx
  on public.user_presence (last_seen_at desc);

-- Restrição/bloqueio: reason é a mensagem mostrada à pessoa na tela de
-- informação; internal_note nunca é devolvida ao usuário comum.
-- ends_at nulo = indeterminado; remover = removed_at (histórico fica).
create table public.user_restrictions (
  id            uuid primary key default gen_random_uuid(),
  user_id       uuid not null references auth.users (id) on delete cascade,
  kind          text not null check (kind in ('restricted', 'blocked')),
  reason        text not null default '' check (char_length(reason) <= 500),
  internal_note text not null default ''
                check (char_length(internal_note) <= 1000),
  starts_at     timestamptz not null default now(),
  ends_at       timestamptz,
  created_by    uuid references auth.users (id) on delete set null,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now(),
  removed_at    timestamptz,
  removed_by    uuid references auth.users (id) on delete set null,
  constraint user_restrictions_period
    check (ends_at is null or ends_at > starts_at)
);
create index user_restrictions_active_idx
  on public.user_restrictions (user_id, starts_at desc)
  where removed_at is null;

-- Auditoria de toda ação administrativa. details nunca guarda senha,
-- token ou segredo — só o quê/quem/quando.
create table public.admin_audit_log (
  id             uuid primary key default gen_random_uuid(),
  admin_id       uuid references auth.users (id) on delete set null,
  target_user_id uuid references auth.users (id) on delete set null,
  action         text not null check (char_length(action) <= 80),
  details        jsonb not null default '{}'::jsonb
                 check (jsonb_typeof(details) = 'object'),
  created_at     timestamptz not null default now()
);
create index admin_audit_target_idx
  on public.admin_audit_log (target_user_id, created_at desc);
create index admin_audit_admin_idx
  on public.admin_audit_log (admin_id, created_at desc);

-- Pedidos de troca de e-mail/senha feitos pela pessoa e executados
-- depois por Edge Function administrativa (Auth Admin API com
-- service_role só no servidor). Senha NUNCA entra nesta tabela, em
-- log ou em auditoria: ela só existe de forma transitória no pedido
-- HTTPS à função, quando o painel existir.
create table public.admin_account_actions (
  id             uuid primary key default gen_random_uuid(),
  target_user_id uuid not null references auth.users (id) on delete cascade,
  action         text not null
                 check (action in (
                   'change_email', 'change_password', 'reset_password'
                 )),
  new_email      text check (
                   new_email is null or char_length(new_email) <= 254
                 ),
  status         text not null default 'pending'
                 check (status in ('pending', 'done', 'failed', 'cancelled')),
  requested_by   uuid references auth.users (id) on delete set null,
  created_at     timestamptz not null default now(),
  updated_at     timestamptz not null default now(),
  completed_at   timestamptz,
  constraint admin_account_actions_email_needed
    check (action <> 'change_email' or new_email is not null)
);
create index admin_account_actions_pending_idx
  on public.admin_account_actions (status, created_at)
  where status = 'pending';

alter table public.admin_users enable row level security;
alter table public.admin_users force row level security;
alter table public.user_presence enable row level security;
alter table public.user_presence force row level security;
alter table public.user_restrictions enable row level security;
alter table public.user_restrictions force row level security;
alter table public.admin_audit_log enable row level security;
alter table public.admin_audit_log force row level security;
alter table public.admin_account_actions enable row level security;
alter table public.admin_account_actions force row level security;

-- Cliente comum: só a própria presença e a leitura da própria
-- restrição (para a tela de informação). Admin, auditoria e ações de
-- conta não têm policy nem grant de cliente: só RPC que confere admin
-- e service_role no servidor.
create policy user_presence_select_own on public.user_presence
  for select to authenticated using (auth.uid() = user_id);
create policy user_presence_insert_own on public.user_presence
  for insert to authenticated with check (auth.uid() = user_id);
create policy user_presence_update_own on public.user_presence
  for update to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy user_restrictions_select_own on public.user_restrictions
  for select to authenticated using (auth.uid() = user_id);

revoke all on
  public.admin_users, public.user_presence, public.user_restrictions,
  public.admin_audit_log, public.admin_account_actions
from anon;
revoke all on
  public.admin_users, public.admin_audit_log, public.admin_account_actions
from authenticated;
grant select, insert, update on public.user_presence to authenticated;
grant select on public.user_restrictions to authenticated;
-- Backend administrativo futuro usa a chave secreta/service_role.
grant select, insert, update, delete on
  public.admin_users, public.user_presence, public.user_restrictions,
  public.admin_audit_log, public.admin_account_actions
to service_role;

create or replace function public.catfy_is_admin(
  p_user_id uuid default auth.uid()
)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select p_user_id is not null and exists (
    select 1 from public.admin_users where user_id = p_user_id
  );
$$;

create or replace function public.catfy_my_restriction()
returns table (
  id uuid, kind text, reason text,
  starts_at timestamptz, ends_at timestamptz
)
language sql
stable
security definer
set search_path = public
as $$
  select r.id, r.kind, r.reason, r.starts_at, r.ends_at
  from public.user_restrictions r
  where r.user_id = auth.uid()
    and r.removed_at is null
    and r.starts_at <= now()
    and (r.ends_at is null or r.ends_at > now())
  order by r.starts_at desc
  limit 1;
$$;

-- Sinal de presença do aplicativo + restrição vigente numa chamada só.
create or replace function public.catfy_heartbeat(
  p_app_version text default '',
  p_platform text default ''
)
returns table (
  id uuid, kind text, reason text,
  starts_at timestamptz, ends_at timestamptz
)
language plpgsql
security definer
set search_path = public
as $$
begin
  if auth.uid() is null then
    raise exception 'not_authenticated';
  end if;
  insert into public.user_presence (user_id, last_seen_at, app_version, platform)
  values (
    auth.uid(), now(),
    left(coalesce(p_app_version, ''), 40),
    left(coalesce(p_platform, ''), 40)
  )
  on conflict (user_id) do update
    set last_seen_at = now(),
        app_version = excluded.app_version,
        platform = excluded.platform,
        updated_at = now();
  return query select * from public.catfy_my_restriction();
end;
$$;

-- Lista do painel futuro: contas criadas, online/offline (sinal nos
-- últimos 2 minutos) e restrição vigente. Só admin; e-mail só aqui,
-- nunca em tabela pública nem para usuário comum.
create or replace function public.catfy_admin_list_users(
  p_limit integer default 50,
  p_offset integer default 0,
  p_search text default ''
)
returns table (
  user_id uuid, email text, display_name text,
  created_at timestamptz, last_sign_in_at timestamptz,
  email_confirmed boolean, last_seen_at timestamptz, online boolean,
  restriction_kind text, restriction_ends_at timestamptz
)
language plpgsql
stable
security definer
set search_path = public, auth
as $$
begin
  if not public.catfy_is_admin() then
    raise exception 'admin_required';
  end if;
  return query
  select
    u.id,
    u.email::text,
    coalesce(p.display_name, ''),
    u.created_at,
    u.last_sign_in_at,
    u.email_confirmed_at is not null,
    pr.last_seen_at,
    coalesce(pr.last_seen_at > now() - interval '2 minutes', false),
    r.kind,
    r.ends_at
  from auth.users u
  left join public.profiles p on p.user_id = u.id
  left join public.user_presence pr on pr.user_id = u.id
  left join lateral (
    select kind, ends_at
    from public.user_restrictions
    where user_id = u.id and removed_at is null
      and starts_at <= now()
      and (ends_at is null or ends_at > now())
    order by starts_at desc
    limit 1
  ) r on true
  where coalesce(p_search, '') = ''
     or u.email ilike '%' || p_search || '%'
     or coalesce(p.display_name, '') ilike '%' || p_search || '%'
  order by u.created_at desc
  limit least(greatest(coalesce(p_limit, 50), 1), 200)
  offset greatest(coalesce(p_offset, 0), 0);
end;
$$;

create or replace function public.catfy_admin_set_restriction(
  p_target_user_id uuid,
  p_kind text,
  p_reason text default '',
  p_internal_note text default '',
  p_ends_at timestamptz default null
)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  v_id uuid;
  v_actor_role text;
begin
  select role into v_actor_role
  from public.admin_users where user_id = auth.uid();
  if v_actor_role is null then
    raise exception 'admin_required';
  end if;
  if p_target_user_id = auth.uid() then
    raise exception 'cannot_restrict_self';
  end if;
  if p_kind not in ('restricted', 'blocked') then
    raise exception 'invalid_kind';
  end if;
  if exists (
    select 1 from public.admin_users where user_id = p_target_user_id
  ) and v_actor_role <> 'owner' then
    raise exception 'owner_required_for_admin_target';
  end if;
  insert into public.user_restrictions (
    user_id, kind, reason, internal_note, ends_at, created_by
  ) values (
    p_target_user_id, p_kind,
    left(coalesce(p_reason, ''), 500),
    left(coalesce(p_internal_note, ''), 1000),
    p_ends_at, auth.uid()
  )
  returning id into v_id;
  insert into public.admin_audit_log (
    admin_id, target_user_id, action, details
  ) values (
    auth.uid(), p_target_user_id, 'set_restriction',
    jsonb_build_object(
      'restriction_id', v_id, 'kind', p_kind, 'ends_at', p_ends_at
    )
  );
  return v_id;
end;
$$;

create or replace function public.catfy_admin_clear_restriction(
  p_restriction_id uuid
)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_target uuid;
begin
  if not public.catfy_is_admin() then
    raise exception 'admin_required';
  end if;
  update public.user_restrictions
     set removed_at = now(), removed_by = auth.uid(), updated_at = now()
   where id = p_restriction_id and removed_at is null
  returning user_id into v_target;
  if v_target is null then
    return false;
  end if;
  insert into public.admin_audit_log (
    admin_id, target_user_id, action, details
  ) values (
    auth.uid(), v_target, 'clear_restriction',
    jsonb_build_object('restriction_id', p_restriction_id)
  );
  return true;
end;
$$;

-- Registra pedido de troca de e-mail/senha a pedido da pessoa. A
-- execução é da Edge Function administrativa futura (Auth Admin API);
-- senha nunca passa por esta função nem fica gravada.
create or replace function public.catfy_admin_queue_account_action(
  p_target_user_id uuid,
  p_action text,
  p_new_email text default null
)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  v_id uuid;
begin
  if not public.catfy_is_admin() then
    raise exception 'admin_required';
  end if;
  if p_action not in ('change_email', 'change_password', 'reset_password') then
    raise exception 'invalid_action';
  end if;
  if p_action = 'change_email'
     and coalesce(btrim(p_new_email), '') = '' then
    raise exception 'new_email_required';
  end if;
  insert into public.admin_account_actions (
    target_user_id, action, new_email, requested_by
  ) values (
    p_target_user_id, p_action,
    case when p_action = 'change_email' then btrim(p_new_email) end,
    auth.uid()
  )
  returning id into v_id;
  insert into public.admin_audit_log (
    admin_id, target_user_id, action, details
  ) values (
    auth.uid(), p_target_user_id, 'queue_account_action',
    jsonb_build_object('action_id', v_id, 'action', p_action)
  );
  return v_id;
end;
$$;

revoke all on function public.catfy_is_admin(uuid) from public;
revoke all on function public.catfy_my_restriction() from public;
revoke all on function public.catfy_heartbeat(text, text) from public;
revoke all on function public.catfy_admin_list_users(integer, integer, text)
  from public;
revoke all on function public.catfy_admin_set_restriction(
  uuid, text, text, text, timestamptz
) from public;
revoke all on function public.catfy_admin_clear_restriction(uuid)
  from public;
revoke all on function public.catfy_admin_queue_account_action(
  uuid, text, text
) from public;
grant execute on function public.catfy_is_admin(uuid) to authenticated;
grant execute on function public.catfy_my_restriction() to authenticated;
grant execute on function public.catfy_heartbeat(text, text)
  to authenticated;
grant execute on function public.catfy_admin_list_users(
  integer, integer, text
) to authenticated;
grant execute on function public.catfy_admin_set_restriction(
  uuid, text, text, text, timestamptz
) to authenticated;
grant execute on function public.catfy_admin_clear_restriction(uuid)
  to authenticated;
grant execute on function public.catfy_admin_queue_account_action(
  uuid, text, text
) to authenticated;

comment on table public.admin_users is
  'Administradores do Catfy. Sem acesso de cliente; primeiro dono inserido pelo SQL Editor.';
comment on table public.user_restrictions is
  'Restrição/bloqueio com prazo ou indeterminado; reason é a mensagem à pessoa, internal_note é privada.';
comment on table public.admin_account_actions is
  'Pedidos administrativos de e-mail/senha. Senha nunca é gravada aqui.';

-- ---------------------------------------------------------------------
-- Configuração de versão/atualização (card de nova versão)
-- ---------------------------------------------------------------------
-- Linha única pública de leitura: o aplicativo consulta ao abrir.
-- latest = versão nova; min = abaixo dela o uso bloqueia;
-- mandatory = nova versão obrigatória mesmo acima da mínima;
-- download_url = link configurável do APK; release_notes = novidades
-- mostradas no card. Só service_role/SQL Editor escreve: cliente
-- nenhum altera a própria regra de atualização.
create table public.app_config (
  id                  integer primary key check (id = 1),
  latest_version_code integer not null default 0
                      check (latest_version_code >= 0),
  latest_version_name text not null default ''
                      check (char_length(latest_version_name) <= 40),
  min_version_code    integer not null default 0
                      check (min_version_code >= 0),
  mandatory           boolean not null default false,
  download_url        text not null default ''
                      check (
                        download_url = ''
                        or download_url like 'https://%'
                      ),
  release_notes       text not null default ''
                      check (char_length(release_notes) <= 4000),
  created_at          timestamptz not null default now(),
  updated_at          timestamptz not null default now(),
  constraint app_config_min_not_above_latest
    check (
      latest_version_code = 0
      or min_version_code <= latest_version_code
    )
);
insert into public.app_config (id) values (1)
on conflict (id) do nothing;

alter table public.app_config enable row level security;
alter table public.app_config force row level security;
create policy app_config_select_public on public.app_config
  for select to anon, authenticated using (true);
revoke all on public.app_config from anon, authenticated;
grant select on public.app_config to anon, authenticated;
grant select, insert, update, delete on public.app_config to service_role;

comment on table public.app_config is
  'Versão nova/mínima, obrigatoriedade, link de download e novidades do card de atualização. Leitura pública, escrita só administrativa.';

