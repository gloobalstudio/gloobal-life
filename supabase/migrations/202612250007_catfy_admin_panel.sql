-- =====================================================================
-- Catfy — backend do sistema de gerenciamento (painel administrativo)
-- =====================================================================
-- Idempotente e aditiva: só cria/substitui funções novas de leitura e
-- escrita administrativa. Não altera tabelas, policies nem RPCs
-- existentes (catfy_is_admin, catfy_my_restriction, catfy_heartbeat,
-- catfy_admin_list_users etc. continuam como estão).
--
-- Todas as funções daqui são SÓ do service_role (a Edge Function
-- catfy-admin, que confere login + admin_users antes de chamar).
-- anon/authenticated não executam nenhuma: RLS continua fechado para
-- cliente comum e nenhum dado administrativo vaza pelo aplicativo.
--
-- Bootstrap do dono: catfy_admin_actor promove/garante role='owner'
-- quando o e-mail CONFIRMADO conferido pela função (via Auth API) é o
-- do dono — mesmo padrão do Gloobal Admin. Qualquer outro sem registro
-- em admin_users recebe role nulo e a função responde 403 sem dados.
-- =====================================================================

-- Tag especial de perfil, concedida só pelo gerenciamento (diferente
-- das tags que a pessoa escolhe no aplicativo): uma por usuário, ao
-- lado do nome no perfil. Usuário comum não cria/edita/remove a
-- própria — escrita só service_role (Edge Function catfy-admin) e
-- leitura pelo aplicativo via RPC que nunca expõe granted_by.
create table if not exists public.user_profile_tags (
  user_id    uuid primary key references auth.users (id) on delete cascade,
  label      text not null check (char_length(btrim(label)) between 1 and 32),
  icon       text not null default 'star'
             check (icon in ('cat', 'code', 'crown', 'shield', 'music',
                             'heart', 'bolt', 'gem', 'flame', 'moon',
                             'trophy', 'mic', 'star', 'paw')),
  style      text not null default 'azul'
             check (style in ('azul', 'roxo', 'dourado', 'verde',
                              'rosa', 'vermelho', 'grafite')),
  animation  text not null default 'brilho'
             check (animation in ('brilho', 'gradiente', 'pulso',
                                  'cintila', 'nenhuma')),
  granted_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.user_profile_tags enable row level security;
alter table public.user_profile_tags force row level security;
revoke all on public.user_profile_tags from anon, authenticated;
grant select, insert, update, delete
  on public.user_profile_tags to service_role;

-- Leitura da tag pelo aplicativo (própria ou de outro perfil):
-- só os campos de exibição, nunca granted_by.
create or replace function public.catfy_profile_tag(
  p_user_id uuid default auth.uid()
)
returns table (
  label text, icon text, style text, animation text,
  updated_at timestamptz
)
language sql
stable
security definer
set search_path = public
as $$
  select t.label, t.icon, t.style, t.animation, t.updated_at
  from public.user_profile_tags t
  where t.user_id = p_user_id and auth.uid() is not null;
$$;
revoke all on function public.catfy_profile_tag(uuid) from public, anon;
grant execute on function public.catfy_profile_tag(uuid) to authenticated;

-- Resumo de um usuário no formato do contrato do painel.
create or replace function public.catfy_admin_user_summary(p_user_id uuid)
returns jsonb
language sql
stable
security definer
set search_path = public, auth
as $$
  select jsonb_build_object(
    'user_id', u.id,
    'email', u.email,
    'display_name', coalesce(p.display_name, ''),
    'username', p.username,
    'avatar_url', p.avatar_url,
    'created_at', u.created_at,
    'last_sign_in_at', u.last_sign_in_at,
    'email_confirmed', u.email_confirmed_at is not null,
    'last_seen_at', pr.last_seen_at,
    'online', coalesce(pr.last_seen_at > now() - interval '2 minutes', false),
    'app_version', coalesce(pr.app_version, ''),
    'platform', coalesce(pr.platform, ''),
    'role', au.role,
    'profile_tag', (
      select jsonb_build_object(
        'label', t.label, 'icon', t.icon, 'style', t.style,
        'animation', t.animation, 'granted_at', t.created_at
      )
      from public.user_profile_tags t
      where t.user_id = u.id
    ),
    'restriction', (
      select jsonb_build_object(
        'id', r.id, 'kind', r.kind, 'reason', r.reason,
        'internal_note', r.internal_note,
        'starts_at', r.starts_at, 'ends_at', r.ends_at
      )
      from public.user_restrictions r
      where r.user_id = u.id and r.removed_at is null
        and r.starts_at <= now()
        and (r.ends_at is null or r.ends_at > now())
      order by r.starts_at desc
      limit 1
    )
  )
  from auth.users u
  left join public.profiles p on p.user_id = u.id
  left join public.user_presence pr on pr.user_id = u.id
  left join public.admin_users au on au.user_id = u.id
  where u.id = p_user_id;
$$;

-- Quem está chamando: papel atual, com bootstrap do dono.
-- p_email/p_email_confirmed vêm da Auth API conferida pela função,
-- nunca do corpo do pedido do cliente.
create or replace function public.catfy_admin_actor(
  p_user_id uuid,
  p_email text,
  p_email_confirmed boolean
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_role text;
begin
  if p_user_id is null then
    return jsonb_build_object('role', null);
  end if;
  if coalesce(p_email_confirmed, false)
     and lower(coalesce(p_email, '')) = 'israel.gloobal@gmail.com' then
    -- Tag "Dev Catfy" só no nascimento da linha owner: se ele depois
    -- alterar/remover, logins seguintes não recriam.
    if not exists (
      select 1 from public.admin_users where user_id = p_user_id
    ) then
      insert into public.user_profile_tags (
        user_id, label, icon, style, animation, granted_by
      ) values (
        p_user_id, 'Dev Catfy', 'code', 'azul', 'brilho', p_user_id
      )
      on conflict (user_id) do nothing;
    end if;
    insert into public.admin_users (user_id, role)
    values (p_user_id, 'owner')
    on conflict (user_id) do update
      set role = 'owner', updated_at = now();
  end if;
  select role into v_role
  from public.admin_users where user_id = p_user_id;
  return jsonb_build_object('role', v_role);
end;
$$;

-- Alvo de uma ação: e-mail atual + papel (para as proteções).
create or replace function public.catfy_admin_target_info(p_user_id uuid)
returns jsonb
language sql
stable
security definer
set search_path = public, auth
as $$
  select jsonb_build_object('email', u.email, 'role', au.role)
  from auth.users u
  left join public.admin_users au on au.user_id = u.id
  where u.id = p_user_id;
$$;

create or replace function public.catfy_admin_email_taken(
  p_email text,
  p_exclude_user_id uuid
)
returns boolean
language sql
stable
security definer
set search_path = public, auth
as $$
  select exists (
    select 1 from auth.users
    where lower(email) = lower(btrim(p_email))
      and id is distinct from p_exclude_user_id
  );
$$;

-- Dashboard: métricas reais, série de 30 dias (com zeros, fuso de
-- São Paulo), usuários recentes e app_config vigente.
create or replace function public.catfy_admin_dashboard()
returns jsonb
language sql
stable
security definer
set search_path = public, auth
as $$
  with hoje as (
    select (now() at time zone 'America/Sao_Paulo')::date as dia
  ),
  restritos as (
    select distinct on (r.user_id) r.user_id, r.kind
    from public.user_restrictions r
    where r.removed_at is null and r.starts_at <= now()
      and (r.ends_at is null or r.ends_at > now())
    order by r.user_id, r.starts_at desc
  )
  select jsonb_build_object(
    'metrics', jsonb_build_object(
      'total_users', (select count(*) from auth.users),
      'online', (select count(*) from public.user_presence
                 where last_seen_at > now() - interval '2 minutes'),
      'offline', (select count(*) from auth.users)
                 - (select count(*) from public.user_presence
                    where last_seen_at > now() - interval '2 minutes'),
      'new_today', (select count(*) from auth.users, hoje
                    where (created_at at time zone 'America/Sao_Paulo')::date = hoje.dia),
      'new_7d', (select count(*) from auth.users
                 where created_at >= now() - interval '7 days'),
      'new_30d', (select count(*) from auth.users
                  where created_at >= now() - interval '30 days'),
      'restricted', (select count(*) from restritos where kind = 'restricted'),
      'blocked', (select count(*) from restritos where kind = 'blocked'),
      'pending_actions', (select count(*) from public.admin_account_actions
                          where status = 'pending'),
      'total_history', (select count(*) from public.listening_history
                        where deleted_at is null),
      'total_playlists', (select count(*) from public.playlists
                          where deleted_at is null),
      'total_liked', (select count(*) from public.liked_tracks
                      where deleted_at is null)
    ),
    'series', coalesce((
      select jsonb_agg(
        jsonb_build_object(
          'date', to_char(d.dia, 'YYYY-MM-DD'),
          'created', coalesce(c.n, 0)
        ) order by d.dia
      )
      from (
        select generate_series(
          (select dia from hoje) - 29, (select dia from hoje),
          interval '1 day'
        )::date as dia
      ) d
      left join (
        select (created_at at time zone 'America/Sao_Paulo')::date as dia,
               count(*) as n
        from auth.users
        group by 1
      ) c on c.dia = d.dia
    ), '[]'::jsonb),
    'recent_users', coalesce((
      select jsonb_agg(s.resumo order by s.created_at desc)
      from (
        select u.created_at,
               public.catfy_admin_user_summary(u.id) as resumo
        from auth.users u
        order by u.created_at desc
        limit 8
      ) s
    ), '[]'::jsonb),
    'app_config', (
      select jsonb_build_object(
        'latest_version_code', latest_version_code,
        'latest_version_name', latest_version_name,
        'min_version_code', min_version_code,
        'mandatory', mandatory,
        'download_url', download_url,
        'release_notes', release_notes
      )
      from public.app_config where id = 1
    )
  );
$$;

-- Lista paginada com busca e filtro, total real junto.
create or replace function public.catfy_admin_users(
  p_search text default '',
  p_filter text default 'all',
  p_limit integer default 50,
  p_offset integer default 0
)
returns jsonb
language plpgsql
stable
security definer
set search_path = public, auth
as $$
declare
  v_search text := lower(btrim(coalesce(p_search, '')));
  v_filter text := coalesce(p_filter, 'all');
  v_limit integer := least(greatest(coalesce(p_limit, 50), 1), 200);
  v_offset integer := greatest(coalesce(p_offset, 0), 0);
  v_total bigint;
  v_users jsonb;
begin
  with base as (
    select u.id, u.created_at,
           coalesce(pr.last_seen_at > now() - interval '2 minutes', false)
             as online,
           au.role,
           r.kind as restriction_kind
    from auth.users u
    left join public.profiles p on p.user_id = u.id
    left join public.user_presence pr on pr.user_id = u.id
    left join public.admin_users au on au.user_id = u.id
    left join lateral (
      select kind from public.user_restrictions
      where user_id = u.id and removed_at is null
        and starts_at <= now() and (ends_at is null or ends_at > now())
      order by starts_at desc limit 1
    ) r on true
    where (v_search = ''
           or lower(u.email) like '%' || v_search || '%'
           or lower(coalesce(p.display_name, '')) like '%' || v_search || '%'
           or lower(coalesce(p.username, '')) like '%' || v_search || '%')
      and case v_filter
            when 'online' then
              coalesce(pr.last_seen_at > now() - interval '2 minutes', false)
            when 'offline' then
              not coalesce(pr.last_seen_at > now() - interval '2 minutes', false)
            when 'restricted' then r.kind = 'restricted'
            when 'blocked' then r.kind = 'blocked'
            when 'admins' then au.role is not null
            when 'new_7d' then u.created_at >= now() - interval '7 days'
            else true
          end
  )
  select count(*) into v_total from base;

  select coalesce(jsonb_agg(s.resumo order by s.created_at desc), '[]'::jsonb)
  into v_users
  from (
    select b.created_at,
           public.catfy_admin_user_summary(b.id) as resumo
    from (
      select u.id, u.created_at
      from auth.users u
      left join public.profiles p on p.user_id = u.id
      left join public.user_presence pr on pr.user_id = u.id
      left join public.admin_users au on au.user_id = u.id
      left join lateral (
        select kind from public.user_restrictions
        where user_id = u.id and removed_at is null
          and starts_at <= now() and (ends_at is null or ends_at > now())
        order by starts_at desc limit 1
      ) r on true
      where (v_search = ''
             or lower(u.email) like '%' || v_search || '%'
             or lower(coalesce(p.display_name, '')) like '%' || v_search || '%'
             or lower(coalesce(p.username, '')) like '%' || v_search || '%')
        and case v_filter
              when 'online' then
                coalesce(pr.last_seen_at > now() - interval '2 minutes', false)
              when 'offline' then
                not coalesce(pr.last_seen_at > now() - interval '2 minutes', false)
              when 'restricted' then r.kind = 'restricted'
              when 'blocked' then r.kind = 'blocked'
              when 'admins' then au.role is not null
              when 'new_7d' then u.created_at >= now() - interval '7 days'
              else true
            end
      order by u.created_at desc
      limit v_limit offset v_offset
    ) b
  ) s;

  return jsonb_build_object('total', v_total, 'users', v_users);
end;
$$;

-- Detalhe: resumo + contagens reais + histórico de restrições +
-- auditoria recente do alvo. Nulo se o usuário não existe.
create or replace function public.catfy_admin_user_detail(p_user_id uuid)
returns jsonb
language sql
stable
security definer
set search_path = public, auth
as $$
  select public.catfy_admin_user_summary(u.id) || jsonb_build_object(
    'counts', jsonb_build_object(
      'history', (select count(*) from public.listening_history
                  where user_id = u.id and deleted_at is null),
      'liked', (select count(*) from public.liked_tracks
                where user_id = u.id and deleted_at is null),
      'playlists', (select count(*) from public.playlists
                    where user_id = u.id and deleted_at is null),
      'following_artists', (select count(*) from public.following_artists
                            where user_id = u.id and deleted_at is null),
      'posts', (select count(*) from public.posts
                where user_id = u.id and deleted_at is null),
      'assistants', (select count(*) from public.mcp_tokens
                     where user_id = u.id and revoked_at is null
                       and (expires_at is null or expires_at > now()))
    ),
    'restrictions', coalesce((
      select jsonb_agg(jsonb_build_object(
        'id', r.id, 'kind', r.kind, 'reason', r.reason,
        'internal_note', r.internal_note,
        'starts_at', r.starts_at, 'ends_at', r.ends_at,
        'removed_at', r.removed_at,
        'created_by_email', cb.email
      ) order by r.created_at desc)
      from public.user_restrictions r
      left join auth.users cb on cb.id = r.created_by
      where r.user_id = u.id
    ), '[]'::jsonb),
    'audit', coalesce((
      select jsonb_agg(jsonb_build_object(
        'id', a.id, 'created_at', a.created_at,
        'admin_email', adm.email, 'target_email', u.email,
        'action', a.action, 'details', a.details
      ) order by a.created_at desc)
      from (
        select * from public.admin_audit_log
        where target_user_id = u.id
        order by created_at desc
        limit 50
      ) a
      left join auth.users adm on adm.id = a.admin_id
    ), '[]'::jsonb)
  )
  from auth.users u
  where u.id = p_user_id;
$$;

-- Auditoria paginada com busca (ação, e-mails).
create or replace function public.catfy_admin_audit_list(
  p_search text default '',
  p_limit integer default 50,
  p_offset integer default 0
)
returns jsonb
language plpgsql
stable
security definer
set search_path = public, auth
as $$
declare
  v_search text := lower(btrim(coalesce(p_search, '')));
  v_limit integer := least(greatest(coalesce(p_limit, 50), 1), 200);
  v_offset integer := greatest(coalesce(p_offset, 0), 0);
  v_total bigint;
  v_items jsonb;
begin
  select count(*) into v_total
  from public.admin_audit_log a
  left join auth.users adm on adm.id = a.admin_id
  left join auth.users tgt on tgt.id = a.target_user_id
  where v_search = ''
     or lower(a.action) like '%' || v_search || '%'
     or lower(coalesce(adm.email, '')) like '%' || v_search || '%'
     or lower(coalesce(tgt.email, '')) like '%' || v_search || '%'
     or lower(coalesce(a.details ->> 'target_email', ''))
          like '%' || v_search || '%';

  select coalesce(jsonb_agg(item order by created_at desc), '[]'::jsonb)
  into v_items
  from (
    select a.created_at, jsonb_build_object(
      'id', a.id, 'created_at', a.created_at,
      'admin_email', adm.email,
      'target_email', coalesce(tgt.email, a.details ->> 'target_email'),
      'action', a.action, 'details', a.details
    ) as item
    from public.admin_audit_log a
    left join auth.users adm on adm.id = a.admin_id
    left join auth.users tgt on tgt.id = a.target_user_id
    where v_search = ''
       or lower(a.action) like '%' || v_search || '%'
       or lower(coalesce(adm.email, '')) like '%' || v_search || '%'
       or lower(coalesce(tgt.email, '')) like '%' || v_search || '%'
       or lower(coalesce(a.details ->> 'target_email', ''))
            like '%' || v_search || '%'
    order by a.created_at desc
    limit v_limit offset v_offset
  ) s;

  return jsonb_build_object('total', v_total, 'items', v_items);
end;
$$;

-- Grava auditoria. details nunca deve trazer senha/token/link —
-- quem monta é a função, só com o quê/quem/quando.
create or replace function public.catfy_admin_audit_write(
  p_actor uuid,
  p_target uuid,
  p_action text,
  p_details jsonb default '{}'::jsonb
)
returns uuid
language sql
security definer
set search_path = public
as $$
  insert into public.admin_audit_log (admin_id, target_user_id, action, details)
  values (p_actor, p_target, left(p_action, 80),
          coalesce(p_details, '{}'::jsonb))
  returning id;
$$;

-- Restringir/bloquear substituindo a vigente (removed_at na anterior,
-- sem empilhar). Proteções de dono/self/admin são da função; aqui fica
-- a escrita atômica + auditoria.
create or replace function public.catfy_admin_set_restriction_svc(
  p_actor uuid,
  p_target uuid,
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
begin
  update public.user_restrictions
     set removed_at = now(), removed_by = p_actor, updated_at = now()
   where user_id = p_target and removed_at is null;
  insert into public.user_restrictions (
    user_id, kind, reason, internal_note, ends_at, created_by
  ) values (
    p_target, p_kind,
    left(coalesce(p_reason, ''), 500),
    left(coalesce(p_internal_note, ''), 1000),
    p_ends_at, p_actor
  )
  returning id into v_id;
  perform public.catfy_admin_audit_write(
    p_actor, p_target, 'set_restriction',
    jsonb_build_object(
      'restriction_id', v_id, 'kind', p_kind, 'ends_at', p_ends_at
    )
  );
  return v_id;
end;
$$;

create or replace function public.catfy_admin_clear_restriction_svc(
  p_actor uuid,
  p_target uuid
)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_n integer;
begin
  update public.user_restrictions
     set removed_at = now(), removed_by = p_actor, updated_at = now()
   where user_id = p_target and removed_at is null
     and starts_at <= now()
     and (ends_at is null or ends_at > now());
  get diagnostics v_n = row_count;
  if v_n > 0 then
    perform public.catfy_admin_audit_write(
      p_actor, p_target, 'clear_restriction', '{}'::jsonb
    );
  end if;
  return v_n > 0;
end;
$$;

-- Desloga de todas as sessões: apaga refresh tokens e sessões do Auth.
-- Limite honesto: um access token já emitido pode valer até expirar
-- (a renovação é que morre na hora).
create or replace function public.catfy_admin_revoke_sessions(p_user_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, auth
as $$
declare
  v_sessions integer;
  v_tokens integer;
begin
  delete from auth.refresh_tokens where user_id = p_user_id::text;
  get diagnostics v_tokens = row_count;
  delete from auth.sessions where user_id = p_user_id;
  get diagnostics v_sessions = row_count;
  return jsonb_build_object(
    'sessions_revoked', v_sessions,
    'refresh_tokens_revoked', v_tokens
  );
end;
$$;

-- Cargo: só owner chama (a função confere; aqui reforça), nunca mexe
-- em owner nem no próprio cargo. p_role nulo remove o admin.
create or replace function public.catfy_admin_set_role(
  p_actor uuid,
  p_target uuid,
  p_role text
)
returns text
language plpgsql
security definer
set search_path = public
as $$
declare
  v_actor_role text;
  v_target_role text;
begin
  select role into v_actor_role
  from public.admin_users where user_id = p_actor;
  if v_actor_role is distinct from 'owner' then
    raise exception 'owner_required';
  end if;
  if p_actor = p_target then
    raise exception 'cannot_change_own_role';
  end if;
  select role into v_target_role
  from public.admin_users where user_id = p_target;
  if v_target_role = 'owner' then
    raise exception 'owner_protected';
  end if;
  if p_role is null then
    delete from public.admin_users where user_id = p_target;
  elsif p_role = 'admin' then
    insert into public.admin_users (user_id, role, created_by)
    values (p_target, 'admin', p_actor)
    on conflict (user_id) do update
      set role = 'admin', updated_at = now();
  else
    raise exception 'invalid_role';
  end if;
  perform public.catfy_admin_audit_write(
    p_actor, p_target, 'set_role',
    jsonb_build_object('role', p_role)
  );
  return p_role;
end;
$$;

-- app_config (linha única): valida e devolve o estado gravado.
create or replace function public.catfy_admin_update_app_config(
  p_actor uuid,
  p_latest_version_code integer,
  p_latest_version_name text,
  p_min_version_code integer,
  p_mandatory boolean,
  p_download_url text,
  p_release_notes text
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_row public.app_config%rowtype;
begin
  insert into public.app_config (id) values (1)
  on conflict (id) do nothing;
  update public.app_config
     set latest_version_code = p_latest_version_code,
         latest_version_name = left(coalesce(p_latest_version_name, ''), 40),
         min_version_code = p_min_version_code,
         mandatory = coalesce(p_mandatory, false),
         download_url = coalesce(p_download_url, ''),
         release_notes = left(coalesce(p_release_notes, ''), 4000),
         updated_at = now()
   where id = 1
  returning * into v_row;
  perform public.catfy_admin_audit_write(
    p_actor, null, 'update_app_config',
    jsonb_build_object(
      'latest_version_code', v_row.latest_version_code,
      'latest_version_name', v_row.latest_version_name,
      'min_version_code', v_row.min_version_code,
      'mandatory', v_row.mandatory
    )
  );
  return jsonb_build_object(
    'latest_version_code', v_row.latest_version_code,
    'latest_version_name', v_row.latest_version_name,
    'min_version_code', v_row.min_version_code,
    'mandatory', v_row.mandatory,
    'download_url', v_row.download_url,
    'release_notes', v_row.release_notes
  );
end;
$$;

-- Resíduo depois de apagar: contagens que devem ser zero.
create or replace function public.catfy_admin_residue(p_user_id uuid)
returns jsonb
language sql
stable
security definer
set search_path = public, auth
as $$
  select jsonb_build_object(
    'auth_user', (select count(*) from auth.users where id = p_user_id),
    'profiles', (select count(*) from public.profiles
                 where user_id = p_user_id),
    'admin_users', (select count(*) from public.admin_users
                    where user_id = p_user_id),
    'restrictions', (select count(*) from public.user_restrictions
                     where user_id = p_user_id),
    'mcp_tokens', (select count(*) from public.mcp_tokens
                   where user_id = p_user_id),
    'profile_tags', (select count(*) from public.user_profile_tags
                     where user_id = p_user_id)
  );
$$;

-- Conceder/editar a tag especial (upsert) + auditoria.
create or replace function public.catfy_admin_set_profile_tag(
  p_actor uuid,
  p_target uuid,
  p_label text,
  p_icon text,
  p_style text,
  p_animation text
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_tag public.user_profile_tags%rowtype;
begin
  insert into public.user_profile_tags (
    user_id, label, icon, style, animation, granted_by
  ) values (
    p_target, btrim(p_label), p_icon, p_style, p_animation, p_actor
  )
  on conflict (user_id) do update
    set label = excluded.label,
        icon = excluded.icon,
        style = excluded.style,
        animation = excluded.animation,
        granted_by = excluded.granted_by,
        updated_at = now()
  returning * into v_tag;
  perform public.catfy_admin_audit_write(
    p_actor, p_target, 'set_profile_tag',
    jsonb_build_object(
      'label', v_tag.label, 'icon', v_tag.icon,
      'style', v_tag.style, 'animation', v_tag.animation
    )
  );
  return jsonb_build_object(
    'label', v_tag.label, 'icon', v_tag.icon, 'style', v_tag.style,
    'animation', v_tag.animation, 'granted_at', v_tag.created_at
  );
end;
$$;

create or replace function public.catfy_admin_clear_profile_tag(
  p_actor uuid,
  p_target uuid
)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_n integer;
begin
  delete from public.user_profile_tags where user_id = p_target;
  get diagnostics v_n = row_count;
  if v_n > 0 then
    perform public.catfy_admin_audit_write(
      p_actor, p_target, 'clear_profile_tag', '{}'::jsonb
    );
  end if;
  return v_n > 0;
end;
$$;

-- Só service_role executa. Nada para anon/authenticated/public.
revoke all on function public.catfy_admin_user_summary(uuid)
  from public, anon, authenticated;
revoke all on function public.catfy_admin_actor(uuid, text, boolean)
  from public, anon, authenticated;
revoke all on function public.catfy_admin_target_info(uuid)
  from public, anon, authenticated;
revoke all on function public.catfy_admin_email_taken(text, uuid)
  from public, anon, authenticated;
revoke all on function public.catfy_admin_dashboard()
  from public, anon, authenticated;
revoke all on function public.catfy_admin_users(text, text, integer, integer)
  from public, anon, authenticated;
revoke all on function public.catfy_admin_user_detail(uuid)
  from public, anon, authenticated;
revoke all on function public.catfy_admin_audit_list(text, integer, integer)
  from public, anon, authenticated;
revoke all on function public.catfy_admin_audit_write(uuid, uuid, text, jsonb)
  from public, anon, authenticated;
revoke all on function public.catfy_admin_set_restriction_svc(
  uuid, uuid, text, text, text, timestamptz
) from public, anon, authenticated;
revoke all on function public.catfy_admin_clear_restriction_svc(uuid, uuid)
  from public, anon, authenticated;
revoke all on function public.catfy_admin_revoke_sessions(uuid)
  from public, anon, authenticated;
revoke all on function public.catfy_admin_set_role(uuid, uuid, text)
  from public, anon, authenticated;
revoke all on function public.catfy_admin_update_app_config(
  uuid, integer, text, integer, boolean, text, text
) from public, anon, authenticated;
revoke all on function public.catfy_admin_residue(uuid)
  from public, anon, authenticated;

grant execute on function public.catfy_admin_user_summary(uuid)
  to service_role;
grant execute on function public.catfy_admin_actor(uuid, text, boolean)
  to service_role;
grant execute on function public.catfy_admin_target_info(uuid)
  to service_role;
grant execute on function public.catfy_admin_email_taken(text, uuid)
  to service_role;
grant execute on function public.catfy_admin_dashboard()
  to service_role;
grant execute on function public.catfy_admin_users(text, text, integer, integer)
  to service_role;
grant execute on function public.catfy_admin_user_detail(uuid)
  to service_role;
grant execute on function public.catfy_admin_audit_list(text, integer, integer)
  to service_role;
grant execute on function public.catfy_admin_audit_write(uuid, uuid, text, jsonb)
  to service_role;
grant execute on function public.catfy_admin_set_restriction_svc(
  uuid, uuid, text, text, text, timestamptz
) to service_role;
grant execute on function public.catfy_admin_clear_restriction_svc(uuid, uuid)
  to service_role;
grant execute on function public.catfy_admin_revoke_sessions(uuid)
  to service_role;
grant execute on function public.catfy_admin_set_role(uuid, uuid, text)
  to service_role;
grant execute on function public.catfy_admin_update_app_config(
  uuid, integer, text, integer, boolean, text, text
) to service_role;
grant execute on function public.catfy_admin_residue(uuid)
  to service_role;
revoke all on function public.catfy_admin_set_profile_tag(
  uuid, uuid, text, text, text, text
) from public, anon, authenticated;
revoke all on function public.catfy_admin_clear_profile_tag(uuid, uuid)
  from public, anon, authenticated;
grant execute on function public.catfy_admin_set_profile_tag(
  uuid, uuid, text, text, text, text
) to service_role;
grant execute on function public.catfy_admin_clear_profile_tag(uuid, uuid)
  to service_role;
