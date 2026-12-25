-- Catfy 0.4.0 — Ouvir juntos: ajustes, bloqueados, sugestões e
-- volume do anfitrião. PREPARADA, ainda não publicada: aplicar no
-- SQL Editor do projeto Supabase do Catfy DEPOIS da 202612250004.
-- Sem ela, o aplicativo mostra erro claro nas ações novas e as
-- salas da 004 continuam como estavam.
--
-- Código da sala: salas novas nascem com 8 caracteres (oito caixas
-- na tela); códigos de 6 das salas já criadas continuam valendo —
-- a constraint aceita os dois tamanhos e nada é reescrito.
-- Acesso só por RPC security definer, como na 004. Nenhum nome de
-- servidor de terceiros: as salas vivem no servidor da conta Catfy.

-- 1) Código 6 (antigo) ou 8 (novo) ---------------------------------
alter table public.together_rooms
  drop constraint if exists together_rooms_code_check;
alter table public.together_rooms
  add constraint together_rooms_code_check
  check (code ~ '^[A-Z2-9]{6}$' or code ~ '^[A-Z2-9]{8}$');

-- 2) Ajustes da sala ------------------------------------------------
alter table public.together_rooms
  add column if not exists auto_approve_suggestions
    boolean not null default false,
  add column if not exists sync_host_volume
    boolean not null default true,
  add column if not exists host_volume real
    check (host_volume is null or (host_volume >= 0 and host_volume <= 1));

-- 3) Ajustes por conta (valem para as próximas salas) ---------------
create table if not exists public.together_user_settings (
  user_id uuid primary key references auth.users (id) on delete cascade,
  enabled boolean not null default true,
  auto_approve_joins boolean not null default false,
  auto_approve_suggestions boolean not null default false,
  sync_host_volume boolean not null default true,
  guest_can_add boolean not null default true,
  guest_can_control boolean not null default false,
  updated_at timestamptz not null default now()
);

-- 4) Bloqueados: quem a pessoa impede de entrar nas salas dela -----
create table if not exists public.together_blocks (
  owner_id uuid not null references auth.users (id) on delete cascade,
  blocked_user_id uuid not null references auth.users (id)
    on delete cascade,
  display_name text not null default '',
  created_at timestamptz not null default now(),
  primary key (owner_id, blocked_user_id),
  check (owner_id <> blocked_user_id)
);

-- 5) Sugestões de música dos convidados ----------------------------
create table if not exists public.together_suggestions (
  id uuid primary key default gen_random_uuid(),
  room_id uuid not null references public.together_rooms (id)
    on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  display_name text not null default '',
  track jsonb not null,
  status text not null default 'pending'
    check (status in ('pending', 'approved', 'rejected')),
  created_at timestamptz not null default now(),
  decided_at timestamptz
);
create index if not exists together_suggestions_room_idx
  on public.together_suggestions (room_id, status, created_at);

alter table public.together_user_settings enable row level security;
alter table public.together_user_settings force row level security;
alter table public.together_blocks enable row level security;
alter table public.together_blocks force row level security;
alter table public.together_suggestions enable row level security;
alter table public.together_suggestions force row level security;
revoke all on public.together_user_settings from anon, authenticated;
revoke all on public.together_blocks from anon, authenticated;
revoke all on public.together_suggestions from anon, authenticated;
grant all on public.together_user_settings to service_role;
grant all on public.together_blocks to service_role;
grant all on public.together_suggestions to service_role;

-- 6) JSON da sala com os campos novos -------------------------------
create or replace function public.together_room_json(p_room uuid)
returns jsonb language sql stable security definer
set search_path = public as $$
  select jsonb_build_object(
    'id', r.id, 'code', r.code, 'host_id', r.host_id,
    'guest_can_add', r.guest_can_add,
    'guest_can_control', r.guest_can_control,
    'require_approval', r.require_approval,
    'auto_approve_suggestions', r.auto_approve_suggestions,
    'sync_host_volume', r.sync_host_volume,
    'host_volume', r.host_volume,
    'version', r.version, 'state', r.state,
    'expires_at', r.expires_at,
    'members', coalesce((
      select jsonb_agg(jsonb_build_object(
        'user_id', m.user_id, 'display_name', m.display_name,
        'role', m.role, 'status', m.status,
        'last_seen_at', m.last_seen_at
      ) order by m.joined_at)
      from public.together_members m where m.room_id = r.id
    ), '[]'::jsonb),
    'suggestions', coalesce((
      select jsonb_agg(jsonb_build_object(
        'id', s.id, 'user_id', s.user_id,
        'display_name', s.display_name, 'track', s.track,
        'status', s.status
      ) order by s.created_at)
      from public.together_suggestions s
      where s.room_id = r.id and s.status = 'pending'
    ), '[]'::jsonb)
  )
  from public.together_rooms r where r.id = p_room;
$$;

-- 7) Ajustes + bloqueados da conta ----------------------------------
create or replace function public.together_settings_json(p_user uuid)
returns jsonb language sql stable security definer
set search_path = public as $$
  select jsonb_build_object(
    'settings', coalesce((
      select jsonb_build_object(
        'enabled', s.enabled,
        'auto_approve_joins', s.auto_approve_joins,
        'auto_approve_suggestions', s.auto_approve_suggestions,
        'sync_host_volume', s.sync_host_volume,
        'guest_can_add', s.guest_can_add,
        'guest_can_control', s.guest_can_control
      ) from public.together_user_settings s
      where s.user_id = p_user
    ), jsonb_build_object(
      'enabled', true, 'auto_approve_joins', false,
      'auto_approve_suggestions', false, 'sync_host_volume', true,
      'guest_can_add', true, 'guest_can_control', false
    )),
    'blocked', coalesce((
      select jsonb_agg(jsonb_build_object(
        'user_id', b.blocked_user_id,
        'display_name', b.display_name
      ) order by b.created_at)
      from public.together_blocks b where b.owner_id = p_user
    ), '[]'::jsonb)
  );
$$;

create or replace function public.together_get_settings()
returns jsonb language plpgsql stable security definer
set search_path = public as $$
begin
  if auth.uid() is null then
    raise exception 'entre na conta Catfy' using errcode = '42501';
  end if;
  return public.together_settings_json(auth.uid());
end $$;

create or replace function public.together_set_settings(
  p_enabled boolean, p_auto_approve_joins boolean,
  p_auto_approve_suggestions boolean, p_sync_host_volume boolean,
  p_guest_can_add boolean, p_guest_can_control boolean
) returns jsonb language plpgsql security definer
set search_path = public as $$
begin
  if auth.uid() is null then
    raise exception 'entre na conta Catfy' using errcode = '42501';
  end if;
  insert into public.together_user_settings (
    user_id, enabled, auto_approve_joins, auto_approve_suggestions,
    sync_host_volume, guest_can_add, guest_can_control, updated_at
  ) values (
    auth.uid(), p_enabled, p_auto_approve_joins,
    p_auto_approve_suggestions, p_sync_host_volume,
    p_guest_can_add, p_guest_can_control, now()
  )
  on conflict (user_id) do update set
    enabled = excluded.enabled,
    auto_approve_joins = excluded.auto_approve_joins,
    auto_approve_suggestions = excluded.auto_approve_suggestions,
    sync_host_volume = excluded.sync_host_volume,
    guest_can_add = excluded.guest_can_add,
    guest_can_control = excluded.guest_can_control,
    updated_at = now();
  return public.together_settings_json(auth.uid());
end $$;

-- 8) Criar sala: código de 8, ajustes da conta semeiam a sala -------
create or replace function public.together_create(
  p_display_name text, p_state jsonb default '{}'::jsonb
) returns jsonb language plpgsql security definer
set search_path = public as $$
declare
  v_code text; v_room uuid; tries int := 0;
  s public.together_user_settings;
begin
  if auth.uid() is null then
    raise exception 'entre na conta Catfy' using errcode = '42501';
  end if;
  select * into s from public.together_user_settings
   where user_id = auth.uid();
  if found and not s.enabled then
    raise exception 'Ouvir juntos desligado nos ajustes'
      using errcode = '42501';
  end if;
  loop
    tries := tries + 1;
    select string_agg(substr('ABCDEFGHJKMNPQRSTUVWXYZ23456789',
      1 + floor(random() * 31)::int, 1), '')
      into v_code from generate_series(1, 8);
    begin
      insert into public.together_rooms (
        code, host_id, state, guest_can_add, guest_can_control,
        require_approval, auto_approve_suggestions, sync_host_volume
      ) values (
        v_code, auth.uid(), coalesce(p_state, '{}'::jsonb),
        coalesce(s.guest_can_add, true),
        coalesce(s.guest_can_control, false),
        not coalesce(s.auto_approve_joins, false),
        coalesce(s.auto_approve_suggestions, false),
        coalesce(s.sync_host_volume, true)
      ) returning id into v_room;
      exit;
    exception when unique_violation then
      if tries > 20 then raise; end if;
    end;
  end loop;
  insert into public.together_members
    (room_id, user_id, display_name, role, status)
  values (v_room, auth.uid(), left(coalesce(p_display_name, ''), 80),
    'host', 'approved');
  return public.together_room_json(v_room);
end $$;

-- 9) Entrar: bloqueado pelo anfitrião não entra ---------------------
create or replace function public.together_join(
  p_code text, p_display_name text
) returns jsonb language plpgsql security definer
set search_path = public as $$
declare r public.together_rooms; v_status text;
begin
  if auth.uid() is null then
    raise exception 'entre na conta Catfy' using errcode = '42501';
  end if;
  select * into r from public.together_rooms
   where code = upper(trim(p_code)) and closed_at is null
     and expires_at > now();
  if not found then
    raise exception 'código não encontrado ou sala encerrada'
      using errcode = 'P0002';
  end if;
  if r.host_id <> auth.uid() and exists (
    select 1 from public.together_blocks
     where owner_id = r.host_id and blocked_user_id = auth.uid()
  ) then
    raise exception 'você está bloqueado nas salas de quem hospeda'
      using errcode = '42501';
  end if;
  v_status := case when r.host_id = auth.uid()
      or not r.require_approval then 'approved' else 'pending' end;
  insert into public.together_members
    (room_id, user_id, display_name, role, status)
  values (r.id, auth.uid(), left(coalesce(p_display_name, ''), 80),
    case when r.host_id = auth.uid() then 'host' else 'guest' end,
    v_status)
  on conflict (room_id, user_id) do update
    set display_name = excluded.display_name,
        last_seen_at = now(),
        status = case
          when public.together_members.status = 'removed'
            then v_status
          else public.together_members.status end;
  return public.together_room_json(r.id);
end $$;

-- 10) Ajustes completos da sala ativa -------------------------------
create or replace function public.together_set_room_settings(
  p_room uuid, p_can_add boolean, p_can_control boolean,
  p_require_approval boolean, p_auto_approve_suggestions boolean,
  p_sync_host_volume boolean
) returns jsonb language plpgsql security definer
set search_path = public as $$
begin
  update public.together_rooms
     set guest_can_add = p_can_add,
         guest_can_control = p_can_control,
         require_approval = p_require_approval,
         auto_approve_suggestions = p_auto_approve_suggestions,
         sync_host_volume = p_sync_host_volume,
         version = version + 1, updated_at = now()
   where id = p_room and host_id = auth.uid();
  if not found then
    raise exception 'só quem hospeda muda os ajustes da sala'
      using errcode = '42501';
  end if;
  return public.together_room_json(p_room);
end $$;

-- 11) Bloquear / desbloquear ----------------------------------------
-- Bloquear a partir da sala também tira a pessoa dela. Desbloquear
-- não devolve ninguém à sala: ela entra de novo com o código.
create or replace function public.together_set_blocked(
  p_room uuid, p_user uuid, p_blocked boolean
) returns jsonb language plpgsql security definer
set search_path = public as $$
declare v_name text;
begin
  if auth.uid() is null or p_user = auth.uid() then
    raise exception 'não dá para bloquear você mesmo'
      using errcode = '22023';
  end if;
  if p_blocked then
    select display_name into v_name from public.together_members
     where room_id = p_room and user_id = p_user;
    insert into public.together_blocks
      (owner_id, blocked_user_id, display_name)
    values (auth.uid(), p_user, coalesce(v_name, ''))
    on conflict (owner_id, blocked_user_id) do update
      set display_name = excluded.display_name;
    if p_room is not null and exists (
      select 1 from public.together_rooms
       where id = p_room and host_id = auth.uid()
    ) then
      update public.together_members set status = 'removed'
       where room_id = p_room and user_id = p_user and role = 'guest';
      update public.together_suggestions
         set status = 'rejected', decided_at = now()
       where room_id = p_room and user_id = p_user
         and status = 'pending';
    end if;
  else
    delete from public.together_blocks
     where owner_id = auth.uid() and blocked_user_id = p_user;
  end if;
  return public.together_settings_json(auth.uid());
end $$;

-- 12) Sugestões ------------------------------------------------------
-- Aprovada (automática ou pelo anfitrião) entra no fim da fila do
-- estado da sala; o teto de 100 faixas é o mesmo do aplicativo.
create or replace function public.together_queue_append(
  p_room uuid, p_track jsonb
) returns void language plpgsql security definer
set search_path = public as $$
declare v_queue jsonb;
begin
  select coalesce(state -> 'queue', '[]'::jsonb) into v_queue
    from public.together_rooms where id = p_room for update;
  if jsonb_array_length(v_queue) >= 100 then
    raise exception 'fila da sala cheia' using errcode = '22023';
  end if;
  update public.together_rooms
     set state = jsonb_set(
           coalesce(state, '{}'::jsonb), '{queue}',
           v_queue || jsonb_build_array(p_track)),
         version = version + 1, updated_at = now()
   where id = p_room and closed_at is null;
end $$;

create or replace function public.together_suggest(
  p_room uuid, p_track jsonb
) returns jsonb language plpgsql security definer
set search_path = public as $$
declare
  m public.together_members; r public.together_rooms;
begin
  m := public.together_assert_member(p_room);
  select * into r from public.together_rooms where id = p_room;
  if p_track is null or coalesce(p_track ->> 'id', '') = '' then
    raise exception 'sugestão sem música' using errcode = '22023';
  end if;
  if exists (
    select 1 from public.together_suggestions
     where room_id = p_room and user_id = auth.uid()
       and status = 'pending'
       and track ->> 'id' = p_track ->> 'id'
  ) then
    raise exception 'sugestão já pendente nesta sala'
      using errcode = '23505';
  end if;
  if m.role = 'host' or r.auto_approve_suggestions then
    perform public.together_queue_append(p_room, p_track);
    insert into public.together_suggestions
      (room_id, user_id, display_name, track, status, decided_at)
    values (p_room, auth.uid(), m.display_name, p_track,
      'approved', now());
  else
    insert into public.together_suggestions
      (room_id, user_id, display_name, track)
    values (p_room, auth.uid(), m.display_name, p_track);
  end if;
  return public.together_room_json(p_room);
end $$;

create or replace function public.together_decide_suggestion(
  p_room uuid, p_suggestion uuid, p_approve boolean
) returns jsonb language plpgsql security definer
set search_path = public as $$
declare s public.together_suggestions;
begin
  if not exists (select 1 from public.together_rooms
    where id = p_room and host_id = auth.uid()) then
    raise exception 'só quem hospeda decide sugestões'
      using errcode = '42501';
  end if;
  select * into s from public.together_suggestions
   where id = p_suggestion and room_id = p_room
     and status = 'pending';
  if not found then
    raise exception 'sugestão não está mais pendente'
      using errcode = 'P0002';
  end if;
  if p_approve then
    perform public.together_queue_append(p_room, s.track);
  end if;
  update public.together_suggestions
     set status = case when p_approve then 'approved'
                       else 'rejected' end,
         decided_at = now()
   where id = p_suggestion;
  return public.together_room_json(p_room);
end $$;

-- 13) Volume do anfitrião -------------------------------------------
create or replace function public.together_set_host_volume(
  p_room uuid, p_volume real
) returns jsonb language plpgsql security definer
set search_path = public as $$
begin
  update public.together_rooms
     set host_volume = least(1, greatest(0, p_volume)),
         updated_at = now()
   where id = p_room and host_id = auth.uid() and closed_at is null;
  if not found then
    raise exception 'só quem hospeda publica o volume'
      using errcode = '42501';
  end if;
  return public.together_room_json(p_room);
end $$;

revoke all on function public.together_settings_json(uuid) from public;
revoke all on function public.together_queue_append(uuid, jsonb)
  from public;
grant execute on function public.together_get_settings()
  to authenticated;
grant execute on function public.together_set_settings(
  boolean, boolean, boolean, boolean, boolean, boolean)
  to authenticated;
grant execute on function public.together_set_room_settings(
  uuid, boolean, boolean, boolean, boolean, boolean)
  to authenticated;
grant execute on function public.together_set_blocked(
  uuid, uuid, boolean) to authenticated;
grant execute on function public.together_suggest(uuid, jsonb)
  to authenticated;
grant execute on function public.together_decide_suggestion(
  uuid, uuid, boolean) to authenticated;
grant execute on function public.together_set_host_volume(uuid, real)
  to authenticated;

comment on table public.together_user_settings is
  'Ouvir juntos: ajustes por conta (aprovações, volume, permissões padrão).';
comment on table public.together_blocks is
  'Ouvir juntos: pessoas impedidas de entrar nas salas do dono da lista.';
comment on table public.together_suggestions is
  'Ouvir juntos: sugestões de música dos convidados e a decisão.';
