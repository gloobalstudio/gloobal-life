-- Catfy 0.3.8 — Ouvir juntos (salas sincronizadas).
-- PREPARADA, ainda não publicada: aplicar no SQL Editor do projeto
-- Supabase do Catfy para a função valer no servidor. Sem ela, o
-- aplicativo mostra erro claro e não finge sala criada.
-- Acesso só por RPC security definer: ninguém lista salas alheias;
-- entrar exige o código de 6 caracteres do convite.

create table if not exists public.together_rooms (
  id uuid primary key default gen_random_uuid(),
  code text not null unique check (code ~ '^[A-Z2-9]{6}$'),
  host_id uuid not null references auth.users (id) on delete cascade,
  guest_can_add boolean not null default true,
  guest_can_control boolean not null default false,
  require_approval boolean not null default true,
  version bigint not null default 1,
  state jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '12 hours',
  closed_at timestamptz
);

create table if not exists public.together_members (
  room_id uuid not null references public.together_rooms (id)
    on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  display_name text not null default '',
  role text not null check (role in ('host', 'guest')),
  status text not null default 'pending'
    check (status in ('pending', 'approved', 'removed')),
  joined_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  primary key (room_id, user_id)
);

alter table public.together_rooms enable row level security;
alter table public.together_rooms force row level security;
alter table public.together_members enable row level security;
alter table public.together_members force row level security;
revoke all on public.together_rooms from anon, authenticated;
revoke all on public.together_members from anon, authenticated;
grant all on public.together_rooms to service_role;
grant all on public.together_members to service_role;

create or replace function public.together_room_json(p_room uuid)
returns jsonb language sql stable security definer
set search_path = public as $$
  select jsonb_build_object(
    'id', r.id, 'code', r.code, 'host_id', r.host_id,
    'guest_can_add', r.guest_can_add,
    'guest_can_control', r.guest_can_control,
    'require_approval', r.require_approval,
    'version', r.version, 'state', r.state,
    'expires_at', r.expires_at,
    'members', coalesce((
      select jsonb_agg(jsonb_build_object(
        'user_id', m.user_id, 'display_name', m.display_name,
        'role', m.role, 'status', m.status,
        'last_seen_at', m.last_seen_at
      ) order by m.joined_at)
      from public.together_members m where m.room_id = r.id
    ), '[]'::jsonb)
  )
  from public.together_rooms r where r.id = p_room;
$$;

create or replace function public.together_assert_member(p_room uuid)
returns public.together_members language plpgsql stable
security definer set search_path = public as $$
declare m public.together_members;
begin
  select * into m from public.together_members
   where room_id = p_room and user_id = auth.uid()
     and status = 'approved';
  if not found then
    raise exception 'sem acesso a esta sala' using errcode = '42501';
  end if;
  return m;
end $$;

create or replace function public.together_create(
  p_display_name text, p_state jsonb default '{}'::jsonb
) returns jsonb language plpgsql security definer
set search_path = public as $$
declare
  v_code text; v_room uuid; tries int := 0;
begin
  if auth.uid() is null then
    raise exception 'entre na conta Catfy' using errcode = '42501';
  end if;
  loop
    tries := tries + 1;
    select string_agg(substr('ABCDEFGHJKMNPQRSTUVWXYZ23456789',
      1 + floor(random() * 31)::int, 1), '')
      into v_code from generate_series(1, 6);
    begin
      insert into public.together_rooms (code, host_id, state)
      values (v_code, auth.uid(), coalesce(p_state, '{}'::jsonb))
      returning id into v_room;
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

create or replace function public.together_get(p_room uuid)
returns jsonb language plpgsql security definer
set search_path = public as $$
begin
  perform public.together_assert_member(p_room);
  update public.together_members set last_seen_at = now()
   where room_id = p_room and user_id = auth.uid();
  return public.together_room_json(p_room);
end $$;

create or replace function public.together_update_state(
  p_room uuid, p_state jsonb, p_kind text
) returns jsonb language plpgsql security definer
set search_path = public as $$
declare m public.together_members; r public.together_rooms;
begin
  m := public.together_assert_member(p_room);
  select * into r from public.together_rooms where id = p_room;
  if m.role <> 'host' then
    if p_kind = 'add' and not r.guest_can_add then
      raise exception 'convidados não podem adicionar nesta sala'
        using errcode = '42501';
    end if;
    if p_kind <> 'add' and not r.guest_can_control then
      raise exception 'convidados não podem controlar nesta sala'
        using errcode = '42501';
    end if;
  end if;
  update public.together_rooms
     set state = coalesce(p_state, '{}'::jsonb),
         version = version + 1, updated_at = now()
   where id = p_room and closed_at is null;
  update public.together_members set last_seen_at = now()
   where room_id = p_room and user_id = auth.uid();
  return public.together_room_json(p_room);
end $$;

create or replace function public.together_set_permissions(
  p_room uuid, p_can_add boolean, p_can_control boolean,
  p_require_approval boolean
) returns jsonb language plpgsql security definer
set search_path = public as $$
begin
  update public.together_rooms
     set guest_can_add = p_can_add,
         guest_can_control = p_can_control,
         require_approval = p_require_approval,
         version = version + 1, updated_at = now()
   where id = p_room and host_id = auth.uid();
  if not found then
    raise exception 'só quem hospeda muda as permissões'
      using errcode = '42501';
  end if;
  return public.together_room_json(p_room);
end $$;

create or replace function public.together_set_member(
  p_room uuid, p_user uuid, p_status text
) returns jsonb language plpgsql security definer
set search_path = public as $$
begin
  if p_status not in ('approved', 'removed', 'pending') then
    raise exception 'estado inválido' using errcode = '22023';
  end if;
  if not exists (select 1 from public.together_rooms
    where id = p_room and host_id = auth.uid()) then
    raise exception 'só quem hospeda aprova ou remove'
      using errcode = '42501';
  end if;
  update public.together_members set status = p_status
   where room_id = p_room and user_id = p_user and role = 'guest';
  return public.together_room_json(p_room);
end $$;

create or replace function public.together_leave(p_room uuid)
returns jsonb language plpgsql security definer
set search_path = public as $$
begin
  if exists (select 1 from public.together_rooms
    where id = p_room and host_id = auth.uid()) then
    update public.together_rooms set closed_at = now(),
      version = version + 1 where id = p_room;
  else
    delete from public.together_members
     where room_id = p_room and user_id = auth.uid();
  end if;
  return jsonb_build_object('ok', true);
end $$;

revoke all on function public.together_room_json(uuid) from public;
revoke all on function public.together_assert_member(uuid) from public;
grant execute on function public.together_create(text, jsonb)
  to authenticated;
grant execute on function public.together_join(text, text)
  to authenticated;
grant execute on function public.together_get(uuid) to authenticated;
grant execute on function public.together_update_state(uuid, jsonb, text)
  to authenticated;
grant execute on function public.together_set_permissions(
  uuid, boolean, boolean, boolean) to authenticated;
grant execute on function public.together_set_member(uuid, uuid, text)
  to authenticated;
grant execute on function public.together_leave(uuid) to authenticated;

comment on table public.together_rooms is
  'Ouvir juntos: sala sincronizada por código, estado da fila em JSON (sem áudio/URL de stream).';
