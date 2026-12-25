-- =====================================================================
-- Catfy — Top Hypers da semana
-- =====================================================================
-- Cada usuário pode hypar o mesmo artista 1 vez por semana
-- (semana de segunda a domingo, America/Sao_Paulo). A contagem do
-- card da Home soma TODOS os usuários do servidor na semana atual.
-- Tabela fechada: acesso só pelas RPCs autenticadas abaixo; a
-- leitura devolve só artista/contagem, nunca quem hypou.
-- Idempotente e aditiva.
-- =====================================================================

create table if not exists public.artist_weekly_hypes (
  user_id     uuid not null references auth.users (id) on delete cascade,
  artist_id   text not null
              check (char_length(btrim(artist_id)) between 1 and 160),
  artist_name text not null
              check (char_length(btrim(artist_name)) between 1 and 120),
  image_url   text
              check (image_url is null or image_url like 'https://%'),
  week_start  date not null,
  created_at  timestamptz not null default now(),
  primary key (user_id, artist_id, week_start)
);
create index if not exists artist_weekly_hypes_week_idx
  on public.artist_weekly_hypes (week_start, artist_id);
alter table public.artist_weekly_hypes enable row level security;
alter table public.artist_weekly_hypes force row level security;
revoke all on public.artist_weekly_hypes from anon, authenticated;
grant select, insert, update, delete
  on public.artist_weekly_hypes to service_role;

comment on table public.artist_weekly_hypes is
  'Hype semanal por artista: 1 por usuario/artista/semana (America/Sao_Paulo). Acesso so via RPC autenticada.';

-- Semana atual (segunda-feira) no fuso do Brasil.
create or replace function public.catfy_current_week_start()
returns date
language sql
stable
set search_path = public
as $$
  select date_trunc(
    'week', now() at time zone 'America/Sao_Paulo'
  )::date;
$$;
revoke all on function public.catfy_current_week_start()
  from public, anon;
grant execute on function public.catfy_current_week_start()
  to authenticated;

-- Hypar: conta no máximo 1 vez por usuário/artista/semana.
create or replace function public.catfy_hype_artist_week(
  p_artist_id text,
  p_artist_name text,
  p_image_url text default null
)
returns table (
  counted boolean,
  hype_count bigint,
  week_start date
)
language plpgsql
volatile
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  clean_id text := btrim(coalesce(p_artist_id, ''));
  clean_name text := btrim(coalesce(p_artist_name, ''));
  clean_image text := nullif(btrim(coalesce(p_image_url, '')), '');
  current_week date := public.catfy_current_week_start();
  inserted int := 0;
begin
  if uid is null then
    raise exception 'not_authenticated' using errcode = '42501';
  end if;
  if char_length(clean_id) not between 1 and 160
     or char_length(clean_name) not between 1 and 120
     or clean_name ~* '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
  then
    raise exception 'invalid_artist' using errcode = '22023';
  end if;
  if clean_image is not null
     and (clean_image not like 'https://%'
          or char_length(clean_image) > 1000)
  then
    clean_image := null;
  end if;

  insert into public.artist_weekly_hypes (
    user_id, artist_id, artist_name, image_url, week_start
  ) values (
    uid, clean_id, clean_name, clean_image, current_week
  )
  on conflict (user_id, artist_id, week_start) do nothing;
  get diagnostics inserted = row_count;

  return query
    select
      inserted > 0,
      count(*)::bigint,
      current_week
    from public.artist_weekly_hypes h
    where h.artist_id = clean_id
      and h.week_start = current_week;
end;
$$;
revoke all on function public.catfy_hype_artist_week(text, text, text)
  from public, anon;
grant execute on function public.catfy_hype_artist_week(text, text, text)
  to authenticated;

-- Top 5 da semana, contando todos os usuários.
create or replace function public.catfy_top_hypers_week(
  p_limit int default 5
)
returns table (
  rank int,
  artist_id text,
  artist_name text,
  image_url text,
  hype_count bigint,
  hyped_by_me boolean,
  week_start date
)
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  current_week date := public.catfy_current_week_start();
  safe_limit int := least(greatest(coalesce(p_limit, 5), 1), 5);
begin
  if uid is null then
    raise exception 'not_authenticated' using errcode = '42501';
  end if;
  return query
    with latest as (
      select distinct on (h.artist_id)
        h.artist_id, h.artist_name, h.image_url
      from public.artist_weekly_hypes h
      where h.week_start = current_week
      order by h.artist_id, h.created_at desc
    ),
    counts as (
      select
        h.artist_id,
        count(*)::bigint as total,
        bool_or(h.user_id = uid) as mine
      from public.artist_weekly_hypes h
      where h.week_start = current_week
      group by h.artist_id
    ),
    ranked as (
      select
        row_number() over (
          order by c.total desc, l.artist_name asc
        )::int as pos,
        l.artist_id, l.artist_name, l.image_url,
        c.total, c.mine
      from counts c
      join latest l on l.artist_id = c.artist_id
    )
    select
      r.pos, r.artist_id, r.artist_name, r.image_url,
      r.total, r.mine, current_week
    from ranked r
    order by r.pos
    limit safe_limit;
end;
$$;
revoke all on function public.catfy_top_hypers_week(int)
  from public, anon;
grant execute on function public.catfy_top_hypers_week(int)
  to authenticated;
