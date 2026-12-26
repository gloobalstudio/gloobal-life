-- =====================================================================
-- Catfy — correção do Top Hypers da semana (0.4.9)
-- =====================================================================
-- Causa ao vivo (2026-12-26): catfy_hype_artist_week respondia
-- 400 / 42702 "column reference week_start is ambiguous". A coluna
-- de saída week_start da função colidia com a lista de colunas do
-- ON CONFLICT (user_id, artist_id, week_start), então nenhum hype
-- era gravado e o card ficava vazio mesmo com artistas hypados.
-- Correção: inferir o conflito pela constraint da chave primária,
-- sem nomear colunas. Idempotente; só substitui a função.
-- =====================================================================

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
#variable_conflict use_column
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
  on conflict on constraint artist_weekly_hypes_pkey do nothing;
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

notify pgrst, 'reload schema';
