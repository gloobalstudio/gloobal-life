-- =====================================================================
-- Catfy — conta recuperável em outro aparelho (sync completo)
-- =====================================================================
-- Aplicar uma vez no SQL Editor do projeto Supabase separado do
-- Catfy, DEPOIS de 202612240001/202612250001. Idempotente: rodar de
-- novo não apaga dado nenhum.
--
-- O que muda:
--   1. `profiles.data` e `preferences.data` ganham teto maior: o
--      perfil carrega a foto comprimida (data URL JPEG pequeno, em
--      `data.avatar_data_url`) e as preferências carregam ajustes
--      completos + fila atual. A trava anti-segredo continua igual.
--   2. Foto do perfil só entra como data URL JPEG pequeno e válido
--      (ou ausente); `avatar_url` continua só URL pública https.
--   3. Conta nova (e-mail/senha ou Google) nasce com o nome real dos
--      metadados (display_name/full_name/name) — nunca prefixo do
--      e-mail. Perfis antigos sem nome ou com prefixo são corrigidos
--      a partir dos metadados, quando eles têm nome de verdade.
--   4. Capa de playlist (`cover_url`) com teto de tamanho são.
--
-- Nada aqui guarda senha, token, cookie ou URL de stream. RLS e
-- grants existentes não mudam.
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1+2. Tetos do payload + formato da foto comprimida
-- ---------------------------------------------------------------------
alter table public.profiles
  drop constraint if exists profiles_no_secrets;
alter table public.profiles
  add constraint profiles_no_secrets check (
    not (data ?| array[
      'password', 'senha', 'cookie', 'cookies',
      'access_token', 'refresh_token', 'token',
      'audio_url', 'stream_url', 'download_url'
    ])
    and octet_length(data::text) <= 131072
  );

alter table public.preferences
  drop constraint if exists preferences_no_secrets;
alter table public.preferences
  add constraint preferences_no_secrets check (
    not (data ?| array[
      'password', 'senha', 'cookie', 'cookies',
      'access_token', 'refresh_token', 'token',
      'audio_url', 'stream_url', 'download_url'
    ])
    and octet_length(data::text) <= 262144
  );

-- Foto sincronizada: só data URL JPEG pequeno (o cliente comprime
-- para <= 36 KB antes de subir; 52 mil caracteres é o teto do campo).
alter table public.profiles
  drop constraint if exists profiles_avatar_data_url_format;
alter table public.profiles
  add constraint profiles_avatar_data_url_format check (
    data ->> 'avatar_data_url' is null
    or (
      data ->> 'avatar_data_url' like 'data:image/jpeg;base64,%'
      and char_length(data ->> 'avatar_data_url') between 100 and 52000
    )
  );

-- Coluna avatar_url é só URL pública https (data URL não mora nela).
alter table public.profiles
  drop constraint if exists profiles_avatar_url_https;
alter table public.profiles
  add constraint profiles_avatar_url_https check (
    avatar_url is null
    or (avatar_url like 'https://%' and char_length(avatar_url) <= 2048)
  );

alter table public.playlists
  drop constraint if exists playlists_cover_url_len;
alter table public.playlists
  add constraint playlists_cover_url_len check (
    cover_url is null or char_length(cover_url) <= 2048
  );

-- ---------------------------------------------------------------------
-- 3. Nome real no nascimento da conta (Google manda full_name/name)
-- ---------------------------------------------------------------------
create or replace function public.catfy_handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_name text;
begin
  v_name := left(btrim(coalesce(
    nullif(new.raw_user_meta_data ->> 'display_name', ''),
    nullif(new.raw_user_meta_data ->> 'full_name', ''),
    nullif(new.raw_user_meta_data ->> 'name', ''),
    ''
  )), 80);
  -- Prefixo exato do e-mail (minúsculas, como o cliente antigo
  -- gravava) não é nome; "Israel" para israel@… é nome de verdade.
  if v_name = split_part(lower(coalesce(new.email, '')), '@', 1) then
    v_name := '';
  end if;
  insert into public.profiles (user_id, display_name)
  values (new.id, v_name)
  on conflict (user_id) do nothing;
  insert into public.preferences (user_id)
  values (new.id)
  on conflict (user_id) do nothing;
  return new;
end;
$$;

revoke all on function public.catfy_handle_new_user() from public;

-- Correção dos perfis já existentes: sem nome ou com prefixo do
-- e-mail, e metadados com nome de verdade -> nome do servidor manda.
-- Nome real já gravado nunca é tocado.
update public.profiles p
set display_name = left(btrim(coalesce(
      nullif(u.raw_user_meta_data ->> 'display_name', ''),
      nullif(u.raw_user_meta_data ->> 'full_name', ''),
      nullif(u.raw_user_meta_data ->> 'name', ''),
      ''
    )), 80),
    updated_at = now()
from auth.users u
where u.id = p.user_id
  and p.deleted_at is null
  and (
    btrim(p.display_name) = ''
    or btrim(p.display_name) =
       split_part(lower(coalesce(u.email, '')), '@', 1)
  )
  and btrim(coalesce(
      nullif(u.raw_user_meta_data ->> 'display_name', ''),
      nullif(u.raw_user_meta_data ->> 'full_name', ''),
      nullif(u.raw_user_meta_data ->> 'name', ''),
      ''
    )) <> ''
  and btrim(coalesce(
      nullif(u.raw_user_meta_data ->> 'display_name', ''),
      nullif(u.raw_user_meta_data ->> 'full_name', ''),
      nullif(u.raw_user_meta_data ->> 'name', ''),
      ''
    )) <> split_part(lower(coalesce(u.email, '')), '@', 1);

-- Conferência opcional depois de aplicar:
-- select conname from pg_constraint
-- where conname in (
--   'profiles_no_secrets', 'preferences_no_secrets',
--   'profiles_avatar_data_url_format', 'profiles_avatar_url_https',
--   'playlists_cover_url_len'
-- );
