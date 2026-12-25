-- =====================================================================
-- Catfy — códigos curtos de compartilhamento (QRCat)
-- =====================================================================
-- Link curto `catfy://c/<codigo>` (8 caracteres, alfabeto sem
-- 0/O/1/I/L) no lugar do link enorme com título/subtítulo.
--
-- Segurança:
--  - tabela fechada: RLS ligada+forçada e nenhum grant para
--    anon/authenticated; acesso só pelas RPCs security definer;
--  - criar/resolver/revogar exigem sessão autenticada (o app já
--    exige conta; link clicado antes do login resolve depois dele);
--  - a linha guarda só tipo/id/nome de exibição do destino. Perfil:
--    target_id é o id da própria conta (o servidor ignora o que o
--    cliente mandar) e subtítulo é sempre nulo — bio, tags e e-mail
--    nunca entram nem saem daqui;
--  - resolver nunca devolve owner_id/e-mail de quem compartilhou;
--  - código inexistente/revogado/expirado responde vazio, sem
--    distinguir o motivo (sem oráculo de enumeração);
--  - teto de códigos por conta e deduplicação por
--    conta+tipo+destino (compartilhar de novo reaproveita o código).
-- Idempotente e aditiva: não altera tabelas/RPCs existentes.
-- =====================================================================

create table if not exists public.share_codes (
  code          text primary key
                check (code ~ '^[2-9A-HJ-KM-NP-Z]{8}$'),
  owner_id      uuid not null references auth.users (id)
                on delete cascade,
  type          text not null
                check (type in ('musica', 'album', 'playlist',
                                'podcast', 'artista', 'perfil')),
  target_id     text not null
                check (char_length(btrim(target_id)) between 1 and 160),
  title         text not null
                check (char_length(btrim(title)) between 1 and 90),
  subtitle      text
                check (subtitle is null
                       or char_length(btrim(subtitle)) between 1 and 90),
  resolve_count bigint not null default 0,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now(),
  expires_at    timestamptz,
  revoked_at    timestamptz,
  -- Perfil nunca carrega subtítulo (bio/tags ficam fora).
  check (type <> 'perfil' or subtitle is null),
  unique (owner_id, type, target_id)
);
alter table public.share_codes enable row level security;
alter table public.share_codes force row level security;
revoke all on public.share_codes from anon, authenticated;
grant select, insert, update, delete
  on public.share_codes to service_role;

comment on table public.share_codes is
  'QRCat curto: codigo -> destino (tipo/id/nome). Sem e-mail, bio ou tags; acesso so via RPC autenticada.';

-- Código aleatório no alfabeto sem confundíveis. A aleatoriedade
-- vem de gen_random_uuid() (CSPRNG do Postgres); md5 só espalha os
-- bits para mapear no alfabeto de 31 símbolos.
create or replace function public.catfy_new_share_code()
returns text
language plpgsql
volatile
security definer
set search_path = public
as $$
declare
  alphabet constant text := '23456789ABCDEFGHJKMNPQRSTUVWXYZ';
  hex text := md5(gen_random_uuid()::text || gen_random_uuid()::text);
  result text := '';
  i int;
begin
  for i in 0..7 loop
    result := result || substr(
      alphabet,
      1 + (('x' || substr(hex, i * 4 + 1, 4))::bit(16)::int % 31),
      1
    );
  end loop;
  return result;
end;
$$;
revoke all on function public.catfy_new_share_code()
  from public, anon, authenticated;

-- Criar/reaproveitar o código curto do destino.
create or replace function public.catfy_create_share_code(
  p_type text,
  p_target_id text,
  p_title text,
  p_subtitle text default null
)
returns table (code text)
language plpgsql
volatile
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  clean_type text := lower(btrim(coalesce(p_type, '')));
  clean_target text := btrim(coalesce(p_target_id, ''));
  clean_title text := btrim(coalesce(p_title, ''));
  clean_subtitle text := nullif(btrim(coalesce(p_subtitle, '')), '');
  existing text;
  attempt int;
  candidate text;
begin
  if uid is null then
    raise exception 'not_authenticated' using errcode = '42501';
  end if;
  if clean_type not in ('musica', 'album', 'playlist', 'podcast',
                        'artista', 'perfil') then
    raise exception 'invalid_type' using errcode = '22023';
  end if;
  if char_length(clean_title) not between 1 and 90
     or clean_title ~* '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' then
    raise exception 'invalid_title' using errcode = '22023';
  end if;
  if clean_type = 'perfil' then
    -- Perfil: destino é a própria conta; subtítulo nunca entra.
    clean_target := uid::text;
    clean_subtitle := null;
  else
    if char_length(clean_target) not between 1 and 160 then
      raise exception 'invalid_target' using errcode = '22023';
    end if;
    if clean_subtitle is not null
       and (char_length(clean_subtitle) > 90
            or clean_subtitle
               ~* '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}') then
      clean_subtitle := null;
    end if;
  end if;

  -- Mesmo destino da mesma conta: mesmo código (nome atualizado,
  -- revogação desfeita — compartilhar de novo reativa).
  select s.code into existing
    from public.share_codes s
   where s.owner_id = uid and s.type = clean_type
     and s.target_id = clean_target;
  if existing is not null then
    update public.share_codes
       set title = clean_title, subtitle = clean_subtitle,
           revoked_at = null, updated_at = now()
     where share_codes.code = existing;
    return query select existing;
    return;
  end if;

  -- Teto por conta: compartilhar é para pessoas, não para robô.
  if (select count(*) from public.share_codes s
       where s.owner_id = uid) >= 1000 then
    raise exception 'share_code_limit' using errcode = '54000';
  end if;

  for attempt in 1..12 loop
    candidate := public.catfy_new_share_code();
    begin
      insert into public.share_codes
        (code, owner_id, type, target_id, title, subtitle)
      values
        (candidate, uid, clean_type, clean_target,
         clean_title, clean_subtitle);
      return query select candidate;
      return;
    exception when unique_violation then
      -- Colisão de código (raro) ou corrida no mesmo destino:
      -- se o destino já ganhou código, devolve ele.
      select s.code into existing
        from public.share_codes s
       where s.owner_id = uid and s.type = clean_type
         and s.target_id = clean_target;
      if existing is not null then
        return query select existing;
        return;
      end if;
    end;
  end loop;
  raise exception 'share_code_collision' using errcode = '54000';
end;
$$;
revoke all on function public.catfy_create_share_code(text, text, text, text)
  from public, anon;
grant execute on function public.catfy_create_share_code(text, text, text, text)
  to authenticated;

-- Resolver um código curto: só o destino, nunca quem compartilhou.
create or replace function public.catfy_resolve_share_code(
  p_code text
)
returns table (type text, target_id text, title text, subtitle text)
language plpgsql
volatile
security definer
set search_path = public
as $$
declare
  clean_code text := upper(btrim(coalesce(p_code, '')));
begin
  if auth.uid() is null then
    raise exception 'not_authenticated' using errcode = '42501';
  end if;
  if clean_code !~ '^[2-9A-HJ-KM-NP-Z]{8}$' then
    return;
  end if;
  return query
    update public.share_codes s
       set resolve_count = s.resolve_count + 1
     where s.code = clean_code
       and s.revoked_at is null
       and (s.expires_at is null or s.expires_at > now())
    returning s.type, s.target_id, s.title, s.subtitle;
end;
$$;
revoke all on function public.catfy_resolve_share_code(text)
  from public, anon;
grant execute on function public.catfy_resolve_share_code(text)
  to authenticated;

-- Revogar código da própria conta (depois disso resolve vazio).
create or replace function public.catfy_revoke_share_code(
  p_code text
)
returns boolean
language plpgsql
volatile
security definer
set search_path = public
as $$
declare
  uid uuid := auth.uid();
  clean_code text := upper(btrim(coalesce(p_code, '')));
  changed int;
begin
  if uid is null then
    raise exception 'not_authenticated' using errcode = '42501';
  end if;
  update public.share_codes
     set revoked_at = now(), updated_at = now()
   where code = clean_code and owner_id = uid
     and revoked_at is null;
  get diagnostics changed = row_count;
  return changed > 0;
end;
$$;
revoke all on function public.catfy_revoke_share_code(text)
  from public, anon;
grant execute on function public.catfy_revoke_share_code(text)
  to authenticated;
