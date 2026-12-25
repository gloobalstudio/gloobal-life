-- Catfy 0.4.0: apagar a própria conta imediatamente.
-- Remove o usuário do Auth; tabelas da conta caem em cascata
-- (FK on delete cascade), tokens/salas/assistentes inclusive.
create or replace function public.delete_my_account()
returns jsonb
language plpgsql
security definer
set search_path = public, auth
as $$
declare
  v_user uuid := auth.uid();
begin
  if v_user is null then
    raise exception 'sem sessão' using errcode = '42501';
  end if;
  delete from auth.users where id = v_user;
  if not found then
    raise exception 'conta não encontrada' using errcode = 'P0002';
  end if;
  return jsonb_build_object('ok', true);
end;
$$;

revoke all on function public.delete_my_account() from public;
revoke all on function public.delete_my_account() from anon;
grant execute on function public.delete_my_account() to authenticated;
