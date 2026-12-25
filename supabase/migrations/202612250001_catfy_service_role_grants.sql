-- =====================================================================
-- Catfy — correção dos GRANTs do service_role
-- =====================================================================
-- Aplicar uma vez no SQL Editor do projeto Supabase separado do Catfy
-- se a migration 202612240001 já tiver sido aplicada sem estes grants.
-- É idempotente: rodar de novo não altera dados nem duplica permissões.
--
-- Motivo: a chave secreta usada pela Edge Function catfy-mcp resolve
-- para o papel service_role. Esse papel ignora RLS, mas continua
-- precisando de GRANT nas tabelas. Em projetos novos, o Supabase não
-- concede mais esses privilégios automaticamente. Sem eles, a leitura
-- de public.mcp_tokens falha no PostgREST (normalmente 403/42501) e a
-- função antiga mascarava a falha como token inválido (401).
-- =====================================================================

grant select, insert, update, delete on
  public.profiles,
  public.preferences,
  public.listening_history,
  public.liked_tracks,
  public.playlists,
  public.playlist_tracks,
  public.following_artists,
  public.user_tags,
  public.posts,
  public.mcp_tokens,
  public.mcp_commands,
  public.admin_users,
  public.user_presence,
  public.user_restrictions,
  public.admin_audit_log,
  public.admin_account_actions,
  public.app_config
to service_role;

-- Conferência opcional depois de aplicar (deve listar os quatro
-- privilégios para mcp_tokens e mcp_commands):
-- select table_name, privilege_type
-- from information_schema.role_table_grants
-- where table_schema = 'public'
--   and grantee = 'service_role'
--   and table_name in ('mcp_tokens', 'mcp_commands')
-- order by table_name, privilege_type;
