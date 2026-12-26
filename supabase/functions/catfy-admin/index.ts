// =====================================================================
// Catfy — Edge Function do sistema de gerenciamento (painel admin)
// =====================================================================
// verify_jwt=false na publicação: a função confere o login ela mesma
// (JWT válido via Auth API) e a autorização em public.admin_users,
// com bootstrap do dono (e-mail confirmado do Israel vira owner,
// mesmo padrão do Gloobal Admin). Sem registro = 403 e nenhum dado.
//
// Contrato: POST {action, ...} com apikey publishable +
// Authorization: Bearer <JWT do usuário>. Respostas JSON; erros
// {ok:false, error:"mensagem em português", code:"..."}.
//
// Segurança:
// - service_role/secret só no ambiente da função, nunca no cliente.
// - Senha nova só transita no pedido HTTPS e vai direto à Auth Admin
//   API: nunca gravada em tabela, log ou auditoria.
// - Link de recuperação é devolvido uma vez e nunca gravado.
// - Dono protegido: ninguém restringe/bloqueia/apaga/troca
//   e-mail/senha/cargo do owner (nem ele mesmo por aqui); ninguém
//   restringe/apaga a si mesmo nem altera o próprio cargo; só owner
//   altera cargos, nunca rebaixando owner.
// - Restringir/apagar/trocar e-mail/senha de outro admin exige owner.
// - Toda ação administrativa grava admin_audit_log sem segredos.
// =====================================================================

const FUNCTION_BUILD = "2026-12-26-admin-recovery-email-1";
// Página pública (GitHub Pages) que recebe o link do e-mail de
// recuperação/confirmação e cria a senha nova ou confirma o e-mail.
const RECOVERY_PAGE =
  "https://gloobalstudio.github.io/gloobal-life/catfy/recuperar.html";
const OWNER_EMAIL = "israel.gloobal@gmail.com";

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type",
  "X-Catfy-Admin-Build": FUNCTION_BUILD,
};

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...CORS_HEADERS,
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    },
  });
}

function fail(status: number, code: string, error: string): Response {
  return json({ ok: false, error, code }, status);
}

// --- Ambiente (mesmo padrão das outras funções do Catfy) -------------
function secretKeyFromJson(raw: string | undefined): string | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    const values = Array.isArray(parsed)
      ? parsed
      : Object.values(parsed ?? {});
    for (const value of values) {
      if (typeof value === "string" && value.trim()) return value.trim();
      if (value && typeof value === "object") {
        const nested = value as Record<string, unknown>;
        for (const field of ["key", "value", "secret", "api_key"]) {
          const candidate = nested[field];
          if (typeof candidate === "string" && candidate.trim()) {
            return candidate.trim();
          }
        }
      }
    }
  } catch {
    return null;
  }
  return null;
}

function usableServiceKey(value: string | null | undefined): string | null {
  const key = value?.trim();
  if (!key) return null;
  if (key.startsWith("sb_secret_") || key.startsWith("eyJ")) return key;
  return null;
}

type Env = { url: string; serviceKey: string };

function supabaseEnv(): Env | null {
  const url = Deno.env.get("SUPABASE_URL")
    ?.trim()
    .replace(/\/+$/, "")
    .replace(/\/(?:rest|functions)\/v1$/, "");
  const serviceKey =
    usableServiceKey(secretKeyFromJson(Deno.env.get("SUPABASE_SECRET_KEYS"))) ??
    usableServiceKey(Deno.env.get("SUPABASE_SECRET_KEY")) ??
    usableServiceKey(Deno.env.get("SUPABASE_SERVICE_ROLE_KEY"));
  if (!url || !serviceKey) return null;
  return { url, serviceKey };
}

// Chave publishable/anon (pública) para chamar o /auth/v1/recover
// como cliente comum: é esse endpoint que manda o e-mail de
// recuperação pelo Supabase Auth (template do painel). Nunca a
// secret/service_role aqui.
function publishableKey(): string | null {
  const fromJson = secretKeyFromJson(Deno.env.get("SUPABASE_PUBLISHABLE_KEYS"));
  if (fromJson) return fromJson;
  for (const name of ["SUPABASE_PUBLISHABLE_KEY", "SUPABASE_ANON_KEY"]) {
    const v = Deno.env.get(name)?.trim();
    if (v) return v;
  }
  const anonJson = secretKeyFromJson(Deno.env.get("SUPABASE_ANON_KEYS"));
  return anonJson;
}

function serviceHeaders(env: Env): Record<string, string> {
  return {
    apikey: env.serviceKey,
    Authorization: `Bearer ${env.serviceKey}`,
    "Content-Type": "application/json",
    Accept: "application/json",
    "User-Agent": `catfy-admin/${FUNCTION_BUILD} (Supabase Edge Function)`,
  };
}

async function rpc(
  env: Env,
  name: string,
  args: Record<string, unknown> = {},
): Promise<unknown> {
  const res = await fetch(`${env.url}/rest/v1/rpc/${name}`, {
    method: "POST",
    headers: serviceHeaders(env),
    body: JSON.stringify(args),
  });
  if (!res.ok) {
    // Só status nos logs: nunca corpo, filtro ou segredo.
    console.error(`catfy-admin rpc ${name} falhou: HTTP ${res.status}`);
    throw new Error(`rpc_${name}_${res.status}`);
  }
  const text = await res.text();
  return text ? JSON.parse(text) : null;
}

async function authAdmin(
  env: Env,
  method: string,
  path: string,
  body?: Record<string, unknown>,
): Promise<{ ok: boolean; status: number; data: Record<string, unknown> | null }> {
  const res = await fetch(`${env.url}/auth/v1${path}`, {
    method,
    headers: serviceHeaders(env),
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text().catch(() => "");
  let data: Record<string, unknown> | null = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = null;
  }
  return { ok: res.ok, status: res.status, data };
}

async function audit(
  env: Env,
  actorId: string,
  targetId: string | null,
  action: string,
  details: Record<string, unknown> = {},
): Promise<void> {
  await rpc(env, "catfy_admin_audit_write", {
    p_actor: actorId,
    p_target: targetId,
    p_action: action,
    p_details: details,
  });
}

// --- Validação --------------------------------------------------------
const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

function asString(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function asInt(value: unknown, fallback: number): number {
  const n = typeof value === "number" ? value : Number(value);
  return Number.isFinite(n) ? Math.trunc(n) : fallback;
}

type Actor = { user_id: string; email: string; role: string };
type Target = { email: string | null; role: string | null };

Deno.serve(async (req: Request): Promise<Response> => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }
  if (req.method !== "POST") {
    return fail(405, "method_not_allowed", "Método não permitido.");
  }

  const env = supabaseEnv();
  if (!env) {
    return fail(503, "server_unavailable", "Servidor indisponível no momento.");
  }

  // Login: JWT válido conferido na Auth API (nunca só decodificado).
  const authHeader = req.headers.get("authorization") ?? "";
  const tokenMatch = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
  if (!tokenMatch) {
    return fail(401, "not_authenticated", "Faça login para continuar.");
  }
  const userRes = await fetch(`${env.url}/auth/v1/user`, {
    headers: {
      apikey: env.serviceKey,
      Authorization: `Bearer ${tokenMatch[1].trim()}`,
      Accept: "application/json",
      "User-Agent": `catfy-admin/${FUNCTION_BUILD} (Supabase Edge Function)`,
    },
  }).catch(() => null);
  if (!userRes || !userRes.ok) {
    return fail(401, "not_authenticated", "Sessão inválida ou expirada. Faça login de novo.");
  }
  const user = (await userRes.json().catch(() => null)) as
    | Record<string, unknown>
    | null;
  const actorId = asString(user?.id);
  const actorEmail = asString(user?.email);
  if (!UUID_RE.test(actorId) || !actorEmail) {
    return fail(401, "not_authenticated", "Sessão inválida ou expirada. Faça login de novo.");
  }
  const emailConfirmed = typeof user?.email_confirmed_at === "string" &&
    user.email_confirmed_at.length > 0;

  let body: Record<string, unknown>;
  try {
    body = (await req.json()) as Record<string, unknown>;
  } catch {
    return fail(400, "invalid_body", "Pedido inválido.");
  }
  const action = asString(body.action);
  if (!action) {
    return fail(400, "invalid_action", "Ação não informada.");
  }

  try {
    // Autorização (+ bootstrap do dono) no banco.
    const actorInfo = (await rpc(env, "catfy_admin_actor", {
      p_user_id: actorId,
      p_email: actorEmail,
      p_email_confirmed: emailConfirmed,
    })) as { role: string | null } | null;
    const role = actorInfo?.role ?? null;
    if (role !== "owner" && role !== "admin") {
      return fail(403, "admin_required", "Você não tem permissão para acessar o gerenciamento.");
    }
    const actor: Actor = { user_id: actorId, email: actorEmail, role };

    // Alvo + proteções compartilhadas pelas ações sobre um usuário.
    const loadTarget = async (): Promise<
      { id: string; target: Target } | Response
    > => {
      const id = asString(body.user_id);
      if (!UUID_RE.test(id)) {
        return fail(400, "invalid_user_id", "Usuário inválido.");
      }
      const info = (await rpc(env, "catfy_admin_target_info", {
        p_user_id: id,
      })) as Target | null;
      if (!info) {
        return fail(404, "user_not_found", "Usuário não encontrado.");
      }
      return { id, target: info };
    };

    // Ações que nunca atingem o owner; sobre outro admin, só owner.
    const guardSensitive = (
      id: string,
      target: Target,
      opts: { selfBlocked?: boolean } = {},
    ): Response | null => {
      if (target.role === "owner") {
        return fail(403, "owner_protected", "A conta do dono é protegida e não pode ser alterada por aqui.");
      }
      if (opts.selfBlocked && id === actor.user_id) {
        return fail(403, "self_action_blocked", "Você não pode fazer isso com a sua própria conta.");
      }
      if (target.role === "admin" && id !== actor.user_id &&
          actor.role !== "owner") {
        return fail(403, "owner_required", "Só o dono pode fazer isso com outro administrador.");
      }
      return null;
    };

    switch (action) {
      case "dashboard": {
        const data = (await rpc(env, "catfy_admin_dashboard")) as
          Record<string, unknown>;
        return json({
          ok: true,
          actor,
          metrics: data.metrics,
          series: data.series,
          recent_users: data.recent_users,
          app_config: data.app_config,
          server: {
            checked_at: new Date().toISOString(),
            database_ok: true,
            function_ok: true,
          },
        });
      }

      case "users": {
        const filter = asString(body.filter) || "all";
        const allowed = ["all", "online", "offline", "restricted", "blocked", "admins", "new_7d"];
        if (!allowed.includes(filter)) {
          return fail(400, "invalid_filter", "Filtro inválido.");
        }
        const data = (await rpc(env, "catfy_admin_users", {
          p_search: asString(body.search).slice(0, 120),
          p_filter: filter,
          p_limit: asInt(body.limit, 50),
          p_offset: asInt(body.offset, 0),
        })) as { total: number; users: unknown[] };
        return json({ ok: true, total: data.total, users: data.users });
      }

      case "user_detail": {
        const loaded = await loadTarget();
        if (loaded instanceof Response) return loaded;
        const detail = await rpc(env, "catfy_admin_user_detail", {
          p_user_id: loaded.id,
        });
        if (!detail) {
          return fail(404, "user_not_found", "Usuário não encontrado.");
        }
        return json({ ok: true, user: detail });
      }

      case "set_restriction": {
        const loaded = await loadTarget();
        if (loaded instanceof Response) return loaded;
        const guard = guardSensitive(loaded.id, loaded.target, { selfBlocked: true });
        if (guard) return guard;
        const kind = asString(body.kind);
        if (kind !== "restricted" && kind !== "blocked") {
          return fail(400, "invalid_kind", "Tipo de restrição inválido.");
        }
        let endsAt: string | null = null;
        if (body.ends_at !== null && body.ends_at !== undefined && body.ends_at !== "") {
          const parsed = new Date(asString(body.ends_at));
          if (Number.isNaN(parsed.getTime()) || parsed.getTime() <= Date.now()) {
            return fail(400, "invalid_ends_at", "O prazo precisa ser uma data futura, ou vazio para indeterminado.");
          }
          endsAt = parsed.toISOString();
        }
        const restrictionId = await rpc(env, "catfy_admin_set_restriction_svc", {
          p_actor: actor.user_id,
          p_target: loaded.id,
          p_kind: kind,
          p_reason: asString(body.reason).slice(0, 500),
          p_internal_note: asString(body.internal_note).slice(0, 1000),
          p_ends_at: endsAt,
        });
        return json({ ok: true, restriction_id: restrictionId });
      }

      case "clear_restriction": {
        const loaded = await loadTarget();
        if (loaded instanceof Response) return loaded;
        if (loaded.target.role === "owner" && loaded.id !== actor.user_id) {
          return fail(403, "owner_protected", "A conta do dono é protegida e não pode ser alterada por aqui.");
        }
        const cleared = await rpc(env, "catfy_admin_clear_restriction_svc", {
          p_actor: actor.user_id,
          p_target: loaded.id,
        });
        return json({ ok: true, cleared: cleared === true });
      }

      case "revoke_sessions": {
        const loaded = await loadTarget();
        if (loaded instanceof Response) return loaded;
        if (loaded.target.role === "owner" && loaded.id !== actor.user_id) {
          return fail(403, "owner_protected", "A conta do dono é protegida e não pode ser alterada por aqui.");
        }
        const result = await rpc(env, "catfy_admin_revoke_sessions", {
          p_user_id: loaded.id,
        });
        await audit(env, actor.user_id, loaded.id, "revoke_sessions", {
          ...(result as Record<string, unknown>),
        });
        return json({ ok: true });
      }

      case "change_email": {
        const loaded = await loadTarget();
        if (loaded instanceof Response) return loaded;
        const guard = guardSensitive(loaded.id, loaded.target);
        if (guard) return guard;
        const newEmail = asString(body.new_email).trim().toLowerCase();
        if (!EMAIL_RE.test(newEmail) || newEmail.length > 254) {
          return fail(400, "invalid_email", "Informe um e-mail válido.");
        }
        if (newEmail === (loaded.target.email ?? "").toLowerCase()) {
          return fail(400, "same_email", "Esse já é o e-mail atual da conta.");
        }
        const taken = await rpc(env, "catfy_admin_email_taken", {
          p_email: newEmail,
          p_exclude_user_id: loaded.id,
        });
        if (taken === true) {
          return fail(409, "email_taken", "Já existe uma conta com esse e-mail.");
        }
        const res = await authAdmin(env, "PUT", `/admin/users/${loaded.id}`, {
          email: newEmail,
          email_confirm: true,
        });
        if (!res.ok) {
          if (res.status === 422 || res.status === 409) {
            return fail(409, "email_taken", "Já existe uma conta com esse e-mail.");
          }
          return fail(502, "auth_update_failed", "Não foi possível trocar o e-mail agora. Tente de novo.");
        }
        // profiles não guarda e-mail no Catfy: nada a sincronizar.
        await audit(env, actor.user_id, loaded.id, "change_email", {
          old_email: loaded.target.email,
          new_email: newEmail,
        });
        return json({ ok: true, email: newEmail });
      }

      case "set_password": {
        const loaded = await loadTarget();
        if (loaded instanceof Response) return loaded;
        const guard = guardSensitive(loaded.id, loaded.target);
        if (guard) return guard;
        const password = asString(body.password);
        if (password.length < 8) {
          return fail(400, "password_too_short", "A senha precisa ter pelo menos 8 caracteres.");
        }
        const res = await authAdmin(env, "PUT", `/admin/users/${loaded.id}`, {
          password,
        });
        if (!res.ok) {
          return fail(502, "auth_update_failed", "Não foi possível definir a senha agora. Tente de novo.");
        }
        await rpc(env, "catfy_admin_revoke_sessions", { p_user_id: loaded.id });
        await audit(env, actor.user_id, loaded.id, "set_password", {});
        return json({ ok: true });
      }

      case "generate_recovery_link": {
        const loaded = await loadTarget();
        if (loaded instanceof Response) return loaded;
        const guard = guardSensitive(loaded.id, loaded.target);
        if (guard) return guard;
        if (!loaded.target.email) {
          return fail(400, "user_without_email", "Essa conta não tem e-mail para recuperação.");
        }
        const res = await authAdmin(env, "POST", "/admin/generate_link", {
          type: "recovery",
          email: loaded.target.email,
          options: { redirect_to: RECOVERY_PAGE },
        });
        const props = (res.data?.properties ?? {}) as Record<string, unknown>;
        const link = asString(props.action_link) || asString(res.data?.action_link);
        if (!res.ok || !link) {
          return fail(502, "recovery_link_failed", "Não foi possível gerar o link de recuperação agora. Tente de novo.");
        }
        await audit(env, actor.user_id, loaded.id, "generate_recovery_link", {});
        return json({ ok: true, link });
      }

      case "send_recovery_email": {
        // Só o dono encaminha e-mail de recuperação pelo painel.
        if (actor.role !== "owner") {
          return fail(403, "owner_required", "Só o dono pode enviar e-mail de recuperação.");
        }
        const loaded = await loadTarget();
        if (loaded instanceof Response) return loaded;
        const guard = guardSensitive(loaded.id, loaded.target);
        if (guard) return guard;
        if (!loaded.target.email) {
          return fail(400, "user_without_email", "Essa conta não tem e-mail para recuperação.");
        }
        const apikey = publishableKey();
        if (!apikey) {
          return fail(503, "server_unavailable", "Servidor indisponível no momento.");
        }
        // Fluxo seguro do Supabase Auth: ele gera o token, manda o
        // e-mail (template configurado no painel) e o link cai na
        // página pública de recuperação. Nenhum token passa por aqui.
        const res = await fetch(
          `${env.url}/auth/v1/recover?redirect_to=${encodeURIComponent(RECOVERY_PAGE)}`,
          {
            method: "POST",
            headers: {
              apikey,
              "Content-Type": "application/json",
              Accept: "application/json",
              "User-Agent": `catfy-admin/${FUNCTION_BUILD} (Supabase Edge Function)`,
            },
            body: JSON.stringify({ email: loaded.target.email }),
          },
        ).catch(() => null);
        if (!res || !res.ok) {
          if (res?.status === 429) {
            return fail(429, "recovery_rate_limited", "Muitos e-mails de recuperação em pouco tempo. Aguarde alguns minutos e tente de novo.");
          }
          console.error(`catfy-admin recover falhou: HTTP ${res?.status ?? "rede"}`);
          return fail(502, "recovery_email_failed", "Não foi possível enviar o e-mail de recuperação agora. Tente de novo.");
        }
        await audit(env, actor.user_id, loaded.id, "send_recovery_email", {});
        return json({ ok: true, email: loaded.target.email });
      }

      case "confirm_email": {
        const loaded = await loadTarget();
        if (loaded instanceof Response) return loaded;
        if (loaded.target.role === "owner" && loaded.id !== actor.user_id) {
          return fail(403, "owner_protected", "A conta do dono é protegida e não pode ser alterada por aqui.");
        }
        const res = await authAdmin(env, "PUT", `/admin/users/${loaded.id}`, {
          email_confirm: true,
        });
        if (!res.ok) {
          return fail(502, "auth_update_failed", "Não foi possível confirmar o e-mail agora. Tente de novo.");
        }
        await audit(env, actor.user_id, loaded.id, "confirm_email", {});
        return json({ ok: true });
      }

      case "delete_user": {
        const loaded = await loadTarget();
        if (loaded instanceof Response) return loaded;
        const guard = guardSensitive(loaded.id, loaded.target, { selfBlocked: true });
        if (guard) return guard;
        const confirmEmail = asString(body.confirm_email).trim().toLowerCase();
        if (!loaded.target.email ||
            confirmEmail !== loaded.target.email.toLowerCase()) {
          return fail(400, "confirm_email_mismatch", "Digite o e-mail atual da conta para confirmar a exclusão.");
        }
        const targetEmail = loaded.target.email;
        const res = await authAdmin(env, "DELETE", `/admin/users/${loaded.id}`, {
          should_soft_delete: false,
        });
        if (!res.ok) {
          return fail(502, "delete_failed", "Não foi possível apagar a conta agora. Tente de novo.");
        }
        const residue = (await rpc(env, "catfy_admin_residue", {
          p_user_id: loaded.id,
        })) as Record<string, number>;
        const leftovers = Object.values(residue ?? {}).some((n) => Number(n) > 0);
        await audit(env, actor.user_id, null, "delete_user", {
          target_email: targetEmail,
          residue_clean: !leftovers,
        });
        if (leftovers) {
          return fail(502, "delete_residue", "A conta foi apagada, mas sobrou resíduo no banco. Avise o suporte técnico.");
        }
        return json({ ok: true });
      }

      case "set_role": {
        if (actor.role !== "owner") {
          return fail(403, "owner_required", "Só o dono pode alterar cargos.");
        }
        const loaded = await loadTarget();
        if (loaded instanceof Response) return loaded;
        const newRole = body.role === null ? null : asString(body.role);
        if (newRole !== null && newRole !== "admin") {
          return fail(400, "invalid_role", "Cargo inválido.");
        }
        if (loaded.id === actor.user_id) {
          return fail(403, "self_action_blocked", "Você não pode alterar o seu próprio cargo.");
        }
        if (loaded.target.role === "owner") {
          return fail(403, "owner_protected", "A conta do dono é protegida e não pode ser alterada por aqui.");
        }
        const applied = await rpc(env, "catfy_admin_set_role", {
          p_actor: actor.user_id,
          p_target: loaded.id,
          p_role: newRole,
        });
        return json({ ok: true, role: applied ?? null });
      }

      case "set_profile_tag": {
        const loaded = await loadTarget();
        if (loaded instanceof Response) return loaded;
        // Tag do dono só o próprio dono altera; admin pode conceder a
        // qualquer outro usuário, inclusive a si mesmo.
        if (loaded.target.role === "owner" && loaded.id !== actor.user_id) {
          return fail(403, "owner_protected", "A tag do dono só pode ser alterada pelo próprio dono.");
        }
        const label = asString(body.label).trim();
        if (label.length < 1 || label.length > 32) {
          return fail(400, "invalid_tag_label", "O nome da tag precisa ter de 1 a 32 caracteres.");
        }
        const icons = ["cat", "code", "crown", "shield", "music", "heart", "bolt", "gem", "flame", "moon", "trophy", "mic", "star", "paw"];
        const styles = ["azul", "roxo", "dourado", "verde", "rosa", "vermelho", "grafite"];
        const animations = ["brilho", "gradiente", "pulso", "cintila", "nenhuma"];
        const icon = asString(body.icon);
        const style = asString(body.style);
        const animation = asString(body.animation);
        if (!icons.includes(icon) || !styles.includes(style) ||
            !animations.includes(animation)) {
          return fail(400, "invalid_tag_option", "Ícone, estilo ou animação da tag inválido.");
        }
        const profileTag = await rpc(env, "catfy_admin_set_profile_tag", {
          p_actor: actor.user_id,
          p_target: loaded.id,
          p_label: label,
          p_icon: icon,
          p_style: style,
          p_animation: animation,
        });
        return json({ ok: true, profile_tag: profileTag });
      }

      case "clear_profile_tag": {
        const loaded = await loadTarget();
        if (loaded instanceof Response) return loaded;
        if (loaded.target.role === "owner" && loaded.id !== actor.user_id) {
          return fail(403, "owner_protected", "A tag do dono só pode ser removida pelo próprio dono.");
        }
        const cleared = await rpc(env, "catfy_admin_clear_profile_tag", {
          p_actor: actor.user_id,
          p_target: loaded.id,
        });
        return json({ ok: true, cleared: cleared === true });
      }

      case "audit": {
        const data = (await rpc(env, "catfy_admin_audit_list", {
          p_search: asString(body.search).slice(0, 120),
          p_limit: asInt(body.limit, 50),
          p_offset: asInt(body.offset, 0),
        })) as { total: number; items: unknown[] };
        return json({ ok: true, total: data.total, items: data.items });
      }

      case "update_app_config": {
        const latestCode = asInt(body.latest_version_code, -1);
        const minCode = asInt(body.min_version_code, -1);
        if (latestCode < 0 || minCode < 0) {
          return fail(400, "invalid_version_code", "Os códigos de versão precisam ser números inteiros a partir de zero.");
        }
        if (minCode > latestCode) {
          return fail(400, "min_above_latest", "A versão mínima não pode ser maior que a versão mais nova.");
        }
        const downloadUrl = asString(body.download_url).trim();
        const downloadHost = downloadUrl.startsWith("https://")
          ? downloadUrl.slice("https://".length).split(/[/?#:]/)[0]
          : "";
        const hasValidDownload = downloadHost.length >= 4 &&
          downloadHost.includes(".") &&
          !downloadHost.startsWith(".") && !downloadHost.endsWith(".") &&
          !/\s/.test(downloadUrl);
        if (downloadUrl !== "" && !hasValidDownload) {
          return fail(400, "invalid_download_url", "O link de download precisa ser um https:// válido ou ficar vazio.");
        }
        // Obrigatória/mínima sem versão nova e sem download válido
        // prenderia quem está em versão antiga sem caminho de saída:
        // o aplicativo ignora, e aqui nem grava.
        if ((body.mandatory === true || minCode > 0) &&
            (latestCode <= 0 || !hasValidDownload)) {
          return fail(400, "mandatory_without_download", "Atualização obrigatória ou versão mínima exigem código da versão nova maior que zero e link de download https válido.");
        }
        const appConfig = await rpc(env, "catfy_admin_update_app_config", {
          p_actor: actor.user_id,
          p_latest_version_code: latestCode,
          p_latest_version_name: asString(body.latest_version_name).slice(0, 40),
          p_min_version_code: minCode,
          p_mandatory: body.mandatory === true,
          p_download_url: downloadUrl,
          p_release_notes: asString(body.release_notes).slice(0, 4000),
        });
        return json({ ok: true, app_config: appConfig });
      }

      default:
        return fail(400, "invalid_action", "Ação não reconhecida.");
    }
  } catch (err) {
    console.error(
      `catfy-admin falhou: ${err instanceof Error ? err.message : "erro"}`,
    );
    return fail(503, "server_unavailable", "Servidor indisponível no momento. Tente de novo.");
  }
});
