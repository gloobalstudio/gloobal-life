// =====================================================================
// Catfy — Edge Function OAuth 2.1 para agentes MCP (Supabase / Deno)
// =====================================================================
// Servidor de autorização do Catfy, sem dependências e sem custo, no
// mesmo projeto Supabase gratuito do aplicativo. É o que permite
// GPT (ChatGPT), Claude e Muse conectarem só colando a URL https do
// MCP: descoberta (RFC 9728/8414), registro dinâmico de cliente
// (RFC 7591), autorização com login da conta Catfy + consentimento,
// PKCE S256 obrigatório, token, refresh rotativo e revogação
// (RFC 7009).
//
// Endereços (base = https://<ref>.supabase.co):
//   MCP (recurso):  /functions/v1/catfy-mcp
//   Emissor OAuth:  /functions/v1/catfy-oauth
//   Descoberta:     /functions/v1/catfy-mcp/.well-known/
//                     oauth-protected-resource  (servida pela catfy-mcp)
//                   /functions/v1/catfy-oauth/.well-known/
//                     oauth-authorization-server
//   Autorizar:      /functions/v1/catfy-oauth/authorize
//   Token:          /functions/v1/catfy-oauth/token
//   Registro:       /functions/v1/catfy-oauth/register
//   Revogar:        /functions/v1/catfy-oauth/revoke
//
// Segurança:
//   * verify_jwt=false: quem autentica é esta função (login da conta
//     Catfy conferido no Supabase Auth; senha nunca é gravada/logada
//     e a sessão do Auth é descartada logo após identificar a pessoa).
//   * Código, refresh, access token e segredo de cliente ficam no
//     banco só como SHA-256. Access token OAuth é uma linha
//     kind='oauth' em public.mcp_tokens: a catfy-mcp aceita esse
//     token e o token manual, e o aplicativo lista/revoga os dois.
//   * PKCE S256 obrigatório, redirect_uri conferido por igualdade
//     exata, código de uso único de 10 minutos, refresh rotativo com
//     detecção de reuso (revoga a família e a concessão).
//   * Escopo único 'catfy': conectar já entra com todas as
//     capacidades padrão, sem permissão separada — a segurança é a
//     concessão revogável por assistente em Ajustes > Assistentes.
//   * A chave secreta vive só no ambiente da função e jamais vai
//     para o aplicativo ou para este repositório.
//
// Pré-requisito: migration 202612250002_catfy_assistants_oauth.sql
// aplicada. Sem ela, registro/token respondem erro de servidor e a
// página de autorização diz que a conexão ainda não está ativa.
// =====================================================================

const FUNCTION_VERSION = "0.1.0";
const FUNCTION_BUILD = "2026-12-25-oauth-pkce-1";
const ACCESS_TTL_SECONDS = 3600;
const REFRESH_TTL_DAYS = 90;
const CODE_TTL_MINUTES = 10;
const SCOPE = "catfy";

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "authorization, content-type",
  "X-Catfy-Oauth-Build": FUNCTION_BUILD,
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...CORS_HEADERS,
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    },
  });
}

function oauthError(
  error: string,
  description: string,
  status = 400,
): Response {
  return jsonResponse({ error, error_description: description }, status);
}

// ------------------------------------------------------------------ env

type SupabaseEnv = { url: string; serviceKey: string; publishableKey: string };

function keyFromJson(raw: string | undefined, prefix: string): string | null {
  const value = raw?.trim();
  if (!value) return null;
  if (value.startsWith(prefix)) return value;
  try {
    const parsed: unknown = JSON.parse(value);
    if (typeof parsed === "string" && parsed.trim()) return parsed.trim();
    const candidates: unknown[] = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === "object"
      ? [
        (parsed as Record<string, unknown>).default,
        ...Object.values(parsed as Record<string, unknown>),
      ]
      : [];
    for (const item of candidates) {
      if (typeof item === "string" && item.trim()) return item.trim();
      if (item && typeof item === "object") {
        const record = item as Record<string, unknown>;
        for (const field of ["key", "value", "secret", "api_key"]) {
          const candidate = record[field];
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

function supabaseEnv(): SupabaseEnv | null {
  const url = Deno.env.get("SUPABASE_URL")
    ?.trim()
    .replace(/\/+$/, "")
    .replace(/\/(?:rest|functions|auth)\/v1$/, "");
  const serviceKey =
    keyFromJson(Deno.env.get("SUPABASE_SECRET_KEYS"), "sb_secret_") ??
    keyFromJson(Deno.env.get("SUPABASE_SECRET_KEY"), "sb_secret_") ??
    Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")?.trim() ??
    null;
  const publishableKey =
    keyFromJson(Deno.env.get("SUPABASE_PUBLISHABLE_KEYS"), "sb_publishable_") ??
    keyFromJson(Deno.env.get("SUPABASE_PUBLISHABLE_KEY"), "sb_publishable_") ??
    Deno.env.get("SUPABASE_ANON_KEY")?.trim() ??
    null;
  if (!url || !serviceKey || !publishableKey) return null;
  if (!serviceKey.startsWith("sb_secret_") && !serviceKey.startsWith("eyJ")) {
    return null;
  }
  return { url, serviceKey, publishableKey };
}

function issuerOf(env: SupabaseEnv): string {
  return `${env.url}/functions/v1/catfy-oauth`;
}

function mcpResourceOf(env: SupabaseEnv): string {
  return `${env.url}/functions/v1/catfy-mcp`;
}

// ------------------------------------------------------------------ util

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text),
  );
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_")
    .replace(/=+$/, "");
}

function randomToken(prefix: string, bytes = 32): string {
  const raw = new Uint8Array(bytes);
  crypto.getRandomValues(raw);
  return prefix + base64Url(raw);
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function escapeHtml(text: string): string {
  return text.replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c] as string));
}

export function assistantFromClient(
  clientName: string,
  redirectUris: string[],
): string {
  const haystack = (clientName + " " + redirectUris.join(" ")).toLowerCase();
  if (/chatgpt|openai|\bgpt\b/.test(haystack)) return "gpt";
  if (/claude|anthropic/.test(haystack)) return "claude";
  if (/muse|meta\.ai|facebook/.test(haystack)) return "muse";
  return "outro";
}

export function isValidRedirectUri(raw: string): boolean {
  if (raw.length > 2048) return false;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return false;
  }
  if (parsed.hash) return false;
  if (parsed.username || parsed.password) return false;
  if (parsed.protocol === "https:") return true;
  // http só em loopback (cliente local de desenvolvimento/teste).
  return parsed.protocol === "http:" &&
    ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
}

export async function pkceMatches(
  verifier: string,
  challenge: string,
): Promise<boolean> {
  if (!/^[A-Za-z0-9\-._~]{43,128}$/.test(verifier)) return false;
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier),
  );
  return timingSafeEqual(base64Url(new Uint8Array(digest)), challenge);
}

// ------------------------------------------------------------- PostgREST

async function restRequest(
  env: SupabaseEnv,
  path: string,
  init: RequestInit,
): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set("apikey", env.serviceKey);
  headers.set("Authorization", `Bearer ${env.serviceKey}`);
  headers.set("Accept", "application/json");
  headers.set(
    "User-Agent",
    `catfy-oauth/${FUNCTION_VERSION} (Supabase Edge Function)`,
  );
  if (!headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  return fetch(`${env.url}/rest/v1/${path}`, { ...init, headers });
}

async function selectOne(
  env: SupabaseEnv,
  path: string,
): Promise<Record<string, unknown> | null> {
  const res = await restRequest(env, path, { method: "GET" });
  if (!res.ok) return null;
  const rows = await res.json().catch(() => null);
  if (!Array.isArray(rows) || rows.length === 0) return null;
  return rows[0] as Record<string, unknown>;
}

async function insertRow(
  env: SupabaseEnv,
  table: string,
  body: Record<string, unknown>,
): Promise<Record<string, unknown> | null> {
  const res = await restRequest(env, table, {
    method: "POST",
    headers: { Prefer: "return=representation" },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    console.error(`catfy-oauth insert ${table} falhou: HTTP ${res.status}`);
    return null;
  }
  const rows = await res.json().catch(() => null);
  return Array.isArray(rows) && rows[0]
    ? rows[0] as Record<string, unknown>
    : {};
}

async function patchRows(
  env: SupabaseEnv,
  path: string,
  body: Record<string, unknown>,
): Promise<boolean> {
  const res = await restRequest(env, path, {
    method: "PATCH",
    headers: { Prefer: "return=minimal" },
    body: JSON.stringify(body),
  });
  return res.ok;
}

// --------------------------------------------------------------- clientes

type OAuthClient = {
  client_id: string;
  client_secret_hash: string | null;
  client_name: string;
  assistant: string;
  redirect_uris: string[];
  grant_types: string[];
  token_endpoint_auth_method: string;
  scope: string;
};

async function loadClient(
  env: SupabaseEnv,
  clientId: string,
): Promise<OAuthClient | null> {
  if (!clientId || clientId.length > 128) return null;
  const row = await selectOne(
    env,
    `oauth_clients?client_id=eq.${encodeURIComponent(clientId)}` +
      `&select=client_id,client_secret_hash,client_name,assistant,` +
      `redirect_uris,grant_types,token_endpoint_auth_method,scope&limit=1`,
  );
  return row as OAuthClient | null;
}

async function authenticateClient(
  env: SupabaseEnv,
  req: Request,
  form: URLSearchParams,
): Promise<OAuthClient | null> {
  let clientId = form.get("client_id") ?? "";
  let secret = form.get("client_secret") ?? "";
  const basic = /^Basic\s+(.+)$/i.exec(req.headers.get("authorization") ?? "");
  if (basic) {
    try {
      const decoded = atob(basic[1].trim());
      const sep = decoded.indexOf(":");
      if (sep > 0) {
        clientId = decodeURIComponent(decoded.slice(0, sep));
        secret = decodeURIComponent(decoded.slice(sep + 1));
      }
    } catch {
      return null;
    }
  }
  const client = await loadClient(env, clientId);
  if (!client) return null;
  if (client.token_endpoint_auth_method === "none") return client;
  if (!client.client_secret_hash || !secret) return null;
  const hash = await sha256Hex(secret);
  return timingSafeEqual(hash, client.client_secret_hash) ? client : null;
}

// -------------------------------------------------------------- descoberta

function authorizationServerMetadata(env: SupabaseEnv): Record<string, unknown> {
  const issuer = issuerOf(env);
  return {
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    registration_endpoint: `${issuer}/register`,
    revocation_endpoint: `${issuer}/revoke`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: [
      "none",
      "client_secret_post",
      "client_secret_basic",
    ],
    revocation_endpoint_auth_methods_supported: [
      "none",
      "client_secret_post",
      "client_secret_basic",
    ],
    scopes_supported: [SCOPE],
    service_documentation: mcpResourceOf(env),
  };
}

// ---------------------------------------------------------------- registro

async function handleRegister(
  env: SupabaseEnv,
  req: Request,
): Promise<Response> {
  let body: Record<string, unknown>;
  try {
    body = (await req.json()) as Record<string, unknown>;
  } catch {
    return oauthError("invalid_client_metadata", "JSON inválido.");
  }
  const redirectUris = Array.isArray(body.redirect_uris)
    ? body.redirect_uris.filter((u): u is string => typeof u === "string")
    : [];
  if (
    redirectUris.length === 0 || redirectUris.length > 10 ||
    !redirectUris.every(isValidRedirectUri)
  ) {
    return oauthError(
      "invalid_redirect_uri",
      "Informe redirect_uris https válidos (http só em localhost).",
    );
  }
  const grantTypes = Array.isArray(body.grant_types)
    ? body.grant_types.filter((g): g is string => typeof g === "string")
    : ["authorization_code", "refresh_token"];
  if (
    !grantTypes.includes("authorization_code") ||
    grantTypes.some((g) => !["authorization_code", "refresh_token"].includes(g))
  ) {
    return oauthError(
      "invalid_client_metadata",
      "grant_types suportados: authorization_code e refresh_token.",
    );
  }
  const responseTypes = Array.isArray(body.response_types)
    ? body.response_types.filter((r): r is string => typeof r === "string")
    : ["code"];
  if (responseTypes.some((r) => r !== "code")) {
    return oauthError(
      "invalid_client_metadata",
      "response_types suportado: code.",
    );
  }
  const authMethod = typeof body.token_endpoint_auth_method === "string"
    ? body.token_endpoint_auth_method
    : "none";
  if (!["none", "client_secret_post", "client_secret_basic"].includes(authMethod)) {
    return oauthError(
      "invalid_client_metadata",
      "token_endpoint_auth_method não suportado.",
    );
  }
  const clientName = typeof body.client_name === "string"
    ? body.client_name.trim().slice(0, 120)
    : "";
  const clientId = randomToken("catfy_client_", 18);
  const secret = authMethod === "none" ? null : randomToken("catfy_secret_", 32);
  const assistant = assistantFromClient(clientName, redirectUris);
  const inserted = await insertRow(env, "oauth_clients", {
    client_id: clientId,
    client_secret_hash: secret ? await sha256Hex(secret) : null,
    client_name: clientName,
    assistant,
    redirect_uris: redirectUris,
    grant_types: grantTypes,
    response_types: responseTypes,
    token_endpoint_auth_method: authMethod,
    scope: SCOPE,
  });
  if (!inserted) {
    return oauthError(
      "server_error",
      "Registro indisponível: a migration OAuth ainda não foi aplicada.",
      503,
    );
  }
  return jsonResponse({
    client_id: clientId,
    ...(secret ? { client_secret: secret } : {}),
    client_id_issued_at: Math.floor(Date.now() / 1000),
    client_name: clientName,
    redirect_uris: redirectUris,
    grant_types: grantTypes,
    response_types: responseTypes,
    token_endpoint_auth_method: authMethod,
    scope: SCOPE,
  }, 201);
}

// ------------------------------------------------------------- autorização

type AuthorizeParams = {
  clientId: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
  scope: string;
  resource: string;
};

function readAuthorizeParams(source: URLSearchParams): AuthorizeParams {
  return {
    clientId: source.get("client_id") ?? "",
    redirectUri: source.get("redirect_uri") ?? "",
    state: source.get("state") ?? "",
    codeChallenge: source.get("code_challenge") ?? "",
    scope: source.get("scope") ?? "",
    resource: source.get("resource") ?? "",
  };
}

function redirectWithError(
  params: AuthorizeParams,
  error: string,
  description: string,
): Response {
  const target = new URL(params.redirectUri);
  target.searchParams.set("error", error);
  target.searchParams.set("error_description", description);
  if (params.state) target.searchParams.set("state", params.state);
  return new Response(null, {
    status: 302,
    headers: { Location: target.toString(), "Cache-Control": "no-store" },
  });
}

const ASSISTANT_LABEL: Record<string, string> = {
  claude: "Claude",
  muse: "Muse",
  gpt: "GPT",
  outro: "assistente",
};

function authorizePage(
  params: AuthorizeParams,
  client: OAuthClient,
  errorMessage = "",
): Response {
  const label = ASSISTANT_LABEL[client.assistant] ?? "assistente";
  const hidden = (name: string, value: string) =>
    `<input type="hidden" name="${name}" value="${escapeHtml(value)}">`;
  const html = `<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Conectar ${escapeHtml(label)} ao Catfy</title>
<style>
  body{margin:0;background:#101014;color:#f4f1ea;font-family:system-ui,-apple-system,"Segoe UI",sans-serif;
       display:flex;min-height:100vh;align-items:center;justify-content:center;padding:20px;box-sizing:border-box}
  main{background:#1b1b21;border-radius:28px;padding:28px;max-width:420px;width:100%;box-sizing:border-box}
  h1{font-size:24px;margin:0 0 8px} p{color:#b8b3a7;line-height:1.5;margin:0 0 16px}
  label{display:block;font-size:13px;color:#b8b3a7;margin:14px 0 6px}
  input[type=email],input[type=password]{width:100%;box-sizing:border-box;background:#26262e;color:#f4f1ea;
    border:0;border-radius:14px;padding:13px 14px;font-size:16px}
  button{width:100%;margin-top:20px;background:#f4f1ea;color:#101014;border:0;border-radius:999px;
    padding:14px;font-size:16px;font-weight:600;cursor:pointer}
  .erro{background:#3a2226;color:#ffb4ab;border-radius:14px;padding:12px 14px;margin-bottom:8px}
  .nota{font-size:13px;margin-top:16px}
</style></head><body><main>
<h1>Conectar ${escapeHtml(label)} ao Catfy</h1>
<p>Entre com a sua conta Catfy para autorizar. Ao conectar, o ${escapeHtml(label)}
entra com todas as capacidades padrão: tocar, pausar, playlists, busca,
biblioteca, histórico e estatísticas. Você pode revogar quando quiser em
Ajustes &gt; Assistentes, sem afetar os outros assistentes.</p>
${errorMessage ? `<div class="erro">${escapeHtml(errorMessage)}</div>` : ""}
<form method="post" action="authorize">
${hidden("client_id", params.clientId)}
${hidden("redirect_uri", params.redirectUri)}
${hidden("state", params.state)}
${hidden("code_challenge", params.codeChallenge)}
${hidden("code_challenge_method", "S256")}
${hidden("scope", params.scope)}
${hidden("resource", params.resource)}
${hidden("response_type", "code")}
<label for="email">E-mail da conta Catfy</label>
<input id="email" name="email" type="email" autocomplete="username" required>
<label for="password">Senha</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Autorizar conexão</button>
</form>
<p class="nota">A senha vai direto para o servidor da sua conta Catfy e
nunca é guardada aqui. Assistente nenhum recebe a sua senha.</p>
</main></body></html>`;
  return new Response(html, {
    status: errorMessage ? 401 : 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy":
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https:; base-uri 'none'",
      "X-Content-Type-Options": "nosniff",
      "X-Catfy-Oauth-Build": FUNCTION_BUILD,
    },
  });
}

async function validateAuthorize(
  env: SupabaseEnv,
  params: AuthorizeParams,
  responseType: string,
  challengeMethod: string,
): Promise<{ client: OAuthClient } | { response: Response }> {
  const client = await loadClient(env, params.clientId);
  if (!client) {
    return {
      response: oauthError("invalid_client", "Cliente não registrado.", 401),
    };
  }
  if (!client.redirect_uris.includes(params.redirectUri)) {
    return {
      response: oauthError(
        "invalid_request",
        "redirect_uri não confere com o registro do cliente.",
      ),
    };
  }
  if (responseType !== "code") {
    return {
      response: redirectWithError(
        params,
        "unsupported_response_type",
        "Só response_type=code é suportado.",
      ),
    };
  }
  if (
    challengeMethod !== "S256" ||
    !/^[A-Za-z0-9\-_]{43,128}$/.test(params.codeChallenge)
  ) {
    return {
      response: redirectWithError(
        params,
        "invalid_request",
        "PKCE S256 é obrigatório.",
      ),
    };
  }
  const scopes = params.scope.split(/\s+/).filter(Boolean);
  if (scopes.length > 0 && !scopes.includes(SCOPE)) {
    return {
      response: redirectWithError(
        params,
        "invalid_scope",
        `Escopo suportado: ${SCOPE}.`,
      ),
    };
  }
  const resource = params.resource.replace(/\/+$/, "");
  if (resource && resource !== mcpResourceOf(env)) {
    return {
      response: redirectWithError(
        params,
        "invalid_target",
        "resource não é o servidor MCP do Catfy.",
      ),
    };
  }
  return { client };
}

// Freio simples de tentativas de login por e-mail+IP (memória da
// instância; abuso óbvio, não garantia global).
const loginAttempts = new Map<string, { windowStart: number; count: number }>();
function loginRateLimited(key: string): boolean {
  const now = Date.now();
  const bucket = loginAttempts.get(key);
  if (!bucket || now - bucket.windowStart >= 10 * 60_000) {
    loginAttempts.set(key, { windowStart: now, count: 1 });
    return false;
  }
  bucket.count += 1;
  return bucket.count > 10;
}

async function verifyCatfyLogin(
  env: SupabaseEnv,
  email: string,
  password: string,
): Promise<string | null> {
  const res = await fetch(`${env.url}/auth/v1/token?grant_type=password`, {
    method: "POST",
    headers: {
      apikey: env.publishableKey,
      "Content-Type": "application/json",
      "User-Agent": `catfy-oauth/${FUNCTION_VERSION} (Supabase Edge Function)`,
    },
    body: JSON.stringify({ email, password }),
  });
  if (!res.ok) return null;
  const body = await res.json().catch(() => null) as
    | Record<string, unknown>
    | null;
  const user = body?.user as Record<string, unknown> | undefined;
  // Sessão do Auth descartada aqui: só o id da pessoa segue adiante.
  return typeof user?.id === "string" ? user.id : null;
}

async function handleAuthorizePost(
  env: SupabaseEnv,
  req: Request,
): Promise<Response> {
  const form = new URLSearchParams(await req.text());
  const params = readAuthorizeParams(form);
  const checked = await validateAuthorize(
    env,
    params,
    form.get("response_type") ?? "",
    form.get("code_challenge_method") ?? "",
  );
  if ("response" in checked) return checked.response;
  const client = checked.client;

  const email = (form.get("email") ?? "").trim().toLowerCase();
  const password = form.get("password") ?? "";
  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "";
  if (loginRateLimited(`${email}|${ip}`)) {
    return authorizePage(
      params,
      client,
      "Muitas tentativas. Aguarde alguns minutos e tente de novo.",
    );
  }
  const userId = email && password
    ? await verifyCatfyLogin(env, email, password)
    : null;
  if (!userId) {
    return authorizePage(
      params,
      client,
      "E-mail ou senha não conferem. Confira e tente de novo.",
    );
  }

  // Concessão ativa por (usuário, cliente): reconectar reusa a mesma
  // conexão listada no aplicativo.
  let grant = await selectOne(
    env,
    `oauth_grants?user_id=eq.${encodeURIComponent(userId)}` +
      `&client_id=eq.${encodeURIComponent(client.client_id)}` +
      `&revoked_at=is.null&select=id&limit=1`,
  );
  if (!grant) {
    grant = await insertRow(env, "oauth_grants", {
      user_id: userId,
      client_id: client.client_id,
      assistant: client.assistant,
      scope: SCOPE,
      last_used_at: new Date().toISOString(),
    });
  }
  if (!grant || typeof grant.id !== "string") {
    return authorizePage(
      params,
      client,
      "A conexão ainda não está ativa no servidor. Tente mais tarde.",
    );
  }

  const code = randomToken("catfy_code_", 32);
  const inserted = await insertRow(env, "oauth_authorization_codes", {
    code_hash: await sha256Hex(code),
    client_id: client.client_id,
    user_id: userId,
    grant_id: grant.id,
    redirect_uri: params.redirectUri,
    code_challenge: params.codeChallenge,
    code_challenge_method: "S256",
    scope: SCOPE,
    resource: mcpResourceOf(env),
    expires_at: new Date(Date.now() + CODE_TTL_MINUTES * 60_000).toISOString(),
  });
  if (!inserted) {
    return authorizePage(
      params,
      client,
      "A conexão ainda não está ativa no servidor. Tente mais tarde.",
    );
  }
  const target = new URL(params.redirectUri);
  target.searchParams.set("code", code);
  if (params.state) target.searchParams.set("state", params.state);
  return new Response(null, {
    status: 302,
    headers: { Location: target.toString(), "Cache-Control": "no-store" },
  });
}

// ------------------------------------------------------------------- token

async function issueTokens(
  env: SupabaseEnv,
  client: OAuthClient,
  userId: string,
  grantId: string,
  familyId?: string,
): Promise<Response> {
  const accessToken = randomToken("catfy_oauth_", 32);
  const accessExpires = new Date(Date.now() + ACCESS_TTL_SECONDS * 1000);
  const accessRow = await insertRow(env, "mcp_tokens", {
    user_id: userId,
    name: client.client_name ||
      (ASSISTANT_LABEL[client.assistant] ?? "Assistente"),
    assistant: client.assistant,
    kind: "oauth",
    oauth_client_id: client.client_id,
    oauth_grant_id: grantId,
    token_hash: await sha256Hex(accessToken),
    scopes: ["padrao"],
    expires_at: accessExpires.toISOString(),
  });
  if (!accessRow) {
    return oauthError("server_error", "Não foi possível emitir o token.", 503);
  }
  let refreshToken: string | undefined;
  let refreshId: string | undefined;
  if (client.grant_types.includes("refresh_token")) {
    refreshToken = randomToken("catfy_refresh_", 32);
    const refreshRow = await insertRow(env, "oauth_refresh_tokens", {
      token_hash: await sha256Hex(refreshToken),
      client_id: client.client_id,
      user_id: userId,
      grant_id: grantId,
      ...(familyId ? { family_id: familyId } : {}),
      scope: SCOPE,
      resource: mcpResourceOf(env),
      expires_at: new Date(
        Date.now() + REFRESH_TTL_DAYS * 24 * 3600_000,
      ).toISOString(),
    });
    if (!refreshRow) {
      return oauthError(
        "server_error",
        "Não foi possível emitir o token de renovação.",
        503,
      );
    }
    refreshId = typeof refreshRow.id === "string" ? refreshRow.id : undefined;
  }
  await patchRows(env, `oauth_grants?id=eq.${grantId}`, {
    last_used_at: new Date().toISOString(),
  });
  const response = jsonResponse({
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: ACCESS_TTL_SECONDS,
    ...(refreshToken ? { refresh_token: refreshToken } : {}),
    scope: SCOPE,
  });
  // Id interno do refresh novo, só para a rotação marcar replaced_by.
  if (refreshId) response.headers.set("x-catfy-refresh-id", refreshId);
  return response;
}

async function handleToken(
  env: SupabaseEnv,
  req: Request,
): Promise<Response> {
  const raw = await req.text();
  let form: URLSearchParams;
  if ((req.headers.get("content-type") ?? "").includes("application/json")) {
    try {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      form = new URLSearchParams(
        Object.entries(parsed)
          .filter(([, v]) => typeof v === "string")
          .map(([k, v]) => [k, v as string]),
      );
    } catch {
      return oauthError("invalid_request", "Corpo inválido.");
    }
  } else {
    form = new URLSearchParams(raw);
  }
  const client = await authenticateClient(env, req, form);
  if (!client) {
    return oauthError("invalid_client", "Cliente não autenticado.", 401);
  }
  const grantType = form.get("grant_type") ?? "";

  if (grantType === "authorization_code") {
    const code = form.get("code") ?? "";
    const verifier = form.get("code_verifier") ?? "";
    const redirectUri = form.get("redirect_uri") ?? "";
    if (!code.startsWith("catfy_code_")) {
      return oauthError("invalid_grant", "Código inválido.");
    }
    const row = await selectOne(
      env,
      `oauth_authorization_codes?code_hash=eq.${
        encodeURIComponent(await sha256Hex(code))
      }&select=client_id,user_id,grant_id,redirect_uri,code_challenge,` +
        `expires_at,used_at&limit=1`,
    );
    if (
      !row || row.client_id !== client.client_id || row.used_at ||
      Date.parse(String(row.expires_at)) <= Date.now() ||
      row.redirect_uri !== redirectUri
    ) {
      return oauthError("invalid_grant", "Código inválido ou expirado.");
    }
    if (!(await pkceMatches(verifier, String(row.code_challenge)))) {
      return oauthError("invalid_grant", "code_verifier não confere.");
    }
    // Uso único: marca antes de emitir; corrida perde aqui.
    const claimed = await restRequest(
      env,
      `oauth_authorization_codes?code_hash=eq.${
        encodeURIComponent(await sha256Hex(code))
      }&used_at=is.null`,
      {
        method: "PATCH",
        headers: { Prefer: "return=representation" },
        body: JSON.stringify({ used_at: new Date().toISOString() }),
      },
    );
    const claimedRows = claimed.ok
      ? await claimed.json().catch(() => null)
      : null;
    if (!Array.isArray(claimedRows) || claimedRows.length === 0) {
      return oauthError("invalid_grant", "Código já utilizado.");
    }
    const grant = await selectOne(
      env,
      `oauth_grants?id=eq.${row.grant_id}&revoked_at=is.null&select=id&limit=1`,
    );
    if (!grant) return oauthError("invalid_grant", "Conexão revogada.");
    return issueTokens(
      env,
      client,
      String(row.user_id),
      String(row.grant_id),
    );
  }

  if (grantType === "refresh_token") {
    const refresh = form.get("refresh_token") ?? "";
    if (!refresh.startsWith("catfy_refresh_")) {
      return oauthError("invalid_grant", "Refresh token inválido.");
    }
    const row = await selectOne(
      env,
      `oauth_refresh_tokens?token_hash=eq.${
        encodeURIComponent(await sha256Hex(refresh))
      }&select=id,client_id,user_id,grant_id,family_id,expires_at,` +
        `revoked_at,replaced_by&limit=1`,
    );
    if (!row || row.client_id !== client.client_id) {
      return oauthError("invalid_grant", "Refresh token inválido.");
    }
    if (row.revoked_at) {
      // Reuso de refresh já rotacionado = possível vazamento: revoga
      // a concessão inteira (trigger derruba access/refresh).
      if (row.replaced_by) {
        await patchRows(env, `oauth_grants?id=eq.${row.grant_id}`, {
          revoked_at: new Date().toISOString(),
        });
      }
      return oauthError("invalid_grant", "Refresh token revogado.");
    }
    if (Date.parse(String(row.expires_at)) <= Date.now()) {
      return oauthError("invalid_grant", "Refresh token expirado.");
    }
    const grant = await selectOne(
      env,
      `oauth_grants?id=eq.${row.grant_id}&revoked_at=is.null&select=id&limit=1`,
    );
    if (!grant) return oauthError("invalid_grant", "Conexão revogada.");
    const response = await issueTokens(
      env,
      client,
      String(row.user_id),
      String(row.grant_id),
      String(row.family_id),
    );
    if (response.status === 200) {
      const newId = response.headers.get("x-catfy-refresh-id");
      response.headers.delete("x-catfy-refresh-id");
      await patchRows(env, `oauth_refresh_tokens?id=eq.${row.id}`, {
        revoked_at: new Date().toISOString(),
        last_used_at: new Date().toISOString(),
        ...(newId ? { replaced_by: newId } : {}),
      });
    }
    return response;
  }

  return oauthError(
    "unsupported_grant_type",
    "grant_type suportado: authorization_code ou refresh_token.",
  );
}

// ----------------------------------------------------------------- revogar

async function handleRevoke(
  env: SupabaseEnv,
  req: Request,
): Promise<Response> {
  const form = new URLSearchParams(await req.text());
  const token = form.get("token") ?? "";
  // RFC 7009: resposta é 200 mesmo para token desconhecido.
  if (token.startsWith("catfy_oauth_") || token.startsWith("catfy_mcp_")) {
    await patchRows(
      env,
      `mcp_tokens?token_hash=eq.${encodeURIComponent(await sha256Hex(token))}`,
      { revoked_at: new Date().toISOString() },
    );
  } else if (token.startsWith("catfy_refresh_")) {
    const row = await selectOne(
      env,
      `oauth_refresh_tokens?token_hash=eq.${
        encodeURIComponent(await sha256Hex(token))
      }&select=grant_id&limit=1`,
    );
    if (row?.grant_id) {
      // Revogar o refresh encerra a conexão (trigger derruba o resto).
      await patchRows(env, `oauth_grants?id=eq.${row.grant_id}`, {
        revoked_at: new Date().toISOString(),
      });
    }
  }
  return jsonResponse({});
}

// ------------------------------------------------------------------- rotas

Deno.serve(async (req: Request): Promise<Response> => {
  try {
    return await routeOAuth(req);
  } catch {
    // Banco/Auth inacessível vira 503 honesto, nunca página quebrada
    // nem detalhe interno para o cliente.
    console.error("catfy-oauth falhou: dependência inacessível");
    return oauthError(
      "server_error",
      "Servidor Catfy temporariamente indisponível.",
      503,
    );
  }
});

async function routeOAuth(req: Request): Promise<Response> {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }
  const env = supabaseEnv();
  if (!env) {
    return oauthError(
      "server_error",
      "Servidor Catfy ainda não configurado.",
      503,
    );
  }
  const url = new URL(req.url);
  const marker = "/catfy-oauth";
  const idx = url.pathname.indexOf(marker);
  const path = idx >= 0
    ? url.pathname.slice(idx + marker.length).replace(/\/+$/, "") || "/"
    : url.pathname.replace(/\/+$/, "") || "/";

  if (
    req.method === "GET" &&
    (path === "/" ||
      path === "/.well-known/oauth-authorization-server" ||
      path === "/.well-known/openid-configuration")
  ) {
    return jsonResponse(authorizationServerMetadata(env));
  }
  if (req.method === "POST" && path === "/register") {
    return handleRegister(env, req);
  }
  if (req.method === "GET" && path === "/authorize") {
    const params = readAuthorizeParams(url.searchParams);
    const checked = await validateAuthorize(
      env,
      params,
      url.searchParams.get("response_type") ?? "",
      url.searchParams.get("code_challenge_method") ?? "",
    );
    if ("response" in checked) return checked.response;
    return authorizePage(params, checked.client);
  }
  if (req.method === "POST" && path === "/authorize") {
    return handleAuthorizePost(env, req);
  }
  if (req.method === "POST" && path === "/token") {
    return handleToken(env, req);
  }
  if (req.method === "POST" && path === "/revoke") {
    return handleRevoke(env, req);
  }
  return oauthError("invalid_request", "Rota OAuth desconhecida.", 404);
}
