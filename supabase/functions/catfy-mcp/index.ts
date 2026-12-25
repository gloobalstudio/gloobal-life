// =====================================================================
// Catfy — Edge Function MCP (Supabase / Deno), sem dependências externas
// =====================================================================
// ESTADO: código pronto para republicar no projeto Supabase separado
// do Catfy (São Paulo), com verify_jwt=false. O projeto do Gloobal
// Life não deve ser usado. NÃO existe segredo manual CATFY_MCP_TOKEN:
// cada usuário apresenta o próprio token revogável e o banco guarda
// somente o hash dele.
//
// O que ela faz, honestamente:
//   * Expõe as ferramentas MCP do Catfy por Streamable HTTP
//     (JSON-RPC 2.0, sem estado, sem SSE): initialize, ping,
//     tools/list e tools/call — os mesmos nomes/ações já definidos no
//     aplicativo (McpTools.kt / AgentCommands.kt).
//   * Autentica pelo token revogável do usuário no cabeçalho de
//     autorização, comparando só o SHA-256 guardado em
//     public.mcp_tokens. Aceita os dois caminhos, separados por
//     assistente: token manual gerado no aplicativo (catfy_mcp_,
//     um ativo por Claude/Muse/GPT) e access token OAuth
//     (catfy_oauth_, emitido pela função catfy-oauth). O token puro
//     nunca é gravado nem logado.
//   * Conectar já entra com TODAS as capacidades padrão, sem
//     permissão separada nem escopo: a segurança é o token revogável
//     da própria conta.
//   * tools/call de ação NÃO toca música nenhuma: enfileira o
//     comando em public.mcp_commands com expiração de 10 minutos.
//     Quem executa é o aplicativo no aparelho, ao consumir a fila. A
//     resposta diz isso ("enfileirado", nunca "tocando").
//   * Consultas (tocando agora, biblioteca, histórico, estatísticas)
//     respondem pelo ÚLTIMO ESTADO SINCRONIZADO da conta nas tabelas,
//     nunca por leitura ao vivo do celular.
//
// OAuth (GPT/Claude/Muse colando só a URL https deste MCP):
//   * GET .../catfy-mcp/.well-known/oauth-protected-resource devolve
//     os metadados do recurso (RFC 9728) apontando para o emissor
//     .../catfy-oauth; o 401 anuncia a descoberta para o cliente
//     encontrar o servidor de autorização sozinho.
//     resource_metadata para o cliente descobrir sozinho.
//   * O servidor de autorização é a função catfy-oauth (descoberta,
//     registro dinâmico, authorize com PKCE, token, refresh, revoke).
//   * Pré-requisito: migration 202612250002 aplicada e as duas
//     funções publicadas; sem isso, o caminho OAuth não entra no ar
//     (o token manual antigo continua aceito pelo select de reserva).
//
// Limitações declaradas:
//   * Sem SSE/streaming: GET responde 405. Notificações do servidor
//     para o cliente não existem nesta versão.
//   * Limite de taxa é por instância (memória local da função): freia
//     abuso óbvio, não é uma garantia global.
//   * CORS aberto (*) porque a autenticação é por token no cabeçalho,
//     sem cookies; nenhum dado é devolvido sem token válido.
//
// Variáveis de ambiente (injetadas automaticamente pelo Supabase nas
// Edge Functions; não criar segredo manual com estes nomes):
//   SUPABASE_URL, SUPABASE_SECRET_KEYS (JSON de chaves secretas novas)
//   SUPABASE_SECRET_KEY (singular, reserva local/CLI)
//   SUPABASE_SERVICE_ROLE_KEY (legado, só como reserva)
// A chave secreta ignora RLS — por isso ela vive só aqui, no servidor,
// e JAMAIS pode ir para o aplicativo. Nas chamadas internas ao
// PostgREST a chave vai nos dois cabeçalhos: apikey e
// Authorization: Bearer <serviceKey>. Ignorar RLS não ignora GRANT:
// a migration
// concede explicitamente ao service_role as tabelas usadas aqui.
// =====================================================================

const FUNCTION_VERSION = "0.2.0";
const FUNCTION_BUILD = "2026-12-25-assistants-oauth-1";
const PROTOCOL_VERSION = "2025-03-26";
const COMMAND_TTL_MINUTES = 10;
const RATE_LIMIT_PER_MINUTE = 30;

type ToolDef = {
  name: string;
  description: string;
  action: string;
  needsQuery: boolean;
};

// Mesmos nomes/ações do aplicativo (McpTools.kt) — um contrato só.
const TOOLS: ToolDef[] = [
  { name: "tocar_musica", description: "Enfileira tocar uma música pelo nome.", action: "play", needsQuery: true },
  { name: "tocar_artista", description: "Enfileira tocar músicas de um artista pelo nome.", action: "play_artist", needsQuery: true },
  { name: "tocar_album", description: "Enfileira tocar um álbum pelo nome.", action: "play_album", needsQuery: true },
  { name: "tocar_playlist", description: "Enfileira tocar uma playlist pelo nome.", action: "play_playlist", needsQuery: true },
  { name: "pausar", description: "Enfileira pausar a música atual.", action: "pause", needsQuery: false },
  { name: "continuar", description: "Enfileira continuar a música pausada.", action: "resume", needsQuery: false },
  { name: "proxima_musica", description: "Enfileira pular para a próxima música da fila.", action: "next", needsQuery: false },
  { name: "musica_anterior", description: "Enfileira voltar para a música anterior da fila.", action: "previous", needsQuery: false },
  { name: "curtir_atual", description: "Enfileira curtir a música que está tocando.", action: "like", needsQuery: false },
  { name: "descurtir_atual", description: "Enfileira remover a curtida da música atual.", action: "unlike", needsQuery: false },
  { name: "adicionar_a_fila", description: "Enfileira adicionar uma música ao fim da fila.", action: "queue_add", needsQuery: true },
  { name: "tocar_a_seguir", description: "Enfileira colocar uma música para tocar a seguir.", action: "queue_next", needsQuery: true },
  { name: "criar_playlist", description: "Enfileira criar uma playlist com o nome informado.", action: "create_playlist", needsQuery: true },
  { name: "adicionar_a_playlist", description: "Enfileira adicionar música a uma playlist. Consulta: 'playlist | música'.", action: "playlist_add", needsQuery: true },
  { name: "buscar", description: "Enfileira abrir a busca do Catfy com a consulta.", action: "search", needsQuery: true },
  { name: "tocando_agora", description: "Consulta a última faixa sincronizada da conta (não é leitura ao vivo do celular).", action: "now_playing", needsQuery: false },
  { name: "ver_biblioteca", description: "Consulta curtidas e playlists sincronizadas da conta.", action: "library", needsQuery: false },
  { name: "ver_historico", description: "Consulta o histórico de escuta sincronizado.", action: "history", needsQuery: false },
  { name: "ver_estatisticas", description: "Consulta estatísticas de escuta sincronizadas.", action: "stats", needsQuery: false },
];

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers":
    "authorization, content-type, mcp-protocol-version, mcp-session-id",
  "Access-Control-Expose-Headers":
    "mcp-protocol-version, x-catfy-mcp-build",
  "X-Catfy-Mcp-Build": FUNCTION_BUILD,
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...CORS_HEADERS, "Content-Type": "application/json" },
  });
}

function rpcError(
  id: unknown,
  code: number,
  message: string,
  status = 200,
): Response {
  return jsonResponse(
    { jsonrpc: "2.0", id: id ?? null, error: { code, message } },
    status,
  );
}

function rpcResult(id: unknown, result: unknown): Response {
  return jsonResponse({ jsonrpc: "2.0", id: id ?? null, result });
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text),
  );
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

type McpTokenRow = {
  id: string;
  user_id: string;
  expires_at: string | null;
  revoked_at: string | null;
  assistant?: string | null;
  kind?: string | null;
  oauth_grant_id?: string | null;
};

// Limite de taxa simples por token, em memória da instância.
const rateBuckets = new Map<string, { windowStart: number; count: number }>();
function rateLimited(tokenId: string): boolean {
  const now = Date.now();
  const bucket = rateBuckets.get(tokenId);
  if (!bucket || now - bucket.windowStart >= 60_000) {
    rateBuckets.set(tokenId, { windowStart: now, count: 1 });
    return false;
  }
  bucket.count += 1;
  return bucket.count > RATE_LIMIT_PER_MINUTE;
}

type SupabaseEnv = { url: string; serviceKey: string };

function secretKeyFromJson(raw: string | undefined): string | null {
  const value = raw?.trim();
  if (!value) return null;
  // Reserva defensiva caso a plataforma entregue a chave pura.
  if (value.startsWith("sb_secret_")) return value;
  try {
    const parsed: unknown = JSON.parse(value);
    if (typeof parsed === "string" && parsed.trim()) return parsed.trim();
    if (Array.isArray(parsed)) {
      for (const item of parsed) {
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
      return null;
    }
    if (parsed && typeof parsed === "object") {
      const record = parsed as Record<string, unknown>;
      const preferred = record.default;
      if (typeof preferred === "string" && preferred.trim()) {
        return preferred.trim();
      }
      for (const candidate of Object.values(record)) {
        if (typeof candidate === "string" && candidate.trim()) {
          return candidate.trim();
        }
        if (candidate && typeof candidate === "object") {
          const nested = candidate as Record<string, unknown>;
          for (const field of ["key", "value", "secret", "api_key"]) {
            const nestedCandidate = nested[field];
            if (typeof nestedCandidate === "string" && nestedCandidate.trim()) {
              return nestedCandidate.trim();
            }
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
  // Chave secreta nova ou JWT legado service_role. Uma publishable/anon
  // aqui faria toda autenticação falhar por RLS/grant; recusar cedo
  // transforma esse erro de configuração em 503 diagnosticável.
  if (key.startsWith("sb_secret_") || key.startsWith("eyJ")) return key;
  return null;
}

function supabaseEnv(): SupabaseEnv | null {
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

async function restRequest(
  env: SupabaseEnv,
  path: string,
  init: RequestInit,
): Promise<Response> {
  const headers = new Headers(init.headers);
  // PostgREST interno: serviceKey nos dois cabeçalhos (apikey +
  // Authorization Bearer), substituindo qualquer Authorization
  // herdado do chamador.
  headers.set("apikey", env.serviceKey);
  headers.set("Authorization", `Bearer ${env.serviceKey}`);
  headers.set("Accept", "application/json");
  // Chaves sb_secret_ são recusadas quando o User-Agent parece de
  // navegador. Identificar explicitamente esta chamada de servidor
  // evita depender do User-Agent padrão do runtime.
  headers.set("User-Agent", `catfy-mcp/${FUNCTION_VERSION} (Supabase Edge Function)`);
  if (!headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  return fetch(`${env.url}/rest/v1/${path}`, {
    ...init,
    headers,
  });
}

type AuthResult =
  | { kind: "ok"; token: McpTokenRow }
  | { kind: "invalid" }
  | { kind: "unavailable" };

async function logPostgrestFailure(
  operation: string,
  res: Response,
): Promise<void> {
  // Só status e código do PostgREST: nunca token, hash, chave, URL com
  // filtro nem corpo integral. 42501 aqui normalmente é GRANT faltando
  // para service_role; PGRST205 é tabela fora do schema exposto/cache.
  let code = "sem_codigo";
  try {
    const body = (await res.clone().json()) as Record<string, unknown>;
    if (typeof body.code === "string" && /^[A-Za-z0-9_-]{1,32}$/.test(body.code)) {
      code = body.code;
    }
  } catch {
    // Mantém o diagnóstico mínimo acima.
  }
  console.error(
    `catfy-mcp ${operation} falhou no PostgREST: HTTP ${res.status} ${code}`,
  );
}

async function authenticate(
  env: SupabaseEnv,
  req: Request,
): Promise<AuthResult> {
  const header = req.headers.get("authorization") ?? "";
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  if (!match) return { kind: "invalid" };
  // Aceita aspas acidentais de configuração do cliente MCP, mas o hash
  // continua sendo exatamente o SHA-256 UTF-8 do token gerado no app.
  const token = match[1].trim().replace(/^(["'])(.*)\1$/, "$2").trim();
  const isManual = token.startsWith("catfy_mcp_");
  const isOauth = token.startsWith("catfy_oauth_");
  if ((!isManual && !isOauth) || token.length < 32) {
    return { kind: "invalid" };
  }

  const hash = await sha256Hex(token);
  const lookup = (columns: string) =>
    restRequest(
      env,
      `mcp_tokens?token_hash=eq.${encodeURIComponent(hash)}` +
        `&select=${columns}&limit=1`,
      { method: "GET" },
    );
  let res: Response;
  try {
    res = await lookup(
      "id,user_id,expires_at,revoked_at,assistant,kind,oauth_grant_id",
    );
    if (!res.ok && isManual) {
      // Reserva pré-migration 202612250002: sem as colunas novas o
      // token manual antigo continua valendo; OAuth exige a migration.
      res = await lookup("id,user_id,expires_at,revoked_at");
    }
  } catch {
    console.error("catfy-mcp autenticação falhou: PostgREST inacessível");
    return { kind: "unavailable" };
  }
  if (!res.ok) {
    await logPostgrestFailure("autenticação", res);
    return { kind: "unavailable" };
  }

  let rows: unknown;
  try {
    rows = await res.json();
  } catch {
    console.error("catfy-mcp autenticação falhou: resposta inválida do PostgREST");
    return { kind: "unavailable" };
  }
  if (!Array.isArray(rows)) return { kind: "unavailable" };
  const row = rows[0] as McpTokenRow | undefined;
  if (!row || typeof row.id !== "string" || typeof row.user_id !== "string") {
    return { kind: "invalid" };
  }
  if (row.revoked_at) return { kind: "invalid" };
  if (row.expires_at && Date.parse(row.expires_at) <= Date.now()) {
    return { kind: "invalid" };
  }
  if (isOauth && row.kind !== "oauth") return { kind: "invalid" };
  if (row.oauth_grant_id) {
    // Cinto e suspensório: o trigger da migration já revoga os
    // tokens da concessão, mas conferir a concessão aqui fecha a
    // janela de qualquer caminho que revogue só a concessão.
    try {
      const grantRes = await restRequest(
        env,
        `oauth_grants?id=eq.${encodeURIComponent(row.oauth_grant_id)}` +
          `&select=revoked_at&limit=1`,
        { method: "GET" },
      );
      if (!grantRes.ok) return { kind: "unavailable" };
      const grants = await grantRes.json().catch(() => null);
      if (!Array.isArray(grants)) return { kind: "unavailable" };
      if (grants.length === 0 || grants[0]?.revoked_at) {
        return { kind: "invalid" };
      }
    } catch {
      return { kind: "unavailable" };
    }
  }
  return { kind: "ok", token: row };
}

function toolSchema(tool: ToolDef): Record<string, unknown> {
  const properties: Record<string, unknown> = {};
  if (tool.needsQuery) {
    properties.consulta = {
      type: "string",
      description: "Consulta da ferramenta (nome, ou 'playlist | música').",
    };
  }
  return {
    name: tool.name,
    description: tool.description,
    inputSchema: {
      type: "object",
      properties,
      ...(tool.needsQuery ? { required: ["consulta"] } : {}),
      additionalProperties: false,
    },
  };
}


const QUERY_ACTIONS = new Set(["now_playing", "library", "history", "stats"]);

async function selectRows(
  env: SupabaseEnv,
  path: string,
): Promise<Record<string, unknown>[] | null> {
  let res: Response;
  try {
    res = await restRequest(env, path, { method: "GET" });
  } catch {
    console.error("catfy-mcp consulta falhou: PostgREST inacessível");
    return null;
  }
  if (!res.ok) {
    await logPostgrestFailure("consulta", res);
    return null;
  }
  const rows = await res.json().catch(() => null);
  return Array.isArray(rows) ? rows : null;
}

function trackLabel(data: unknown, ref: unknown): string {
  const d = (data ?? {}) as Record<string, unknown>;
  const track = (d.track ?? d) as Record<string, unknown>;
  const title = typeof track.title === "string" ? track.title : "";
  const artist = track.artist as Record<string, unknown> | string | undefined;
  const artistName = typeof artist === "string"
    ? artist
    : typeof artist?.name === "string" ? artist.name : "";
  if (title && artistName) return `${title} — ${artistName}`;
  return title || String(ref ?? "faixa sincronizada");
}

// Consultas pelo último estado sincronizado da conta. Sem migration/
// sync, a tabela não existe ou está vazia e a resposta diz isso —
// nunca inventa tocando agora, biblioteca, histórico ou número.
async function handleQuery(
  env: SupabaseEnv,
  token: McpTokenRow,
  id: unknown,
  tool: ToolDef,
): Promise<Response> {
  const uid = encodeURIComponent(token.user_id);
  const note = " (último estado sincronizado da conta, não leitura ao vivo do celular)";
  let text = "";
  let structured: Record<string, unknown> = { source: "synced" };
  if (tool.action === "now_playing" || tool.action === "history") {
    const limit = tool.action === "now_playing" ? 1 : 20;
    const rows = await selectRows(env,
      `listening_history?user_id=eq.${uid}&deleted_at=is.null` +
      `&select=track_ref,play_count,last_played_at,data` +
      `&order=last_played_at.desc.nullslast&limit=${limit}`);
    if (rows === null) {
      text = "Histórico sincronizado ainda indisponível: a migration/sincronização do servidor do Catfy ainda não foi aplicada.";
    } else if (rows.length === 0) {
      text = `Nada sincronizado ainda${note}.`;
    } else if (tool.action === "now_playing") {
      text = `Última faixa sincronizada: ${trackLabel(rows[0].data, rows[0].track_ref)}${note}.`;
      structured = { ...structured, last_track: trackLabel(rows[0].data, rows[0].track_ref), last_played_at: rows[0].last_played_at ?? null };
    } else {
      const items = rows.map((r) => trackLabel(r.data, r.track_ref));
      text = `Histórico sincronizado${note}:\n` + items.map((t) => `- ${t}`).join("\n");
      structured = { ...structured, history: items };
    }
  } else if (tool.action === "library") {
    const liked = await selectRows(env,
      `liked_tracks?user_id=eq.${uid}&deleted_at=is.null&select=track_ref,data&order=liked_at.desc&limit=50`);
    const playlists = await selectRows(env,
      `playlists?user_id=eq.${uid}&deleted_at=is.null&select=id,name&order=updated_at.desc&limit=50`);
    if (liked === null || playlists === null) {
      text = "Biblioteca sincronizada ainda indisponível: a migration/sincronização do servidor do Catfy ainda não foi aplicada.";
    } else {
      const likedLabels = liked.map((r) => trackLabel(r.data, r.track_ref));
      const names = playlists.map((r) => String(r.name ?? ""));
      text = `Biblioteca sincronizada${note}: ${likedLabels.length} curtida(s) mostrada(s), ${names.length} playlist(s).` +
        (names.length ? `\nPlaylists: ${names.join(", ")}` : "") +
        (likedLabels.length ? `\nCurtidas recentes:\n` + likedLabels.slice(0, 10).map((t) => `- ${t}`).join("\n") : "");
      structured = { ...structured, liked: likedLabels, playlists: names };
    }
  } else {
    const rows = await selectRows(env,
      `listening_history?user_id=eq.${uid}&deleted_at=is.null&select=play_count,completed_count&limit=1000`);
    const liked = await selectRows(env,
      `liked_tracks?user_id=eq.${uid}&deleted_at=is.null&select=id&limit=1000`);
    const playlists = await selectRows(env,
      `playlists?user_id=eq.${uid}&deleted_at=is.null&select=id&limit=1000`);
    if (rows === null || liked === null || playlists === null) {
      text = "Estatísticas sincronizadas ainda indisponíveis: a migration/sincronização do servidor do Catfy ainda não foi aplicada.";
    } else {
      const plays = rows.reduce((a, r) => a + (Number(r.play_count) || 0), 0);
      const completed = rows.reduce((a, r) => a + (Number(r.completed_count) || 0), 0);
      text = `Estatísticas sincronizadas${note}: ${plays} reprodução(ões), ${completed} concluída(s), ${liked.length} curtida(s), ${playlists.length} playlist(s).`;
      structured = { ...structured, plays, completed, liked: liked.length, playlists: playlists.length };
    }
  }
  return rpcResult(id, {
    content: [{ type: "text", text }],
    structuredContent: structured,
    isError: false,
  });
}

async function handleToolsCall(
  env: SupabaseEnv,
  token: McpTokenRow,
  id: unknown,
  params: Record<string, unknown>,
): Promise<Response> {
  const name = typeof params.name === "string" ? params.name : "";
  const tool = TOOLS.find((t) => t.name === name);
  if (!tool) return rpcError(id, -32602, `Ferramenta desconhecida: ${name}`);

  // Sem escopo/permissão separada: token válido da própria conta já
  // entra com todas as capacidades padrão.
  const args = (params.arguments ?? {}) as Record<string, unknown>;
  const query =
    typeof args.consulta === "string" ? args.consulta.trim().slice(0, 300) : "";
  if (tool.needsQuery && !query) {
    return rpcError(id, -32602, "Informe 'consulta'.");
  }

  if (rateLimited(token.id)) {
    return rpcError(id, -32002, "Muitos comandos em pouco tempo. Aguarde um minuto.");
  }

  if (QUERY_ACTIONS.has(tool.action)) {
    return handleQuery(env, token, id, tool);
  }

  const expiresAt = new Date(
    Date.now() + COMMAND_TTL_MINUTES * 60_000,
  ).toISOString();

  let insert: Response;
  try {
    insert = await restRequest(env, "mcp_commands", {
      method: "POST",
      headers: { Prefer: "return=representation" },
      body: JSON.stringify({
        user_id: token.user_id,
        token_id: token.id,
        action: tool.action,
        query,
        status: "pending",
        expires_at: expiresAt,
      }),
    });
  } catch {
    console.error("catfy-mcp fila falhou: PostgREST inacessível");
    return rpcError(id, -32603, "Não foi possível enfileirar o comando agora.");
  }
  if (!insert.ok) {
    await logPostgrestFailure("fila", insert);
    // Nunca devolver detalhe interno do banco ao cliente MCP.
    return rpcError(id, -32603, "Não foi possível enfileirar o comando agora.");
  }
  const inserted = (await insert.json()) as Array<{ id: string }>;
  const commandId = inserted[0]?.id ?? null;

  // Carimbo de último uso: melhor esforço, falha aqui não invalida o comando.
  restRequest(env, `mcp_tokens?id=eq.${token.id}`, {
    method: "PATCH",
    headers: { Prefer: "return=minimal" },
    body: JSON.stringify({ last_used_at: new Date().toISOString() }),
  }).catch(() => {});

  const text =
    `Comando enfileirado no Catfy: ${tool.name}` +
    (query ? ` "${query}"` : "") +
    `. Ele expira em ${COMMAND_TTL_MINUTES} minutos e só executa ` +
    `quando o aplicativo no aparelho consumir a fila — ainda não ` +
    `foi executado.`;

  return rpcResult(id, {
    content: [{ type: "text", text }],
    structuredContent: {
      command_id: commandId,
      action: tool.action,
      query,
      status: "pending",
      expires_at: expiresAt,
    },
    isError: false,
  });
}

function protectedResourceMetadata(env: SupabaseEnv): Record<string, unknown> {
  return {
    resource: `${env.url}/functions/v1/catfy-mcp`,
    authorization_servers: [`${env.url}/functions/v1/catfy-oauth`],
    scopes_supported: ["catfy"],
    bearer_methods_supported: ["header"],
    resource_name: "Catfy",
  };
}

Deno.serve(async (req: Request): Promise<Response> => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }
  // Descoberta OAuth (RFC 9728): pública, sem dado de conta. Clientes
  // como GPT/Claude/Muse chegam aqui pelo WWW-Authenticate do 401
  // ou pelo caminho bem conhecido sob a URL do MCP.
  const requestPath = new URL(req.url).pathname.replace(/\/+$/, "");
  if (
    req.method === "GET" &&
    (requestPath.endsWith("/.well-known/oauth-protected-resource") ||
      requestPath.endsWith("/.well-known/oauth-authorization-server"))
  ) {
    const env = supabaseEnv();
    if (!env) {
      return rpcError(null, -32603, "Servidor Catfy ainda não configurado.", 503);
    }
    if (requestPath.endsWith("/.well-known/oauth-protected-resource")) {
      return jsonResponse(protectedResourceMetadata(env));
    }
    const issuer = `${env.url}/functions/v1/catfy-oauth`;
    return jsonResponse({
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
      scopes_supported: ["catfy"],
    });
  }
  if (req.method !== "POST") {
    // Sem SSE nesta versão: clientes Streamable HTTP devem usar POST.
    return jsonResponse(
      {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32000, message: "Método não suportado; use POST." },
        // Marcador público, sem dado de conta: permite confirmar que o
        // deploy ativo é exatamente este arquivo, e não uma versão
        // divergente colada no painel.
        server: { name: "catfy-mcp", version: FUNCTION_VERSION, build: FUNCTION_BUILD },
      },
      405,
    );
  }

  const env = supabaseEnv();
  if (!env) {
    return rpcError(null, -32603, "Servidor Catfy ainda não configurado.", 500);
  }

  let body: Record<string, unknown>;
  try {
    body = (await req.json()) as Record<string, unknown>;
  } catch {
    return rpcError(null, -32700, "JSON inválido.", 400);
  }

  const id = body.id ?? null;
  const method = typeof body.method === "string" ? body.method : "";
  const params = (body.params ?? {}) as Record<string, unknown>;
  const isNotification = body.id === undefined;

  // Autenticação antes de qualquer método (inclusive initialize):
  // sem token válido, nem a lista de ferramentas é revelada. Falha
  // interna de env/PostgREST/grant é 503, nunca disfarçada de token
  // inválido: foi esse mascaramento que dificultou o diagnóstico.
  const auth = await authenticate(env, req);
  if (auth.kind === "unavailable") {
    return rpcError(
      id,
      -32603,
      "Servidor Catfy temporariamente indisponível para validar o token.",
      503,
    );
  }
  if (auth.kind === "invalid") {
    const res = rpcError(
      id,
      -32001,
      "Token MCP do Catfy ausente, inválido, expirado ou revogado.",
      401,
    );
    const envForAuth = supabaseEnv();
    const metadataUrl = envForAuth
      ? `${envForAuth.url}/functions/v1/catfy-mcp/.well-known/oauth-protected-resource`
      : "";
    res.headers.set(
      "WWW-Authenticate",
      `Bearer realm="catfy-mcp", scope="catfy"` +
        (metadataUrl ? `, resource_metadata="${metadataUrl}"` : ""),
    );
    return res;
  }
  const token = auth.token;

  switch (method) {
    case "initialize": {
      const requested =
        typeof params.protocolVersion === "string"
          ? params.protocolVersion
          : PROTOCOL_VERSION;
      return rpcResult(id, {
        // Devolve a versão pedida pelo cliente quando ela é conhecida
        // por ele; o comportamento usado aqui é o subconjunto estável
        // (initialize/ping/tools) comum às revisões recentes.
        protocolVersion: requested,
        capabilities: { tools: { listChanged: false } },
        serverInfo: {
          name: "catfy-mcp",
          version: FUNCTION_VERSION,
          build: FUNCTION_BUILD,
        },
        instructions:
          "Todas as capacidades padrão do Catfy ao conectar, sem " +
          "permissão separada. Ações enfileiram comando com expiração " +
          "de 10 minutos e o aplicativo no aparelho executa ao " +
          "consumir a fila; nunca afirme que já tocou só porque foi " +
          "enfileirado. Consultas respondem pelo último estado " +
          "sincronizado da conta, não ao vivo do celular.",
      });
    }
    case "notifications/initialized":
    case "notifications/cancelled":
      return new Response(null, { status: 202, headers: CORS_HEADERS });
    case "ping":
      return rpcResult(id, {});
    case "tools/list":
      return rpcResult(id, { tools: TOOLS.map(toolSchema) });
    case "tools/call":
      return handleToolsCall(env, token, id, params);
    default:
      if (isNotification) {
        return new Response(null, { status: 202, headers: CORS_HEADERS });
      }
      return rpcError(id, -32601, `Método desconhecido: ${method}`);
  }
});
