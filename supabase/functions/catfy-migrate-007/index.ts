// =====================================================================
// Catfy — função TEMPORÁRIA de uso único para aplicar a migration
// 202612250007_catfy_admin_panel.sql (2026-12-25).
//
// Por que ela existe: o SQL Editor do painel não transportou o SQL de
// 30 KB fielmente em duas tentativas (rollback total, nada aplicado).
// Esta função busca a migration do raw de um commit imutável, confere
// o SHA-256 exato antes de executar e roda tudo numa transação única.
//
// Segurança:
// - Só POST, só com header x-migrate-token cujo SHA-256 bate com o
//   hash embutido abaixo (o token em si não está neste arquivo nem no
//   GitHub; ele vive só num arquivo local temporário de quem opera).
// - Só executa exatamente esta migration de hash fixo: nenhum SQL vem
//   do corpo do pedido e nenhum parâmetro muda o alvo.
// - Conexão direta via SUPABASE_DB_URL, variável que a plataforma de
//   Edge Functions fornece por padrão (documentação do Supabase:
//   "SUPABASE_DB_URL: The URL for your Postgres database").
//
// DEPOIS DE APLICAR: apagar esta função do painel Supabase e conferir
// que ela não responde mais. Este arquivo pode ficar no repositório
// como registro; a função PUBLICADA é que deve sumir.
// =====================================================================

import postgres from "npm:postgres@^3";

const MIGRATION_URL =
  "https://raw.githubusercontent.com/gloobalstudio/gloobal-life/" +
  "0e22c35e25f2b636acc58f221d90414ffb90549b/" +
  "supabase/migrations/202612250007_catfy_admin_panel.sql";
const MIGRATION_SHA256 =
  "01c90626505c5039ab827fbc3a24b10a1d99778bec4d86ff2dd37e452858df50";
// SHA-256 do token de uso único (o token nunca entra neste arquivo).
const TOKEN_SHA256 =
  "e754c1f0c702642f2701a82634f4529cc1a00d49598e41a3a3db3ae4edfa3f44";

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

async function sha256Hex(data: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

// Comparação em tempo constante para strings de mesmo tamanho.
function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function sanitizeError(err: unknown): string {
  let message = err instanceof Error ? err.message : "erro desconhecido";
  // Nunca devolver string de conexão ou credencial que por acaso
  // apareça numa mensagem de erro do cliente Postgres.
  message = message.replace(/postgres(?:ql)?:\/\/[^\s"']+/gi, "[conexão]");
  return message.slice(0, 500);
}

Deno.serve(async (req: Request): Promise<Response> => {
  if (req.method !== "POST") {
    return json({ ok: false, error: "unauthorized" }, 401);
  }
  const token = (req.headers.get("x-migrate-token") ?? "").trim();
  if (!token) {
    return json({ ok: false, error: "unauthorized" }, 401);
  }
  const tokenHash = await sha256Hex(new TextEncoder().encode(token));
  if (!constantTimeEqual(tokenHash, TOKEN_SHA256)) {
    return json({ ok: false, error: "unauthorized" }, 401);
  }

  // Busca a migration do commit imutável e confere o hash exato dos
  // bytes recebidos. Divergiu: aborta sem tocar no banco.
  let migrationSql: string;
  try {
    const res = await fetch(MIGRATION_URL);
    if (!res.ok) {
      return json(
        { ok: false, error: `download da migration falhou: HTTP ${res.status}` },
        500,
      );
    }
    const bytes = new Uint8Array(await res.arrayBuffer());
    const actualHash = await sha256Hex(bytes);
    if (!constantTimeEqual(actualHash, MIGRATION_SHA256)) {
      return json(
        { ok: false, error: "hash da migration divergiu; nada foi executado" },
        500,
      );
    }
    migrationSql = new TextDecoder().decode(bytes);
  } catch (err) {
    return json({ ok: false, error: sanitizeError(err) }, 500);
  }

  const dbUrl = Deno.env.get("SUPABASE_DB_URL");
  if (!dbUrl) {
    return json(
      { ok: false, error: "SUPABASE_DB_URL ausente no ambiente da função" },
      500,
    );
  }

  const sql = postgres(dbUrl, {
    prepare: false,
    max: 1,
    connect_timeout: 15,
    idle_timeout: 5,
  });
  try {
    const verification = await sql.begin(async (tx) => {
      // .simple(): protocolo simples do Postgres, o único que aceita
      // vários comandos numa chamada (a migration inteira).
      await tx.unsafe(migrationSql).simple();
      const rows = await tx`
        select
          (select count(*)::int from auth.users) as users,
          (select count(*)::int from public.profiles) as profiles,
          (select count(*)::int from public.user_profile_tags) as tags,
          (
            select relrowsecurity and relforcerowsecurity
            from pg_class
            where oid = 'public.user_profile_tags'::regclass
          ) as tag_table_rls,
          exists (
            select 1
            from pg_proc p
            join pg_namespace n on n.oid = p.pronamespace
            where n.nspname = 'public'
              and p.proname = 'catfy_profile_tag'
          ) as profile_tag_function_exists
      `;
      return rows[0];
    });
    return json({
      ok: true,
      users: verification.users,
      profiles: verification.profiles,
      tags: verification.tags,
      tag_table_rls: verification.tag_table_rls === true,
      profile_tag_function_exists:
        verification.profile_tag_function_exists === true,
    });
  } catch (err) {
    // sql.begin faz rollback da transação inteira em qualquer erro:
    // ou a migration entra completa, ou nada muda.
    return json({ ok: false, error: sanitizeError(err) }, 500);
  } finally {
    await sql.end({ timeout: 5 }).catch(() => {});
  }
});
