// Catfy — página pública do link compartilhado https.
//
// Quem tem o aplicativo abre direto pelo intent filter https do
// Android e nem vê esta página. Quem não tem (ou o navegador
// interceptou) vê: botão "Abrir no Catfy" (intent Android com
// pacote br.rabbitfi.app e reserva para o download) e botão
// "Baixar o Catfy" com o endereço de app_config.download_url
// (o mesmo link de atualização do aplicativo). Sem login, sem
// dado de conta: só o código/destino que já estava no link.
//
// Rotas:
//   GET /catfy-share/c/<CODIGO>            código curto do servidor
//   GET /catfy-share/code/<tipo>/<id>?t=   fallback offline mínimo
// verify_jwt = false (config.toml): página pública por desenho.

const CODE_RE = /^[2-9A-HJ-KM-NP-Z]{8}$/;
const TYPE_LABELS: Record<string, string> = {
  musica: "Música",
  album: "Álbum",
  playlist: "Playlist",
  podcast: "Podcast",
  artista: "Artista",
  perfil: "Perfil",
  juntos: "Ouvir juntos",
};

function esc(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

async function downloadUrl(): Promise<string> {
  const fromEnv = Deno.env.get("CATFY_DOWNLOAD_URL")?.trim() ?? "";
  if (fromEnv.startsWith("https://")) return fromEnv;
  const base = Deno.env.get("SUPABASE_URL")?.trim().replace(/\/$/, "");
  const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")?.trim();
  if (!base || !key) return "";
  try {
    const res = await fetch(
      `${base}/rest/v1/app_config?id=eq.1&select=download_url`,
      {
        headers: {
          apikey: key,
          Authorization: `Bearer ${key}`,
        },
      },
    );
    if (!res.ok) return "";
    const rows = await res.json().catch(() => []);
    const url = Array.isArray(rows) ? rows[0]?.download_url : "";
    return typeof url === "string" && url.startsWith("https://")
      ? url
      : "";
  } catch {
    return "";
  }
}

// intent:// do Chrome/Android: abre o pacote do Catfy direto e,
// sem o aplicativo, cai na página de download em vez de erro.
function androidIntentLink(appLink: string, download: string): string {
  const rest = appLink.replace(/^catfy:\/\//, "");
  const fallback = download
    ? `S.browser_fallback_url=${encodeURIComponent(download)};`
    : "";
  return `intent://${rest}#Intent;scheme=catfy;` +
    `package=br.rabbitfi.app;${fallback}end`;
}

function page(opts: {
  title: string;
  subtitle: string;
  appLink: string;
  download: string;
}): Response {
  const intentLink = androidIntentLink(opts.appLink, opts.download);
  const downloadButton = opts.download
    ? `<a class="baixar" href="${esc(opts.download)}">Baixar o Catfy</a>`
    : `<p class="aviso">O download do Catfy ainda não foi publicado neste endereço. Peça o aplicativo a quem compartilhou com você.</p>`;
  const html = `<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(opts.title)} · Catfy</title>
<meta property="og:title" content="${esc(opts.title)} · Catfy">
<meta property="og:description" content="${esc(opts.subtitle)}">
<style>
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0b0b10;color:#f5f5f7;font-family:system-ui,-apple-system,"Segoe UI",sans-serif;padding:24px;box-sizing:border-box}
  main{max-width:420px;width:100%;text-align:center}
  .gato{font-size:64px;line-height:1}
  h1{font-size:28px;margin:16px 0 6px;overflow-wrap:anywhere}
  p{color:#b9b9c4;margin:0 0 28px;overflow-wrap:anywhere}
  a{display:block;padding:16px 20px;border-radius:999px;font-weight:700;text-decoration:none;margin:0 0 12px}
  .abrir{background:#f5f5f7;color:#0b0b10}
  .baixar{background:#23232e;color:#f5f5f7}
  .aviso{font-size:14px}
</style>
</head>
<body>
<main>
  <div class="gato" aria-hidden="true">🐱</div>
  <h1>${esc(opts.title)}</h1>
  <p>${esc(opts.subtitle)}</p>
  <a class="abrir" href="${esc(intentLink)}">Abrir no Catfy</a>
  ${downloadButton}
</main>
<script>
  // Com o aplicativo instalado, tenta abrir direto uma vez; se a
  // pessoa ficar nesta página, os botões continuam aqui.
  var target = /Android/i.test(navigator.userAgent)
    ? ${JSON.stringify(intentLink)}
    : ${JSON.stringify(opts.appLink)};
  setTimeout(function(){ window.location.href = target; }, 350);
</script>
</body>
</html>`;
  return new Response(html, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

Deno.serve(async (req: Request) => {
  const url = new URL(req.url);
  const marker = "/catfy-share/";
  const at = url.pathname.indexOf(marker);
  const rest = at >= 0 ? url.pathname.slice(at + marker.length) : "";
  const parts = rest.split("/").filter(Boolean).map((part) => {
    try {
      return decodeURIComponent(part);
    } catch {
      return part;
    }
  });
  const download = await downloadUrl();

  if (parts[0] === "c" && parts.length === 2) {
    const code = parts[1].trim().toUpperCase();
    if (CODE_RE.test(code)) {
      return page({
        title: "Alguém compartilhou com você no Catfy",
        subtitle: "Música e podcasts grátis, sem anúncios.",
        appLink: `catfy://c/${code}`,
        download,
      });
    }
  }

  if (parts[0] === "code" && parts.length === 3) {
    const type = parts[1].toLowerCase();
    const id = parts[2].slice(0, 160);
    const label = TYPE_LABELS[type];
    if (label && id) {
      const name = (url.searchParams.get("t") ?? "").slice(0, 60).trim();
      const query = name ? `?t=${encodeURIComponent(name)}` : "";
      return page({
        title: name || label,
        subtitle: `${label} · compartilhado pelo Catfy`,
        appLink: `catfy://code/${type}/${encodeURIComponent(id)}${query}`,
        download,
      });
    }
  }

  return page({
    title: "Catfy",
    subtitle: "Música e podcasts grátis, sem anúncios.",
    appLink: "catfy://c/",
    download,
  });
});
