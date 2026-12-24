import html
from collections import Counter
from pathlib import Path

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "INFO", "UNKNOWN"]
SEVERITY_LABEL = {"CRITICAL": "Crítico", "HIGH": "Alto", "MEDIUM": "Médio", "LOW": "Baixo",
                   "NEGLIGIBLE": "Insignificante", "INFO": "Informativo", "UNKNOWN": "Desconhecido"}
SEVERITY_COLOR = {"CRITICAL": "#ff6b6b", "HIGH": "#ff9f55", "MEDIUM": "#f4d35e",
                   "LOW": "#6ea8fe", "NEGLIGIBLE": "#8a94a1", "INFO": "#8a94a1", "UNKNOWN": "#8a94a1"}
MAX_FILE_BYTES = 2_000_000
MAX_LINE_CHARS = 400
MAX_SNIPPETS = 3
MAX_LOCATIONS = 50


def _bases(run):
    out = []
    for b in (run.source_dir(), run.target if run.kind == "dir" else None,
              run.firmware_root, run.code, run.target.parent):
        if b and b not in out:
            out.append(Path(b))
    return out


def _resolve(local, bases):
    if not local:
        return None, None
    path_part, sep, tail = local.rpartition(":")
    if sep and tail.isdigit():
        line = int(tail)
    else:
        path_part, line = local, None
    p = Path(path_part)
    for c in ([p] if p.is_absolute() else []) + [b / path_part for b in bases]:
        try:
            if c.is_file():
                return c, line
        except OSError:
            pass
    return None, line


def _is_text(path, probe=8192):
    try:
        return b"\0" not in path.open("rb").read(probe)
    except OSError:
        return False


class SnippetCache:
    def __init__(self, bases):
        self.bases, self.cache = bases, {}

    def get(self, local, context):
        path, line = _resolve(local, self.bases)
        if not path or not line:
            return None, path
        if path not in self.cache:
            try:
                ok = path.stat().st_size <= MAX_FILE_BYTES and _is_text(path)
                self.cache[path] = path.read_text(errors="replace").splitlines() if ok else None
            except OSError:
                self.cache[path] = None
        lines = self.cache[path]
        if not lines or not (1 <= line <= len(lines)):
            return None, path
        i, j = max(1, line - context), min(len(lines), line + context)
        rows = []
        for n in range(i, j + 1):
            text = lines[n - 1]
            if len(text) > MAX_LINE_CHARS:
                text = text[:MAX_LINE_CHARS] + " […]"
            rows.append({"n": n, "texto": text, "alvo": n == line})
        return rows, path


def _esc(v):
    return html.escape(str(v), quote=True)


def _severity_rank(sev):
    return SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER)


def _code_block(rows):
    body = "\n".join(
        f'<div class="ln{" alvo" if r["alvo"] else ""}">'
        f'<span class="n">{r["n"]}</span><span class="t">{_esc(r["texto"]) or " "}</span></div>'
        for r in rows)
    return f'<pre class="code">{body}</pre>'


def _group(findings):
    groups = {}
    for f in findings:
        key = (f["severidade"], f["ferramenta"], f["titulo"])
        groups.setdefault(key, []).append(f)
    return list(groups.items())


def _snippet(local, cache, context, run_root):
    rows, path = cache.get(local, context)
    if not rows:
        return ""
    try:
        shown = path.relative_to(run_root)
    except ValueError:
        shown = path
    line = next(r["n"] for r in rows if r["alvo"])
    return f'<div class="snippet"><div class="snippet-path">{_esc(shown)}:{line}</div>{_code_block(rows)}</div>'


def _origin_block(local, o):
    from .origem import LABEL
    steps = "".join(f'<li><code>{_esc(s["local"])}</code> <code>{_esc(s["codigo"])}</code></li>' for s in o["passos"])
    return f'<h3>Origem em {_esc(local)}: {LABEL[o["classe"]]} ({_esc(o["metodo"])})</h3><ul class="sig">{steps}</ul>'


def _finding_card(key, items_, cache, context, run_root):
    from .origem import LABEL, RANK
    locals_ = [f.get("local", "") for f in items_]
    origins = {f.get("local", ""): f["origem"] for f in items_ if "origem" in f}
    ranked = sorted(origins.items(), key=lambda x: RANK.index(x[1]["classe"]))
    chip = f'<span class="tool">Origem: {LABEL[ranked[0][1]["classe"]]}</span>' if ranked else ""
    severity, tool, title = key
    sev = severity if severity in SEVERITY_ORDER else "UNKNOWN"
    total, places = len(locals_), Counter(x for x in locals_ if x)
    first = next(iter(places), "")
    where = _esc(first) or '<span class="dim">—</span>'
    if len(places) > 1:
        where += f" e mais {len(places) - 1}"
    count = f'<span class="count">{total}×</span>' if total > 1 else ""

    snippets = []
    for local in places:
        if code := _snippet(local, cache, context, run_root):
            snippets.append(code)
            if len(snippets) == MAX_SNIPPETS:
                break
    body = "".join(snippets) or '<p class="dim">Sem trecho de código para este achado.</p>'

    body += "".join(_origin_block(*x) for x in ranked[:MAX_SNIPPETS])

    if len(places) > 1:
        items = "".join(f'<li><code>{_esc(x)}</code>{f" ({n}×)" if n > 1 else ""}</li>'
                        for x, n in list(places.items())[:MAX_LOCATIONS])
        if len(places) > MAX_LOCATIONS:
            items += f"<li>+ {len(places) - MAX_LOCATIONS} locais (ver report.json)</li>"
        body += f'<h3>Locais ({len(places)})</h3><ul class="sig">{items}</ul>'

    open_attr = " open" if sev in ("CRITICAL", "HIGH") else ""
    search = _esc(" ".join([tool, title, *places, *(LABEL[o["classe"]] for o in origins.values())]).lower())
    return f'''<details class="finding sev-{sev}" style="--c:{SEVERITY_COLOR[sev]}"{open_attr} data-sev="{sev}"
        data-text="{search}">
      <summary>
        <span class="badge">{SEVERITY_LABEL[sev]}</span>
        <span class="tool">{_esc(tool)}</span>
        <span class="title">{_esc(title)}</span>
        {count}
        {chip}
        <span class="where">{where}</span>
      </summary>
      <div class="finding-body">{body}</div>
    </details>'''


def build(run, info, hard, status, findings):
    args = run.args
    context = getattr(args, "html_context", 4)
    max_items = getattr(args, "html_max_findings", 300)
    ordered = sorted(findings, key=lambda f: _severity_rank(f.get("severidade", "UNKNOWN")))
    groups = _group(ordered)
    shown, rest = groups[:max_items], len(groups) - max_items
    cache = SnippetCache(_bases(run))

    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f["severidade"] if f["severidade"] in SEVERITY_ORDER else "UNKNOWN"] += 1
    stat_cards = "".join(
        f'<button class="stat" data-filter="{s}" style="--c:{SEVERITY_COLOR[s]}">'
        f'<span class="num">{counts[s]}</span><span class="lbl">{SEVERITY_LABEL[s]}</span></button>'
        for s in SEVERITY_ORDER if counts[s])

    info_rows = ""
    if info:
        campos = [("Tamanho", f'{info["tamanho"]:,} bytes'.replace(",", ".")), ("MD5", info["md5"]),
                  ("SHA1", info["sha1"]), ("SHA256", info["sha256"]), ("Entropia", info["entropia"])]
        info_rows = "".join(f'<div class="kv"><span>{k}</span><code>{_esc(v)}</code></div>' for k, v in campos)

    hard_rows = "".join(f'<div class="kv"><span>{_esc(k)}</span><code>{_esc(v)}</code></div>'
                         for k, v in hard.items()) if hard else ""

    fw_html = ""
    if run.kind == "firmware":
        parts = []
        if run.firmware_signatures:
            sigs = "".join(f'<li><code>{_esc(s["hex"])}</code> {_esc(s["descricao"])}</li>'
                           for s in run.firmware_signatures[:40])
            parts.append(f'<h3>Assinaturas (binwalk)</h3><ul class="sig">{sigs}</ul>')
        if run.firmware_root:
            parts.append(f'<p>Sistema de arquivos em <code>{_esc(run.firmware_root)}</code>. '
                         'Achados de SUID/gravável só valem se a extração preservou os bits originais.</p>')
            if run.firmware_binaries:
                rows = "".join(f'<tr><td><code>{_esc(b["caminho"])}</code></td><td>{b["tamanho"]:,}</td>'
                               f'<td>{"sim" if b["prioritario"] else ""}</td></tr>'.replace(",", ".", 1)
                               for b in run.firmware_binaries)
                parts.append(f'<h3>Binários ELF ({run.firmware_binaries_total} no total)</h3>'
                             f'<table class="plain"><tr><th>Binário</th><th>Tamanho</th><th>Prioritário</th></tr>'
                             f'{rows}</table>')
        else:
            parts.append('<p>Não encontrei, com confiança, a raiz de um sistema de arquivos na extração.</p>')
        fw_html = f'<section><h2>Firmware</h2>{"".join(parts)}</section>'

    ioc_html = ""
    for kind, values in info.get("iocs", {}).items() if info else []:
        if values:
            items = "".join(f"<li><code>{_esc(v)}</code></li>" for v in values[:30])
            ioc_html += f'<h3>{_esc(kind)}</h3><ul class="sig">{items}</ul>'

    exec_rows = "".join(
        f'<tr><td>{_esc(n)}</td><td class="st-{s["status"]}">{_esc(s["status"])}</td>'
        f'<td>{s.get("segundos", "")}</td><td><code>{_esc(s.get("log", ""))}</code></td></tr>'
        for n, s in status.items())

    findings_html = "".join(_finding_card(key, items_, cache, context, run.out) for key, items_ in shown)
    if not findings:
        findings_html = '<p class="dim">Nenhum achado normalizado.</p>'
    elif rest > 0:
        findings_html += f'<p class="dim">+ {rest} grupos adicionais (ver report.json).</p>'

    return TEMPLATE.format(
        titulo=_esc(run.target.name), alvo=_esc(run.target), tipo=_esc(run.kind),
        gerado=_esc(__import__("datetime").datetime.now().strftime("%Y-%m-%d %H:%M")),
        stat_cards=stat_cards,
        info_section=f'<section><h2>Identificação</h2><div class="kv-grid">{info_rows}</div></section>' if info_rows else "",
        hard_section=f'<section><h2>Proteções do binário</h2><div class="kv-grid">{hard_rows}</div></section>' if hard_rows else "",
        fw_section=fw_html,
        ioc_section=f'<section><h2>Indicadores</h2>{ioc_html}</section>' if ioc_html else "",
        findings=findings_html,
        exec_rows=exec_rows,
        total=len(findings),
        grupos=len(groups),
    )


TEMPLATE = """<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ReverseOrq — {titulo}</title>
<style>
:root {{
  --bg: #11161c; --bg2: #161c24; --border: #262e38; --text: #d7dde5; --dim: #8a94a1; --accent: #5fb3b0;
  color-scheme: dark;
}}
@media (prefers-color-scheme: light) {{
  :root {{ --bg: #f7f8fa; --bg2: #ffffff; --border: #dde2e8; --text: #1b232c; --dim: #5b6572; --accent: #0f766e; color-scheme: light; }}
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.5 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
}}
code, .mono, .code, .n, .t {{ font: 13px/1.5 ui-monospace, "SFMono-Regular", Menlo, Consolas, "Liberation Mono", monospace; }}
main {{ max-width: 1100px; margin: 0 auto; padding: 28px 20px 60px; }}
header h1 {{ font-size: 21px; font-weight: 650; margin: 0 0 4px; }}
header .sub {{ color: var(--dim); font-size: 13px; }}
header .sub code {{ color: var(--text); }}
.stats {{ display: flex; flex-wrap: wrap; gap: 8px; margin: 20px 0 28px; }}
.stat {{
  flex: 1 1 100px; text-align: left; background: var(--bg2); border: 1px solid var(--border);
  border-left: 3px solid var(--c); border-radius: 4px; padding: 10px 12px; cursor: pointer;
  color: inherit; font: inherit;
}}
.stat .num {{ display: block; font-size: 20px; font-weight: 650; color: var(--c); }}
.stat .lbl {{ display: block; font-size: 12px; color: var(--dim); }}
.stat.off {{ opacity: .35; }}
section {{ margin: 28px 0; }}
h2 {{ font-size: 15px; font-weight: 650; border-bottom: 1px solid var(--border); padding-bottom: 6px; margin: 0 0 12px; }}
h3 {{ font-size: 13px; color: var(--dim); font-weight: 600; margin: 16px 0 6px; }}
.kv-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 6px 20px; }}
.kv {{ display: flex; justify-content: space-between; gap: 10px; border-bottom: 1px dotted var(--border); padding: 3px 0; }}
.kv span {{ color: var(--dim); }}
.kv code {{ word-break: break-all; text-align: right; }}
ul.sig {{ margin: 0; padding-left: 18px; color: var(--dim); }}
ul.sig li {{ margin: 2px 0; }}
table.plain {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
table.plain th, table.plain td {{ text-align: left; padding: 5px 8px; border-bottom: 1px solid var(--border); }}
table.plain th {{ color: var(--dim); font-weight: 600; }}
.toolbar {{ display: flex; gap: 8px; align-items: center; margin-bottom: 14px; flex-wrap: wrap; }}
.toolbar input {{
  flex: 1 1 220px; background: var(--bg2); border: 1px solid var(--border); color: var(--text);
  padding: 7px 10px; border-radius: 4px; font-size: 13px;
}}
.toolbar button {{
  background: var(--bg2); border: 1px solid var(--border); color: var(--text);
  padding: 7px 10px; border-radius: 4px; font-size: 13px; cursor: pointer;
}}
.toolbar button:hover {{ border-color: var(--accent); }}
.finding {{ background: var(--bg2); border: 1px solid var(--border); border-left: 3px solid var(--c, var(--border));
  border-radius: 4px; margin-bottom: 8px; }}
.finding summary {{
  list-style: none; cursor: pointer; padding: 9px 12px; display: flex; gap: 10px; align-items: baseline;
  flex-wrap: wrap;
}}
.finding summary::-webkit-details-marker {{ display: none; }}
.finding .badge {{ color: var(--c); border: 1px solid var(--c); border-radius: 3px; padding: 1px 6px; font-size: 11px; flex: none; }}
.finding .tool {{ color: var(--dim); font-size: 12px; flex: none; }}
.finding .title {{ font-weight: 550; }}
.finding .count {{ font-size: 12px; font-weight: 650; }}
.finding .where {{ color: var(--dim); font-size: 12px; margin-left: auto; }}
.finding-body {{ border-top: 1px solid var(--border); padding: 10px 12px; }}
.snippet + .snippet {{ margin-top: 10px; }}
.snippet-path {{ color: var(--dim); font-size: 12px; margin-bottom: 6px; }}
pre.code {{ margin: 0; overflow-x: auto; background: var(--bg); border: 1px solid var(--border); border-radius: 4px; }}
.ln {{ display: flex; padding: 0 10px; white-space: pre; }}
.ln .n {{ color: var(--dim); width: 3.2em; flex: none; text-align: right; margin-right: 12px; user-select: none; }}
.ln .t {{ white-space: pre; }}
.ln.alvo {{ background: color-mix(in srgb, var(--accent) 16%, transparent); border-left: 2px solid var(--accent); }}
.dim {{ color: var(--dim); }}
.st-ok, .st-cache {{ color: #4ade80; }}
.st-erro, .st-timeout {{ color: #ff6b6b; }}
.st-ausente, .st-pulado, .st-interrompido {{ color: var(--dim); }}
footer {{ color: var(--dim); font-size: 12px; margin-top: 40px; border-top: 1px solid var(--border); padding-top: 14px; }}
</style>
</head>
<body>
<main>
<header>
  <h1>{titulo}</h1>
  <div class="sub">Alvo <code>{alvo}</code> · tipo {tipo} · gerado em {gerado}</div>
</header>

<div class="stats" id="stats">{stat_cards}</div>

{info_section}
{hard_section}
{fw_section}

<section>
  <h2>Achados ({total} ocorrências em {grupos} grupos)</h2>
  <div class="toolbar">
    <input id="busca" type="text" placeholder="Buscar por ferramenta, título ou caminho...">
    <button id="abrirTudo">Abrir tudo</button>
    <button id="fecharTudo">Fechar tudo</button>
  </div>
  <div id="lista">{findings}</div>
</section>

{ioc_section}

<section>
  <h2>Execução</h2>
  <table class="plain">
    <tr><th>Ferramenta</th><th>Status</th><th>Tempo (s)</th><th>Log</th></tr>
    {exec_rows}
  </table>
</section>

<footer>Gerado pelo ReverseOrq. Análise estática: o alvo não foi executado.</footer>
</main>
<script>
(function() {{
  var lista = document.getElementById("lista");
  var cards = Array.prototype.slice.call(lista.querySelectorAll(".finding"));
  var ativo = null;

  document.getElementById("stats").addEventListener("click", function(e) {{
    var btn = e.target.closest(".stat");
    if (!btn) return;
    var sev = btn.getAttribute("data-filter");
    ativo = (ativo === sev) ? null : sev;
    Array.prototype.forEach.call(document.querySelectorAll(".stat"), function(s) {{
      s.classList.toggle("off", ativo && s.getAttribute("data-filter") !== ativo);
    }});
    aplicarFiltro();
  }});

  document.getElementById("busca").addEventListener("input", aplicarFiltro);
  document.getElementById("abrirTudo").addEventListener("click", function() {{
    cards.forEach(function(c) {{ if (c.style.display !== "none") c.open = true; }});
  }});
  document.getElementById("fecharTudo").addEventListener("click", function() {{
    cards.forEach(function(c) {{ c.open = false; }});
  }});

  function aplicarFiltro() {{
    var termo = document.getElementById("busca").value.trim().toLowerCase();
    cards.forEach(function(c) {{
      var okSev = !ativo || c.getAttribute("data-sev") === ativo;
      var okTexto = !termo || c.getAttribute("data-text").indexOf(termo) !== -1;
      c.style.display = (okSev && okTexto) ? "" : "none";
    }});
  }}
}})();
</script>
</body>
</html>
"""