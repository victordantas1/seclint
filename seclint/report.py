"""Geração de relatórios: texto (terminal), JSON e HTML."""
import html
import json
from datetime import datetime

from .scanner import resumo

CORES = {"CRITICA": "\033[1;35m", "ALTA": "\033[1;31m", "MEDIA": "\033[1;33m",
         "BAIXA": "\033[1;36m"}
RESET = "\033[0m"
SELOS = {"APROVADO": ("Aprovado", "\033[1;32m"), "ATENCAO": ("Atenção", "\033[1;33m"),
         "REPROVADO": ("Reprovado", "\033[1;31m")}


def texto(achados, analisados, cor=True):
    r = resumo(achados)
    out = []
    for f in achados:
        c = CORES[f.severidade] if cor else ""
        rs = RESET if cor else ""
        out.append(f"{c}[{f.severidade}]{rs} {f.regra} {f.titulo}")
        out.append(f"  Local:   {f.arquivo}:{f.linha}")
        out.append(f"  Trecho:  {f.trecho}")
        out.append(f"  OWASP:   {f.owasp} | {f.cwe}")
        out.append(f"  Problema: {f.descricao}")
        out.append(f"  Correção: {f.recomendacao}")
        if f.exemplo_correcao:
            out.append(f"  Exemplo: {f.exemplo_correcao.splitlines()[0]}")
        out.append("")
    sev = ", ".join(f"{k}: {v}" for k, v in r["por_severidade"].items())
    out.append("=" * 70)
    nome_selo, cor_selo = SELOS[r["selo"]]
    if not cor:
        cor_selo = ""
    out.append(f"Arquivos analisados: {analisados} | Achados: {r['total']} | "
               f"Nota de risco: {r['nota_risco']}/100 | "
               f"Selo: {cor_selo}{nome_selo.upper()}{RESET if cor else ''}")
    out.append(f"Por severidade: {sev}")
    for cat, n in r["por_owasp"].items():
        out.append(f"  {n:>3}  {cat}")
    return "\n".join(out)


def como_json(achados, analisados):
    return json.dumps({
        "ferramenta": "SecLint",
        "gerado_em": datetime.now().isoformat(timespec="seconds"),
        "arquivos_analisados": analisados,
        "resumo": resumo(achados),
        "achados": [f.to_dict() for f in achados],
    }, ensure_ascii=False, indent=2)


def como_html(achados, analisados, alvo=""):
    """Relatório HTML autocontido. Todo dado vindo do código é escapado
    (html.escape) para que o próprio relatório não seja vulnerável a XSS."""
    e = html.escape
    r = resumo(achados)
    cards = "".join(
        f'<div class="card {k.lower()}"><b>{v}</b><span>{k}</span></div>'
        for k, v in r["por_severidade"].items()
    )
    nome_selo = SELOS[r["selo"]][0]
    owasp = "".join(f"<tr><td>{e(cat)}</td><td>{n}</td></tr>"
                    for cat, n in r["por_owasp"].items())
    linhas = []
    for f in achados:
        linhas.append(f"""
<details class="achado {f.severidade.lower()}">
  <summary><span class="sev">{e(f.severidade)}</span> <b>{e(f.regra)}</b> {e(f.titulo)}
    <code>{e(f.arquivo)}:{f.linha}</code></summary>
  <pre>{e(f.trecho)}</pre>
  <p><b>OWASP Top 10:</b> {e(f.owasp)} &middot; <b>CWE:</b> {e(f.cwe)}</p>
  <p><b>Problema:</b> {e(f.descricao)}</p>
  <p><b>Como corrigir:</b> {e(f.recomendacao)}</p>
  <pre class="fix">{e(f.exemplo_correcao)}</pre>
</details>""")
    return f"""<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<title>SecLint: relatório</title>
<style>
body{{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#1d1d1f}}
.cards{{display:flex;gap:.75rem;margin:1rem 0}}
.card{{flex:1;border-radius:8px;padding:.75rem;color:#fff;text-align:center}}
.card b{{display:block;font-size:1.8rem}}
.critica{{--c:#7b1fa2}} .alta{{--c:#c62828}} .media{{--c:#ef6c00}} .baixa{{--c:#0277bd}}
.card{{background:var(--c)}}
.achado{{border-left:5px solid var(--c);background:#f6f6f8;margin:.5rem 0;padding:.5rem 1rem;border-radius:4px}}
.sev{{background:var(--c);color:#fff;border-radius:4px;padding:0 .4rem;font-size:.8rem}}
summary{{cursor:pointer}} summary code{{float:right;color:#555}}
pre{{background:#272822;color:#f8f8f2;padding:.6rem;border-radius:4px;overflow:auto}}
pre.fix{{background:#1b3a1b}}
.veredito{{display:flex;align-items:center;gap:1.5rem;margin:1rem 0;padding:1rem;border-radius:8px;background:#f6f6f8}}
.nota{{font-size:2.6rem;font-weight:700}} .nota small{{font-size:1rem;color:#777}}
.selo{{padding:.4rem 1rem;border-radius:999px;color:#fff;font-weight:700;letter-spacing:.05em}}
.selo.aprovado{{background:#2e7d32}} .selo.atencao{{background:#ef6c00}} .selo.reprovado{{background:#c62828}}
.barra{{flex:1;height:12px;background:#ddd;border-radius:6px;overflow:hidden}}
.barra i{{display:block;height:100%;background:linear-gradient(90deg,#2e7d32,#ef6c00,#c62828)}}
table{{border-collapse:collapse;width:100%;margin:.5rem 0 1rem}} td,th{{border-bottom:1px solid #ddd;padding:.3rem .5rem;text-align:left}}
</style></head><body>
<h1>SecLint: relatório de revisão segura</h1>
<p>Alvo: <code>{e(alvo)}</code> &middot; Arquivos analisados: {analisados} &middot;
Achados: {r['total']} &middot; Gerado em {datetime.now():%d/%m/%Y %H:%M}</p>
<div class="veredito">
  <div class="nota">{r['nota_risco']}<small>/100</small></div>
  <div class="barra" title="Nota de risco"><i style="width:{r['nota_risco']}%"></i></div>
  <span class="selo {r['selo'].lower()}">{e(nome_selo.upper())}</span>
</div>
<p style="color:#555;font-size:.85rem">Nota de risco = soma dos pesos (Crítica 10, Alta 7,
Média 4, Baixa 1), limitada a 100. Reprovado: algum achado crítico ou nota &ge; 50.
Atenção: algum achado alto ou nota &ge; 10. Aprovado: demais casos.</p>
<div class="cards">{cards}</div>
<h2>Por categoria OWASP Top 10 (2021)</h2>
<table><tr><th>Categoria</th><th>Achados</th></tr>{owasp or '<tr><td colspan="2">Nenhuma</td></tr>'}</table>
<h2>Achados</h2>
{''.join(linhas) or '<p>Nenhum padrão inseguro encontrado pelas regras atuais.</p>'}
<p style="color:#777;font-size:.85rem">Análise por regras simples (regex). Pode haver falsos
positivos e falsos negativos: os achados são um ponto de partida para revisão humana.</p>
</body></html>"""
