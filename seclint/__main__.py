"""Interface de linha de comando do SecLint.

Exemplos:
  python -m seclint scan samples/vulneravel
  python -m seclint scan app.py --format html -o relatorio.html
  python -m seclint scan . --fail-on ALTA        # modo CI: sai 1 se houver ALTA/CRITICA
  python -m seclint rules
  python -m seclint web --port 8000
"""
import argparse
import os
import sys

from . import report
from .rules import REGRAS, SEVERIDADES
from .scanner import analisar_caminho

# Códigos de saída (modo CI)
SAIDA_OK = 0
SAIDA_BLOQUEADO = 1     # há achado com severidade >= --fail-on
SAIDA_ERRO = 2          # erro de uso (ex.: caminho inexistente); argparse também usa 2


def bloqueia(achados, fail_on):
    """True se algum achado tem severidade igual ou maior que fail_on."""
    if not fail_on:
        return False
    limite = SEVERIDADES[fail_on]
    return any(SEVERIDADES[f.severidade] >= limite for f in achados)


def cmd_scan(args):
    if not os.path.exists(args.caminho):
        print(f"Erro: caminho não encontrado: {args.caminho}", file=sys.stderr)
        return SAIDA_ERRO
    todos, analisados = analisar_caminho(args.caminho)
    minimo = SEVERIDADES[args.min_severity]
    achados = [f for f in todos if SEVERIDADES[f.severidade] >= minimo]

    if args.format == "json":
        saida = report.como_json(achados, analisados)
    elif args.format == "html":
        saida = report.como_html(achados, analisados, args.caminho)
    else:
        saida = report.texto(achados, analisados, cor=not args.output and sys.stdout.isatty())

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(saida)
        print(f"Relatório salvo em {args.output} ({len(achados)} achados)")
    else:
        print(saida)

    # Modo CI: código de saída != 0 barra o merge/deploy no pipeline.
    # Usa TODOS os achados, para que --min-severity (filtro de exibição)
    # não esconda do portão um problema que deveria bloquear.
    if args.fail_on:
        qtd = sum(1 for f in todos if SEVERIDADES[f.severidade] >= SEVERIDADES[args.fail_on])
        if qtd:
            print(f"[SecLint CI] FALHOU: {qtd} achado(s) com severidade "
                  f">= {args.fail_on}", file=sys.stderr)
            return SAIDA_BLOQUEADO
        print(f"[SecLint CI] OK: nenhum achado com severidade >= {args.fail_on}",
              file=sys.stderr)
    return SAIDA_OK


def cmd_rules(_args):
    for r in REGRAS:
        print(f"{r.id}  [{r.severidade:<7}] {r.titulo}")
        print(f"      OWASP: {r.owasp} | {r.cwe}")
    return 0


def cmd_web(args):
    from .web import servir
    servir(args.host, args.port)
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="seclint",
                                description="Revisão de código seguro baseada em regras.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="analisar arquivo ou pasta")
    s.add_argument("caminho")
    s.add_argument("--format", choices=["text", "json", "html"], default="text")
    s.add_argument("-o", "--output", help="salvar relatório em arquivo")
    s.add_argument("--min-severity", choices=list(SEVERIDADES), default="BAIXA")
    s.add_argument("--fail-on", choices=list(SEVERIDADES),
                   help="modo CI: sai com código 1 se houver achado desta severidade "
                        "ou maior (0 = passou, 2 = erro de uso)")
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("rules", help="listar regras")
    r.set_defaults(func=cmd_rules)

    w = sub.add_parser("web", help="interface web local")
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--port", type=int, default=8000)
    w.set_defaults(func=cmd_web)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
