"""Motor de análise: aplica as regras linha a linha e gera os achados."""
import os
import re
from dataclasses import dataclass, asdict

from .rules import (REGRAS, SEVERIDADES, PESO_SCORE, PY, JS, TPL, ANY,
                    NOTA_MAXIMA, LIMITE_REPROVADO, LIMITE_ATENCAO)

EXTENSOES = {
    ".py": PY,
    ".js": JS, ".jsx": JS, ".ts": JS, ".tsx": JS, ".mjs": JS, ".cjs": JS,
    ".html": TPL, ".htm": TPL, ".ejs": TPL, ".hbs": TPL, ".jinja": TPL,
    ".j2": TPL, ".vue": TPL,
}
TEXTO_GENERICO = {".env", ".yml", ".yaml", ".json", ".ini", ".cfg", ".conf",
                  ".properties", ".toml", ".txt", ".sh"}
PASTAS_IGNORADAS = {".git", "node_modules", "venv", ".venv", "__pycache__",
                    "dist", "build", ".idea", ".vscode"}
TAMANHO_MAX = 1_000_000  # 1 MB por arquivo
SUPRESSAO = "seclint: ignore"


@dataclass
class Finding:
    regra: str
    titulo: str
    severidade: str
    owasp: str
    cwe: str
    arquivo: str
    linha: int
    trecho: str
    descricao: str
    recomendacao: str
    exemplo_correcao: str

    def to_dict(self):
        return asdict(self)


def detectar_linguagem(nome_arquivo: str):
    base = os.path.basename(nome_arquivo).lower()
    _, ext = os.path.splitext(base)
    if ext in EXTENSOES:
        return EXTENSOES[ext]
    if ext in TEXTO_GENERICO or base.startswith(".env"):
        return ANY
    return None  # não analisado


def _eh_comentario(linha: str, linguagem: str) -> bool:
    s = linha.strip()
    if linguagem == PY:
        return s.startswith("#")
    return s.startswith("//") or s.startswith("/*") or s.startswith("*")


_STRING = re.compile(r"""(['"`])([^'"`]{4,})\1""")


def mascarar(trecho: str) -> str:
    """Esconde segredos no relatório: 'abc123456' -> 'abc******'."""
    def troca(m):
        valor = m.group(2)
        return f"{m.group(1)}{valor[:3]}{'*' * min(len(valor) - 3, 12)}{m.group(1)}"
    trecho = _STRING.sub(troca, trecho)
    trecho = re.sub(r"AKIA[0-9A-Z]{4}[0-9A-Z]{12}", lambda m: m.group(0)[:8] + "*" * 12, trecho)
    return trecho


def analisar_texto(codigo: str, nome_arquivo: str = "trecho.py"):
    """Analisa um trecho/arquivo e devolve a lista de achados (Finding)."""
    linguagem = detectar_linguagem(nome_arquivo)
    if linguagem is None:
        return []
    linhas = codigo.splitlines()
    achados = []
    vistos = set()

    for regra in REGRAS:
        if not regra.aplica_a(linguagem):
            continue

        numeros = []
        if regra.verificar:
            numeros = regra.verificar(linhas, linguagem)
        else:
            for i, linha in enumerate(linhas, start=1):
                if not regra.analisar_comentarios and _eh_comentario(linha, linguagem):
                    continue
                if any(p.search(linha) for p in regra.padroes):
                    numeros.append(i)

        for n in numeros:
            linha = linhas[n - 1]
            if SUPRESSAO in linha or (regra.id, n) in vistos:
                continue
            vistos.add((regra.id, n))
            trecho = linha.strip()[:200]
            if regra.mascarar:
                trecho = mascarar(trecho)
            achados.append(Finding(
                regra=regra.id, titulo=regra.titulo, severidade=regra.severidade,
                owasp=regra.owasp, cwe=regra.cwe, arquivo=nome_arquivo, linha=n,
                trecho=trecho, descricao=regra.descricao,
                recomendacao=regra.recomendacao,
                exemplo_correcao=regra.exemplo_correcao,
            ))

    achados.sort(key=lambda f: (-SEVERIDADES[f.severidade], f.arquivo, f.linha))
    return achados


def analisar_caminho(caminho: str):
    """Analisa um arquivo ou uma pasta (recursivamente)."""
    arquivos = []
    if os.path.isfile(caminho):
        arquivos = [caminho]
    else:
        for raiz, pastas, nomes in os.walk(caminho):
            pastas[:] = [p for p in pastas if p not in PASTAS_IGNORADAS]
            arquivos += [os.path.join(raiz, n) for n in sorted(nomes)]

    achados, analisados = [], 0
    for arq in arquivos:
        if detectar_linguagem(arq) is None or os.path.getsize(arq) > TAMANHO_MAX:
            continue
        with open(arq, encoding="utf-8", errors="replace") as fh:
            achados += analisar_texto(fh.read(), arq)
        analisados += 1
    achados.sort(key=lambda f: (-SEVERIDADES[f.severidade], f.arquivo, f.linha))
    return achados, analisados


def nota_risco(achados) -> int:
    """Nota de risco de 0 (nenhum achado) a 100 (risco máximo).

    Cada achado soma o peso da sua severidade (Crítica 10, Alta 7, Média 4,
    Baixa 1) e o total é limitado a 100. Simples de explicar e de reproduzir.
    """
    return min(NOTA_MAXIMA, sum(PESO_SCORE[f.severidade] for f in achados))


def selo(achados) -> str:
    """Veredito final: APROVADO, ATENCAO ou REPROVADO."""
    nota = nota_risco(achados)
    sevs = {f.severidade for f in achados}
    if "CRITICA" in sevs or nota >= LIMITE_REPROVADO:
        return "REPROVADO"
    if "ALTA" in sevs or nota >= LIMITE_ATENCAO:
        return "ATENCAO"
    return "APROVADO"


def resumo(achados):
    """Contagem por severidade e por categoria OWASP, nota de risco e selo."""
    por_sev = {s: 0 for s in SEVERIDADES}
    por_owasp = {}
    for f in achados:
        por_sev[f.severidade] += 1
        por_owasp[f.owasp] = por_owasp.get(f.owasp, 0) + 1
    return {"total": len(achados), "por_severidade": por_sev,
            "por_owasp": dict(sorted(por_owasp.items())),
            "nota_risco": nota_risco(achados), "selo": selo(achados)}
