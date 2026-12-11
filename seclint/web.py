"""Interface web local do SecLint (somente biblioteca padrão do Python).

Decisões de segurança da própria ferramenta (ela precisa seguir o que recomenda):
- escuta em 127.0.0.1 por padrão (não expõe na rede);
- o código enviado é analisado em memória e nunca gravado em disco nem executado;
- limite de tamanho do corpo da requisição (proteção contra DoS simples);
- os resultados são exibidos no navegador com textContent (sem innerHTML);
- exemplos servidos por allowlist (sem path traversal);
- headers de segurança: CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from .rules import REGRAS
from .scanner import analisar_texto, resumo, detectar_linguagem

BASE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(BASE, "static")
PASTA_EXEMPLOS = os.path.join(os.path.dirname(BASE), "samples")
LIMITE_CORPO = 512 * 1024  # 512 KB

ARQUIVOS_ESTATICOS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}

HEADERS_SEGURANCA = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _carregar_exemplos():
    """Allowlist: nome lógico -> caminho real, montada uma vez na inicialização."""
    exemplos = {}
    for raiz, _, nomes in os.walk(PASTA_EXEMPLOS):
        for n in sorted(nomes):
            caminho = os.path.join(raiz, n)
            if detectar_linguagem(caminho):
                exemplos[os.path.relpath(caminho, PASTA_EXEMPLOS)] = caminho
    return exemplos


EXEMPLOS = _carregar_exemplos()


class Handler(BaseHTTPRequestHandler):
    server_version = "SecLint"
    sys_version = ""

    def _enviar(self, status, corpo: bytes, tipo="application/json; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(corpo)))
        for k, v in HEADERS_SEGURANCA.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(corpo)

    def _json(self, status, obj):
        self._enviar(status, json.dumps(obj, ensure_ascii=False).encode())

    def do_GET(self):
        url = urlparse(self.path)
        if url.path in ARQUIVOS_ESTATICOS:
            nome, tipo = ARQUIVOS_ESTATICOS[url.path]
            with open(os.path.join(STATIC, nome), "rb") as fh:
                return self._enviar(200, fh.read(), tipo)
        if url.path == "/api/rules":
            return self._json(200, [
                {"id": r.id, "titulo": r.titulo, "severidade": r.severidade,
                 "owasp": r.owasp, "cwe": r.cwe} for r in REGRAS])
        if url.path == "/api/samples":
            return self._json(200, sorted(EXEMPLOS))
        if url.path == "/api/sample":
            nome = parse_qs(url.query).get("nome", [""])[0]
            if nome not in EXEMPLOS:  # allowlist: qualquer outro valor é recusado
                return self._json(404, {"erro": "exemplo não encontrado"})
            with open(EXEMPLOS[nome], encoding="utf-8") as fh:
                return self._json(200, {"nome": nome, "codigo": fh.read()})
        self._json(404, {"erro": "não encontrado"})

    def do_POST(self):
        if urlparse(self.path).path != "/api/scan":
            return self._json(404, {"erro": "não encontrado"})
        try:
            tamanho = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self._json(400, {"erro": "Content-Length inválido"})
        if tamanho <= 0 or tamanho > LIMITE_CORPO:
            return self._json(413, {"erro": f"envie até {LIMITE_CORPO // 1024} KB"})
        if "application/json" not in self.headers.get("Content-Type", ""):
            return self._json(415, {"erro": "use application/json"})
        try:
            dados = json.loads(self.rfile.read(tamanho))
            codigo = str(dados["codigo"])
            nome = os.path.basename(str(dados.get("nome_arquivo") or "trecho.py"))
        except (ValueError, KeyError, TypeError):
            # Mensagem genérica: não devolver stack trace ao cliente.
            return self._json(400, {"erro": "JSON inválido; esperado {codigo, nome_arquivo}"})
        if detectar_linguagem(nome) is None:
            return self._json(400, {"erro": "extensão não suportada"})
        achados = analisar_texto(codigo, nome)
        self._json(200, {"resumo": resumo(achados),
                         "achados": [f.to_dict() for f in achados]})

    def log_message(self, fmt, *args):  # log enxuto, sem corpo da requisição
        print(f"[web] {self.address_string()} {fmt % args}")


def servir(host="127.0.0.1", port=8000):
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"SecLint web em http://{host}:{port}  (Ctrl+C para sair)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
