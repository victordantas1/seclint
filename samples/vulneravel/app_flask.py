# Exemplo DELIBERADAMENTE VULNERÁVEL, usado apenas para demonstrar o SecLint.
# Não use este código em produção.
import hashlib
import os
import sqlite3

import requests
from flask import Flask, request, render_template_string

app = Flask(__name__)
app.secret_key = "minha-chave-super-secreta-123"
API_KEY = "sk_test_51Habc123def456ghi789"
DB_PASSWORD = "admin@2024"


def db():
    return sqlite3.connect("loja.db")


@app.route("/login", methods=["POST"])
def login():
    usuario = request.form["usuario"]
    senha = request.form["senha"]
    cur = db().cursor()
    # SQL montado com f-string: SQL Injection
    cur.execute(f"SELECT id, senha FROM usuarios WHERE login = '{usuario}'")
    row = cur.fetchone()
    # senha guardada e comparada em texto puro
    if row and row[1] == senha:
        return "ok"
    return "falhou", 401


@app.route("/cadastro", methods=["POST"])
def cadastro():
    senha_hash = hashlib.md5(request.form["senha"].encode()).hexdigest()
    cur = db().cursor()
    cur.execute("INSERT INTO usuarios (login, senha) VALUES ('" + request.form["usuario"] + "', '" + senha_hash + "')")
    return "criado"


@app.route("/busca")
def busca():
    termo = request.args.get("q", "")
    # XSS refletido: termo volta para a página sem escape
    return render_template_string("<h2>Resultados para " + termo + "</h2>")


@app.route("/admin/usuarios/delete/<int:uid>", methods=["POST"])
def apagar_usuario(uid):
    # rota administrativa sem autenticação nem autorização
    db().execute("DELETE FROM usuarios WHERE id = %s" % uid)
    return "apagado"


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # injeção de comando
    os.system("ping -c 1 " + host)
    return "ok"


@app.route("/calc")
def calc():
    return str(eval(request.args.get("expr", "1+1")))


def buscar_cotacao():
    # verificação de certificado desligada + HTTP sem TLS
    requests.get("https://api.cotacoes.exemplo.com/v1", verify=False)
    return requests.get("http://api.parceiro.exemplo.com/estoque")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
