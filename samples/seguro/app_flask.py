# Versão CORRIGIDA de vulneravel/app_flask.py: o SecLint não deve apontar nada aqui.
import os
import sqlite3
import subprocess
from functools import wraps

import bcrypt
import requests
from flask import Flask, request, render_template, session, abort

app = Flask(__name__)
app.secret_key = os.environ["FLASK_SECRET_KEY"]
API_KEY = os.environ["API_KEY"]
app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Lax")


def db():
    return sqlite3.connect("loja.db")


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "uid" not in session:
            abort(401)
        return f(*args, **kwargs)
    return wrapper


def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if session.get("papel") != "admin":
            abort(403)
        return f(*args, **kwargs)
    return wrapper


@app.route("/login", methods=["POST"])
def login():
    cur = db().cursor()
    cur.execute("SELECT id, senha_hash FROM usuarios WHERE login = ?", (request.form["usuario"],))
    row = cur.fetchone()
    if row and bcrypt.checkpw(request.form["senha"].encode(), row[1]):
        session["uid"] = row[0]
        return "ok"
    return "usuário ou senha inválidos", 401


@app.route("/cadastro", methods=["POST"])
def cadastro():
    senha_hash = bcrypt.hashpw(request.form["senha"].encode(), bcrypt.gensalt())
    db().execute("INSERT INTO usuarios (login, senha_hash) VALUES (?, ?)",
                 (request.form["usuario"], senha_hash))
    return "criado"


@app.route("/busca")
def busca():
    # render_template com auto-escape do Jinja ligado
    return render_template("busca.html", termo=request.args.get("q", ""))


@app.route("/admin/usuarios/delete/<int:uid>", methods=["POST"])
@login_required
@admin_required
def apagar_usuario(uid):
    db().execute("DELETE FROM usuarios WHERE id = ?", (uid,))
    return "apagado"


HOSTS_PERMITIDOS = {"127.0.0.1", "gateway.interno"}


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    if host not in HOSTS_PERMITIDOS:
        abort(400)
    subprocess.run(["ping", "-c", "1", host], check=False, timeout=5)
    return "ok"


def buscar_cotacao():
    return requests.get("https://api.cotacoes.exemplo.com/v1", timeout=5)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=os.getenv("FLASK_DEBUG") == "1")
