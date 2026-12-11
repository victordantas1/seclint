"""Catálogo de regras do SecLint.

Cada regra é simples e explicável: um conjunto de expressões regulares
(ou uma função de verificação) que procura um padrão inseguro conhecido,
associado a uma categoria do OWASP Top 10 (2021) e a um CWE.
"""
import re
from dataclasses import dataclass, field
from typing import Callable, Optional

# Ordem de severidade (maior = mais grave) e peso usado na "nota de risco".
SEVERIDADES = {"CRITICA": 4, "ALTA": 3, "MEDIA": 2, "BAIXA": 1}
PESO_SCORE = {"CRITICA": 10, "ALTA": 7, "MEDIA": 4, "BAIXA": 1}

# Nota de risco 0-100 (soma dos pesos, com teto em 100) e selo final.
NOTA_MAXIMA = 100
LIMITE_REPROVADO = 50   # nota >= 50 ou qualquer achado CRITICO -> Reprovado
LIMITE_ATENCAO = 10     # nota >= 10 ou qualquer achado ALTO    -> Atenção

PY = "python"
JS = "javascript"
TPL = "template"   # HTML, EJS, Handlebars, Jinja, Vue...
ANY = "any"        # qualquer arquivo de texto (.env, .yml, .json...)


@dataclass(frozen=True)
class Rule:
    id: str
    titulo: str
    severidade: str
    owasp: str
    cwe: str
    linguagens: tuple
    descricao: str
    recomendacao: str
    exemplo_correcao: str = ""
    padroes: tuple = ()
    # Verificação customizada (para regras que olham mais de uma linha).
    # Recebe (linhas, linguagem) e devolve lista de números de linha (1-based).
    verificar: Optional[Callable] = field(default=None, compare=False)
    analisar_comentarios: bool = False
    mascarar: bool = False   # esconder o valor encontrado no relatório

    def aplica_a(self, linguagem: str) -> bool:
        return ANY in self.linguagens or linguagem in self.linguagens


def _c(*exprs):
    return tuple(re.compile(e) for e in exprs)


# ---------------------------------------------------------------------------
# SL05 precisa olhar os decorators/middlewares em volta da rota
# ---------------------------------------------------------------------------
ROTA_SENSIVEL = re.compile(
    r"(?i)(admin|delete|remove|users?\b|usuarios?|config|internal|manage|"
    r"dashboard|settings|export|reset|transfer|backup)"
)
AUTH_MARCADOR = re.compile(
    r"(?i)(login_required|jwt_required|auth|permission|roles?_required|"
    r"requires?_|isAuthenticated|verifyToken|ensureLogged|protect|guard|session)"
)
PY_ROTA = re.compile(r"""^\s*@\w+\.(route|get|post|put|delete|patch)\(\s*['"]([^'"]+)['"]""")
JS_ROTA = re.compile(
    r"""\b(app|router)\.(get|post|put|delete|patch|all)\(\s*['"`]([^'"`]+)['"`]\s*,(.*)"""
)


def _rotas_sem_protecao(linhas, linguagem):
    achados = []
    for i, linha in enumerate(linhas):
        if linguagem == PY:
            m = PY_ROTA.match(linha)
            if not m or not ROTA_SENSIVEL.search(m.group(2)):
                continue
            # Junta o bloco de decorators acima e abaixo até o "def".
            bloco = [linha]
            j = i - 1
            while j >= 0 and linhas[j].strip().startswith("@"):
                bloco.append(linhas[j]); j -= 1
            j = i + 1
            while j < len(linhas) and not linhas[j].strip().startswith("def "):
                bloco.append(linhas[j]); j += 1
                if j - i > 6:
                    break
            if not any(AUTH_MARCADOR.search(b) for b in bloco[1:]):
                achados.append(i + 1)
        elif linguagem == JS:
            m = JS_ROTA.search(linha)
            if not m or not ROTA_SENSIVEL.search(m.group(3)):
                continue
            # Os middlewares ficam entre o caminho e o handler.
            if not AUTH_MARCADOR.search(m.group(4)):
                achados.append(i + 1)
    return achados


# ---------------------------------------------------------------------------
# Catálogo
# ---------------------------------------------------------------------------
REGRAS = (
    Rule(
        id="SL01",
        titulo="Segredo hardcoded no código",
        severidade="CRITICA",
        owasp="A07:2021 Identification and Authentication Failures",
        cwe="CWE-798",
        linguagens=(ANY,),
        padroes=_c(
            r"""(?i)\b\w*(api[_-]?key|secret|token|access[_-]?key|private[_-]?key|"""
            r"""client[_-]?secret|passw(or)?d|senha|pwd)\w*['"]?\s*[:=]\s*['"](?![<$])[^'"\s]{6,}['"]""",
            r"AKIA[0-9A-Z]{16}",                         # chave AWS
            r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
            r"\bgh[pousr]_[A-Za-z0-9]{36}\b",            # token GitHub
            r"\bsk_live_[0-9a-zA-Z]{16,}",               # chave Stripe
        ),
        analisar_comentarios=True,
        mascarar=True,
        descricao=(
            "Credenciais, chaves de API ou tokens escritos diretamente no código ficam "
            "expostos a qualquer pessoa com acesso ao repositório (e ao histórico do git)."
        ),
        recomendacao=(
            "Remova o valor do código, revogue/rotacione a credencial exposta e leia o "
            "segredo de variável de ambiente ou cofre de segredos (Vault, AWS Secrets "
            "Manager). Adicione arquivos .env ao .gitignore."
        ),
        exemplo_correcao='API_KEY = os.environ["API_KEY"]   # JS: process.env.API_KEY',
    ),
    Rule(
        id="SL02",
        titulo="Senha em texto puro ou hash fraco",
        severidade="ALTA",
        owasp="A02:2021 Cryptographic Failures",
        cwe="CWE-256 / CWE-916",
        linguagens=(PY, JS),
        padroes=_c(
            r"(?i)\b(senha|password|passwd|pwd)\b['\"]?\]?\s*[!=]==?",
            r"(?i)[!=]==?\s*[\w.\[\]'\"]*\b(senha|password|passwd|pwd)\b(?!\s*\()",
            r"(?i)hashlib\.(md5|sha1)\(",
            r"""(?i)createHash\(\s*['"](md5|sha1)['"]""",
        ),
        descricao=(
            "Comparar a senha diretamente com o valor armazenado indica que ela é "
            "guardada em texto puro. MD5/SHA-1 são rápidos demais e permitem ataques de "
            "força bruta e rainbow tables."
        ),
        recomendacao=(
            "Armazene apenas o hash da senha com um algoritmo lento e com salt "
            "(bcrypt, scrypt ou Argon2) e use a função de verificação da biblioteca, "
            "que também faz comparação em tempo constante."
        ),
        exemplo_correcao="bcrypt.checkpw(senha.encode(), usuario.senha_hash)",
    ),
    Rule(
        id="SL03",
        titulo="SQL Injection por concatenação de consulta",
        severidade="CRITICA",
        owasp="A03:2021 Injection",
        cwe="CWE-89",
        linguagens=(PY, JS),
        padroes=_c(
            r"""(?i)\bf(['"])\s*(SELECT|INSERT|UPDATE|DELETE)\b(?:(?!\1).)*\{""",
            r"""(?i)(['"`])\s*(SELECT|INSERT|UPDATE|DELETE)\b(?:(?!\1).)*\1\s*(\+|%\s*[(\w])""",
            r"""(?i)`\s*(SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{""",
            r"""(?i)(['"])\s*(SELECT|INSERT|UPDATE|DELETE)\b(?:(?!\1).)*\1\s*\.format\(""",
        ),
        descricao=(
            "A consulta SQL é montada concatenando/interpolando valores. Se algum valor "
            "vier do usuário, ele pode alterar a lógica da consulta (ex.: ' OR '1'='1)."
        ),
        recomendacao=(
            "Use consultas parametrizadas (prepared statements) ou um ORM; nunca "
            "concatene entrada do usuário em SQL. Valide tipos (ex.: id numérico)."
        ),
        exemplo_correcao='cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
    ),
    Rule(
        id="SL04",
        titulo="Renderização vulnerável a XSS",
        severidade="ALTA",
        owasp="A03:2021 Injection",
        cwe="CWE-79",
        linguagens=(PY, JS, TPL),
        padroes=_c(
            r"\.(inner|outer)HTML\s*\+?=",
            r"\bdocument\.write(ln)?\(",
            r"\binsertAdjacentHTML\(",
            r"\bdangerouslySetInnerHTML\b",
            r"\|\s*safe\b",                 # Jinja/Django
            r"\bMarkup\(",
            r"\brender_template_string\(",
            r"<%-",                        # EJS sem escape
            r"\{\{\{",                     # Handlebars sem escape
            r"\bv-html\b",                 # Vue
            r"""\breturn\s+f['"][^'"]*<\w+[^'"]*\{""",   # HTML montado com f-string
        ),
        descricao=(
            "Conteúdo é inserido na página como HTML sem escape. Se contiver dados do "
            "usuário, um atacante pode injetar <script> e roubar sessão ou agir em nome "
            "da vítima."
        ),
        recomendacao=(
            "Use APIs que tratam o dado como texto (textContent, innerText), mantenha o "
            "auto-escape do template ligado e, se HTML for necessário, sanitize com "
            "DOMPurify/bleach. Adicione Content-Security-Policy como defesa em profundidade."
        ),
        exemplo_correcao="elemento.textContent = comentario;   // em vez de innerHTML",
    ),
    Rule(
        id="SL05",
        titulo="Rota sensível sem autenticação/autorização",
        severidade="ALTA",
        owasp="A01:2021 Broken Access Control",
        cwe="CWE-306 / CWE-862",
        linguagens=(PY, JS),
        verificar=_rotas_sem_protecao,
        descricao=(
            "Uma rota com nome sensível (admin, delete, users, config, export...) não "
            "tem decorator ou middleware de autenticação visível. Qualquer pessoa que "
            "descobrir o endpoint pode acessá-lo."
        ),
        recomendacao=(
            "Proteja a rota com autenticação (@login_required, middleware de JWT) e "
            "verifique a autorização (papel/dono do recurso) no servidor. Aplique "
            "negação por padrão (fail-safe defaults)."
        ),
        exemplo_correcao="@app.route('/admin')\n@login_required\n@roles_required('admin')",
    ),
    Rule(
        id="SL06",
        titulo="Execução de comando ou código dinâmico",
        severidade="CRITICA",
        owasp="A03:2021 Injection",
        cwe="CWE-78 / CWE-95",
        linguagens=(PY, JS),
        padroes=_c(
            r"\bos\.(system|popen)\(",
            r"\bsubprocess\.\w+\(.*shell\s*=\s*True",
            r"(?<![\.\w])(eval|exec)\(",
            r"""\bexec(Sync)?\(\s*(`[^`]*\$\{|['"][^'"]*['"]\s*\+)""",
            r"\bnew\s+Function\(",
        ),
        descricao=(
            "O código executa comandos do sistema operacional via shell ou avalia código "
            "dinamicamente. Com entrada do usuário, isso permite execução remota de "
            "comandos (RCE)."
        ),
        recomendacao=(
            "Evite eval/exec. Para comandos, use subprocess.run([...]) com lista de "
            "argumentos e shell=False (Node: execFile/spawn), e valide a entrada com "
            "lista de valores permitidos (allowlist)."
        ),
        exemplo_correcao='subprocess.run(["ping", "-c", "1", host], shell=False, check=True)',
    ),
    Rule(
        id="SL07",
        titulo="Configuração insegura (debug, CORS, cookies)",
        severidade="MEDIA",
        owasp="A05:2021 Security Misconfiguration",
        cwe="CWE-489 / CWE-942 / CWE-614",
        linguagens=(PY, JS, ANY),
        padroes=_c(
            r"\b(debug|DEBUG)\s*[=:]\s*(True|true|1)\b",
            r"""(?i)Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*""",
            r"""\borigin\s*:\s*['"]\*['"]""",
            r"\bCORS\(\s*app\s*\)",
            r"(?i)SESSION_COOKIE_(SECURE|HTTPONLY)\s*=\s*False",
            r"\b(httpOnly|secure)\s*:\s*false",
        ),
        descricao=(
            "Modo debug ligado expõe stack traces e, no Flask/Werkzeug, até um console "
            "interativo. CORS liberado para '*' e cookies sem Secure/HttpOnly ampliam a "
            "superfície de ataque."
        ),
        recomendacao=(
            "Desligue debug em produção (via variável de ambiente), restrinja CORS às "
            "origens confiáveis e marque cookies de sessão com Secure, HttpOnly e SameSite."
        ),
        exemplo_correcao='app.run(debug=os.getenv("FLASK_DEBUG") == "1")',
    ),
    Rule(
        id="SL08",
        titulo="Comunicação insegura ou serviço exposto",
        severidade="MEDIA",
        owasp="A02:2021 Cryptographic Failures",
        cwe="CWE-295 / CWE-319",
        linguagens=(PY, JS, ANY),
        padroes=_c(
            r"\bverify\s*=\s*False",
            r"\brejectUnauthorized\s*:\s*false",
            r"""NODE_TLS_REJECT_UNAUTHORIZED['"]?\]?\s*=\s*['"]?0""",
            r"ssl\._create_unverified_context|CERT_NONE",
            r"""['"]http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)[\w.-]+[^'"]*['"]""",
            r"""\bhost\s*[=:]\s*['"]0\.0\.0\.0['"]""",
            r"""\blisten\([^)]*['"]0\.0\.0\.0['"]""",
        ),
        descricao=(
            "Desativar a verificação de certificado TLS ou usar HTTP sem criptografia "
            "permite ataques man-in-the-middle. Escutar em 0.0.0.0 expõe o serviço em "
            "todas as interfaces de rede, aumentando a superfície de ataque."
        ),
        recomendacao=(
            "Use HTTPS com verificação de certificado ligada. Escute apenas na interface "
            "necessária (127.0.0.1 em dev) e exponha o serviço via proxy reverso com TLS "
            "e firewall."
        ),
        exemplo_correcao='requests.get("https://api.exemplo.com", timeout=5)  # verify=True é o padrão',
    ),
)

REGRAS_POR_ID = {r.id: r for r in REGRAS}
