"""Testes das regras do SecLint: python -m unittest discover -s tests -v"""
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

from seclint.__main__ import main
from seclint.report import como_html
from seclint.rules import REGRAS
from seclint.scanner import (analisar_texto, analisar_caminho, mascarar,
                               nota_risco, selo, resumo)

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def ids(codigo, nome="t.py"):
    return {f.regra for f in analisar_texto(codigo, nome)}


class TestRegrasPositivas(unittest.TestCase):
    """Cada regra precisa disparar no padrão inseguro."""

    def test_cg01_segredo(self):
        self.assertIn("SL01", ids('API_KEY = "abc123def456"'))
        self.assertIn("SL01", ids('const k = "AKIAIOSFODNN7EXAMPLE";', "a.js"))
        self.assertIn("SL01", ids('password: "Pr0ducao!2024"', "c.yml"))

    def test_cg02_senha(self):
        self.assertIn("SL02", ids("if user.password == senha_digitada: pass"))
        self.assertIn("SL02", ids("h = hashlib.md5(s).hexdigest()"))
        self.assertIn("SL02", ids('crypto.createHash("sha1")', "a.js"))

    def test_cg03_sqli(self):
        self.assertIn("SL03", ids("cur.execute(f\"SELECT * FROM u WHERE n = '{n}'\")"))
        self.assertIn("SL03", ids("q = \"SELECT * FROM u WHERE id = \" + uid"))
        self.assertIn("SL03", ids("q = `SELECT * FROM u WHERE id = ${id}`", "a.js"))
        self.assertIn("SL03", ids("q = \"DELETE FROM u WHERE id = %s\" % uid"))

    def test_cg04_xss(self):
        self.assertIn("SL04", ids("el.innerHTML = dados;", "a.js"))
        self.assertIn("SL04", ids("{{ bio | safe }}", "p.html"))
        self.assertIn("SL04", ids("return render_template_string(t)"))

    def test_cg05_rota(self):
        py = '@app.route("/admin/delete")\ndef apagar():\n    pass\n'
        self.assertIn("SL05", ids(py))
        self.assertIn("SL05", ids('app.delete("/users/:id", (req, res) => {});', "a.js"))

    def test_cg06_comando(self):
        self.assertIn("SL06", ids('os.system("ping " + host)'))
        self.assertIn("SL06", ids("subprocess.run(cmd, shell=True)"))
        self.assertIn("SL06", ids("eval(expr)"))

    def test_cg07_config(self):
        self.assertIn("SL07", ids("app.run(debug=True)"))
        self.assertIn("SL07", ids('app.use(cors({ origin: "*" }));', "a.js"))

    def test_cg08_transporte(self):
        self.assertIn("SL08", ids("requests.get(url, verify=False)"))
        self.assertIn("SL08", ids('requests.get("http://api.exemplo.com/x")'))
        self.assertIn("SL08", ids('app.listen(3000, "0.0.0.0");', "a.js"))


class TestRegrasNegativas(unittest.TestCase):
    """A versão corrigida do mesmo código não deve gerar achados."""

    def test_versao_segura_sem_achados(self):
        cod = '@app.route("/admin/delete")\n@login_required\ndef apagar():\n    pass\n'
        self.assertEqual(ids(cod), set())
        self.assertEqual(ids('cur.execute("SELECT * FROM u WHERE id = ?", (uid,))'), set())
        self.assertEqual(ids('API_KEY = os.environ["API_KEY"]'), set())
        self.assertEqual(ids("el.textContent = dados;", "a.js"), set())
        self.assertEqual(ids('requests.get("http://localhost:8000")'), set())

    def test_pasta_segura(self):
        achados, n = analisar_caminho(os.path.join(RAIZ, "samples", "seguro"))
        self.assertGreater(n, 0)
        self.assertEqual(achados, [], [f"{f.regra} {f.arquivo}:{f.linha}" for f in achados])

    def test_supressao(self):
        self.assertEqual(ids('TOKEN = "abc123def456"  # seclint: ignore'), set())

    def test_comentario_ignorado(self):
        self.assertEqual(ids("# eval(x) nunca use isso"), set())


class TestExemplosVulneraveis(unittest.TestCase):
    def test_todas_as_regras_aparecem(self):
        achados, _ = analisar_caminho(os.path.join(RAIZ, "samples", "vulneravel"))
        self.assertEqual({f.regra for f in achados}, {r.id for r in REGRAS})


class TestMascaramento(unittest.TestCase):
    def test_segredo_nao_aparece_no_relatorio(self):
        f = analisar_texto('SENHA_DB = "SuperSecreta123"', "x.py")[0]
        self.assertNotIn("SuperSecreta123", f.trecho)
        self.assertIn("Sup", mascarar('"SuperSecreta123"'))


class TestMapeamentoOwaspCwe(unittest.TestCase):
    def test_toda_regra_tem_owasp_e_cwe(self):
        for r in REGRAS:
            self.assertRegex(r.owasp, r"^A(0[1-9]|10):2021 ", r.id)
            self.assertRegex(r.cwe, r"^CWE-\d+", r.id)

    def test_achado_carrega_owasp_e_cwe(self):
        f = analisar_texto("eval(x)", "x.py")[0]
        self.assertEqual((f.owasp, f.cwe), ("A03:2021 Injection", "CWE-78 / CWE-95"))


class TestNotaDeRisco(unittest.TestCase):
    def test_sem_achados_aprovado(self):
        self.assertEqual(nota_risco([]), 0)
        self.assertEqual(selo([]), "APROVADO")

    def test_media_isolada_aprovado(self):
        a = analisar_texto("app.run(debug=True)", "x.py")      # 1 MEDIA = 4
        self.assertEqual((nota_risco(a), selo(a)), (4, "APROVADO"))

    def test_alta_vira_atencao(self):
        a = analisar_texto("h = hashlib.md5(s)", "x.py")        # 1 ALTA = 7
        self.assertEqual((nota_risco(a), selo(a)), (7, "ATENCAO"))

    def test_critica_reprova(self):
        self.assertEqual(selo(analisar_texto("eval(x)", "x.py")), "REPROVADO")

    def test_nota_limitada_a_100(self):
        achados, _ = analisar_caminho(os.path.join(RAIZ, "samples", "vulneravel"))
        r = resumo(achados)
        self.assertEqual(r["nota_risco"], 100)
        self.assertEqual(r["selo"], "REPROVADO")

    def test_relatorio_html_mostra_nota_selo_owasp(self):
        h = como_html(analisar_texto("eval(x)", "x.py"), 1, "x.py")
        self.assertIn("REPROVADO", h)
        self.assertIn("10<small>/100</small>", h)
        self.assertIn("A03:2021 Injection", h)
        self.assertIn("CWE-78", h)


class TestModoCI(unittest.TestCase):
    def rodar(self, *args):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return main(["scan", *args])

    def test_fail_on_bloqueia(self):
        vuln = os.path.join(RAIZ, "samples", "vulneravel")
        self.assertEqual(self.rodar(vuln, "--fail-on", "CRITICA"), 1)

    def test_fail_on_passa_no_seguro(self):
        seguro = os.path.join(RAIZ, "samples", "seguro")
        self.assertEqual(self.rodar(seguro, "--fail-on", "BAIXA"), 0)

    def test_sem_fail_on_sempre_zero(self):
        self.assertEqual(self.rodar(os.path.join(RAIZ, "samples", "vulneravel")), 0)

    def test_min_severity_nao_esconde_do_portao(self):
        # Exibe só CRITICA (nada aparece), mas o portão em MEDIA ainda deve barrar.
        with tempfile.TemporaryDirectory() as d:
            cfg = os.path.join(d, "config.yml")
            with open(cfg, "w") as fh:
                fh.write("debug: true\n")
            self.assertEqual(
                self.rodar(cfg, "--min-severity", "CRITICA", "--fail-on", "MEDIA"), 1)

    def test_caminho_inexistente_erro_2(self):
        self.assertEqual(self.rodar("nao/existe", "--fail-on", "ALTA"), 2)


if __name__ == "__main__":
    unittest.main()
