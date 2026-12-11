# SecLint

Ferramenta leve de apoio à **revisão de código seguro**. Lê arquivos ou trechos de
código (Python, JavaScript/TypeScript, templates HTML e arquivos de configuração),
aplica **8 regras simples e explicáveis** e mostra cada achado com descrição do
problema, severidade, categoria **OWASP Top 10 (2021)**, **CWE** e recomendação de
correção com exemplo. O relatório traz uma **nota de risco de 0 a 100** com selo
**Aprovado / Atenção / Reprovado**, e o **modo CI** (`--fail-on`) permite barrar um
merge ou deploy no pipeline.

Projeto Integrador, trilha 2 (CodeGuard: revisão de código seguro), módulo Segurança Aplicada e Privacidade.

## Como rodar

Requisito: Python 3.10 ou superior. **Não há dependências externas** (só biblioteca padrão).

```bash
# Analisar uma pasta ou arquivo (saída no terminal)
python -m seclint scan samples/vulneravel

# Relatório HTML ou JSON
python -m seclint scan samples/vulneravel --format html -o relatorio.html
python -m seclint scan samples/vulneravel --format json -o relatorio.json

# Filtrar a exibição por severidade
python -m seclint scan . --min-severity ALTA

# Modo CI: sai com código 1 se houver achado ALTA ou CRITICA
python -m seclint scan . --fail-on ALTA

# Listar as regras
python -m seclint rules

# Interface web local (http://127.0.0.1:8000)
python -m seclint web

# Testes automatizados
python -m unittest discover -s tests -v
```

Para ignorar um falso positivo conhecido, adicione `seclint: ignore` na linha.

## Nota de risco e selo

Cada achado soma pontos pela severidade: **Crítica 10, Alta 7, Média 4, Baixa 1**.
A soma é limitada a 100 (0 = nenhum achado).

| Selo | Quando |
|---|---|
| **Reprovado** | algum achado Crítico **ou** nota ≥ 50 |
| **Atenção** | algum achado Alto **ou** nota ≥ 10 |
| **Aprovado** | demais casos (só achados Médios/Baixos e nota < 10, ou nenhum) |

A nota e o selo aparecem no terminal, no HTML, no JSON (`resumo.nota_risco` e
`resumo.selo`) e na interface web.

## Modo CI (`--fail-on`)

| Código de saída | Significado |
|---|---|
| 0 | passou: nenhum achado com severidade ≥ `--fail-on` (ou `--fail-on` não usado) |
| 1 | bloqueado: há achado com severidade ≥ `--fail-on` |
| 2 | erro de uso (caminho inexistente, argumento inválido) |

O portão considera **todos** os achados, mesmo os escondidos por `--min-severity`.
Exemplo de GitHub Actions:

```yaml
# .github/workflows/seclint.yml
name: SecLint
on: [pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: python -m seclint scan . --fail-on ALTA --format html -o seclint.html
```

## Regras

| ID | Regra | Severidade | OWASP 2021 | CWE |
|---|---|---|---|---|
| SL01 | Segredo hardcoded (chaves, tokens, senhas, chave AWS, chave privada) | Crítica | A07 | 798 |
| SL02 | Senha em texto puro ou hash fraco (MD5/SHA-1) | Alta | A02 | 256, 916 |
| SL03 | SQL Injection por concatenação/interpolação | Crítica | A03 | 89 |
| SL04 | Renderização vulnerável a XSS (innerHTML, `\|safe`, v-html...) | Alta | A03 | 79 |
| SL05 | Rota sensível sem autenticação/autorização (Flask e Express) | Alta | A01 | 306, 862 |
| SL06 | Execução de comando ou código dinâmico (os.system, shell=True, eval) | Crítica | A03 | 78, 95 |
| SL07 | Configuração insegura (debug, CORS `*`, cookies sem Secure/HttpOnly) | Média | A05 | 489, 942, 614 |
| SL08 | Comunicação insegura ou serviço exposto (verify=False, http://, 0.0.0.0) | Média | A02 | 295, 319 |

## Estrutura

```
seclint/
  rules.py      catálogo de regras (regex + metadados OWASP/CWE/recomendação)
  scanner.py    motor: detecta linguagem, aplica regras, mascara segredos, resume
  report.py     relatórios texto, JSON e HTML
  web.py        servidor web local (http.server) + API /api/scan
  static/       frontend (HTML, JS, CSS)
  __main__.py   CLI (scan, rules, web)
samples/
  vulneravel/   código deliberadamente inseguro (dispara as 8 regras)
  seguro/       mesmo código corrigido (0 achados)
tests/          testes unitários (regras, OWASP/CWE, nota de risco, modo CI)
docs/           escopo, stack, roteiro de apresentação e relatório de exemplo
```

Os arquivos em `samples/vulneravel` são **propositalmente inseguros** e servem só
para demonstração. Todas as credenciais neles (senhas, tokens, `sk_test_...`, chave AWS)
são **falsas**, inventadas para o SecLint ter o que detectar; a chave `AKIAIOSFODNN7EXAMPLE`
é o exemplo público da própria documentação da AWS. Nenhum segredo real está neste repositório.
