# SecLint: escopo do MVP, stack e plano de entregas

## 1. Problema

Muitas equipes não têm SAST maduro nem processo consistente de revisão de código
seguro. Falhas simples (segredo no código, SQL concatenado, `innerHTML` com dado do
usuário, rota de admin sem login) chegam à produção porque ninguém olhou para elas
com "olhos de segurança". O SecLint faz essa **primeira triagem**: aponta padrões
inseguros conhecidos, explica o risco e sugere a correção, para que a revisão humana
comece pelo que importa.

**Público:** desenvolvedores, alunos e professores, equipes AppSec pequenas,
laboratórios acadêmicos.

## 2. Escopo do MVP (o que está pronto)

| Requisito mínimo da trilha | Como o MVP atende |
|---|---|
| Leitura ou upload de código | CLI lê arquivo ou pasta (recursivo, ignora `node_modules`, `.git`, `venv`); web aceita upload de arquivo ou código colado |
| Identificação por regras simples | 8 regras por expressão regular, mais uma regra contextual (SL05) que olha decorators e middlewares em volta da rota |
| Exibição dos achados | Terminal colorido, HTML autocontido, JSON e interface web, ordenados por severidade |
| Descrição do problema | Cada regra tem texto explicando o risco |
| Recomendação de correção | Cada regra tem recomendação e exemplo de código corrigido |

**Extras que agregam valor sem aumentar muito o escopo:**
- associação com **OWASP Top 10 (2021)** e **CWE**;
- **severidade** (Crítica, Alta, Média, Baixa) e **nota de risco 0-100** ponderada por
  severidade, com selo **Aprovado / Atenção / Reprovado**;
- resumo por severidade e por categoria OWASP;
- **mascaramento de segredos** no relatório (o relatório não vaza a senha que achou);
- supressão de falso positivo com `seclint: ignore`;
- **modo CI** (`--fail-on`): código de saída 1 bloqueia o pipeline, 0 passa, 2 erro de uso;
- exemplos **vulnerável vs. corrigido** e 27 testes unitários.

### Fora do escopo (de propósito)

Parsing por AST/multi-linguagem, análise de fluxo de dados (taint), integração
complexa com pipelines, IDE plugin, banco de dados. A trilha pede uma ferramenta
"simples, explicável e funcional", e regras por regex cumprem isso.

## 3. Stack

| Camada | Escolha | Por quê |
|---|---|---|
| Linguagem | Python 3.10+ | regex nativo, rápido de prototipar, fácil de ler na apresentação |
| Dependências | nenhuma (só biblioteca padrão) | roda em qualquer máquina sem `pip install`, menos superfície de supply chain (A06/A08) |
| Interface | CLI (`argparse`) + web local (`http.server` + HTML/JS puro) | CLI para automação e CI, web para demonstração |
| Testes | `unittest` | sem dependências |
| Relatórios | texto, JSON, HTML | humano, máquina e apresentação |

Se quiser evoluir a web depois, trocar `http.server` por Flask ou FastAPI é direto:
o motor (`scanner.py`) é independente da interface.

## 4. Arquitetura

```
 entrada (arquivo / pasta / texto colado)
        │
        ▼
 detectar_linguagem(extensão) ──► python | javascript | template | config
        │
        ▼
 para cada regra aplicável:
   regex por linha  (ignora comentários, exceto segredos)
   ou verificação contextual (SL05: decorators/middlewares)
        │
        ▼
 Finding {regra, severidade, OWASP, CWE, arquivo, linha, trecho mascarado,
          descrição, recomendação, exemplo}
        │
        ▼
 resumo (por severidade, por OWASP, nota 0-100, selo) ──► texto | JSON | HTML | web
```

## 5. A ferramenta segue o que recomenda

A interface web foi feita para não ter as falhas que ela mesma procura:
- escuta em `127.0.0.1` (não expõe na rede);
- o código enviado é analisado em memória, nunca salvo nem executado;
- limite de 512 KB por requisição e validação de tipo/JSON;
- resultados exibidos com `textContent` (sem `innerHTML`), relatório HTML com `html.escape`;
- exemplos servidos por **allowlist** (teste de `../../` devolve 404);
- headers: `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`,
  `Referrer-Policy`, `Cache-Control: no-store`;
- erros genéricos para o cliente (sem stack trace).

## 6. Limitações conhecidas (falar abertamente na apresentação)

- **Falsos positivos:** regex não sabe se o valor veio do usuário. `"SELECT ... " + CONSTANTE`
  também é apontado.
- **Falsos negativos:** consulta montada em uma linha e executada em outra, ou
  segredo com nome de variável fora do padrão, pode passar.
- SL05 só reconhece rotas Flask e Express e decide pelo nome do caminho.
- OWASP mapeado para a edição 2021, a mais usada nos materiais de referência.

## 7. Plano de entregas incrementais (sugestão)

| Entrega | Conteúdo |
|---|---|
| Parcial 1 | Problema, escopo, stack, arquitetura, catálogo de regras (este documento) + CLI com SL01, SL03, SL04 |
| Parcial 2 | 8 regras, relatórios JSON/HTML, exemplos vulnerável/seguro, testes |
| Final | Interface web, `--fail-on` para CI, apresentação e demonstração |

## 8. Evolução futura

1. Análise por AST (`ast` do Python) para reduzir falsos positivos (ex.: saber se o
   valor concatenado veio de `request`).
2. Regras em arquivo YAML para o usuário criar as próprias.
3. GitHub Action / pre-commit hook usando `--fail-on`.
4. Saída SARIF para aparecer na aba de segurança do GitHub.
5. Novas regras: logging de dados sensíveis (A09), deserialização insegura
   (`pickle.loads`, A08), JWT sem verificação, armazenamento inseguro em mobile
   (`SharedPreferences`, `localStorage` com token).
6. Exportar achados para uma ferramenta de gestão de vulnerabilidades.
