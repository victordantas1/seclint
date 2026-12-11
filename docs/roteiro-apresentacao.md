# SecLint: roteiro de apresentação (cerca de 12 minutos)

## Slide 1. Abertura (30 s)
"SecLint é uma ferramenta leve de revisão de código seguro: lê código, aponta
padrões inseguros por regras explicáveis e diz como corrigir."

## Slide 2. Problema (1 min)
- Muitas vulnerabilidades nascem no código: segredo hardcoded, SQL concatenado,
  XSS, rota sem proteção.
- Equipes pequenas e projetos acadêmicos raramente têm SAST ou revisão de segurança.
- Quanto mais tarde a falha é achada no ciclo de desenvolvimento, mais cara a correção
  (argumento do Secure SDLC / shift left).

## Slide 3. Proposta e escopo (1 min)
- Requisitos mínimos da trilha atendidos: leitura/upload, regras simples, exibição,
  descrição, recomendação.
- Extras: OWASP Top 10 + CWE em cada achado, nota de risco 0-100 com selo
  Aprovado/Atenção/Reprovado, máscara de segredos, modo CI com `--fail-on`.
- Fora do escopo: SAST completo, AST, taint analysis (justificar: foco em explicabilidade).

## Slide 4. Arquitetura e stack (1 min)
- Python puro, zero dependências. Diagrama: entrada → detecção de linguagem → regras →
  achados → relatórios (texto, JSON, HTML, web).
- Motor separado da interface (mesmo `scanner.py` atende CLI e web).

## Slide 5. As 8 regras (1 min 30 s)
Mostrar a tabela do README. Destacar que cada regra tem: padrão, severidade, OWASP,
CWE, descrição, recomendação e exemplo corrigido.

## Demonstração ao vivo (4 min)
Deixar os comandos prontos num terminal e o navegador aberto.

1. `python -m seclint rules` (mostra o catálogo).
2. `python -m seclint scan samples/vulneravel` (40 achados, as 8 regras disparam,
   nota 100/100, selo **REPROVADO**, resumo por categoria OWASP). Comentar 3 achados: SQL injection com f-string (SL03), rota `/admin/.../delete` sem
   `@login_required` (SL05) e segredo **mascarado** no relatório (SL01).
3. `python -m seclint scan samples/seguro` (0 achados, nota 0/100, **APROVADO**). Mensagem: "a correção
   sugerida funciona; o mesmo código corrigido passa limpo".
4. `python -m seclint web` e, no navegador, escolher `vulneravel/comentarios.js`,
   clicar em Analisar, abrir um achado de XSS.
5. Modo CI: `python -m seclint scan samples/vulneravel --fail-on CRITICA; echo $?`
   (mostra `[SecLint CI] FALHOU` e sai 1: "num pipeline isso bloquearia o merge").
   Em seguida `python -m seclint scan samples/seguro --fail-on BAIXA; echo $?` (sai 0).
   Mostrar o exemplo de GitHub Actions no README.
6. Abrir `docs/exemplo-relatorio.html` como relatório entregável (nota, selo, tabela
   OWASP e cada achado com OWASP + CWE).

Plano B se algo falhar: mostrar `docs/exemplo-relatorio.html` e prints.

## Slide 6. A ferramenta é segura? (1 min)
Escuta só em localhost, não grava nem executa o código, limite de tamanho, saída com
`textContent`/`html.escape`, allowlist nos exemplos, CSP e headers de segurança.
"A ferramenta aplica nela mesma o que recomenda."

## Slide 7. Limitações e evolução (1 min)
Falsos positivos/negativos de regex (dar um exemplo), só Flask/Express na SL05.
Próximos passos: AST, regras em YAML, SARIF, GitHub Action, regras mobile.

## Slide 8. Fechamento (30 s)
"Não substitui SAST profissional, mas coloca revisão de segurança no fluxo de quem
hoje não tem nenhuma."

---

## Justificativa: relação com as disciplinas do módulo

### Projeto e Desenvolvimento de Código Seguro (relação principal)
- **Revisão de código segura:** é a função central da ferramenta.
- **Secure SDLC / shift left:** análise durante o desenvolvimento e `--fail-on` como
  portão de CI, antes do deploy.
- **OWASP Top 10 e CWE:** todo achado é mapeado para uma categoria (A01, A02, A03,
  A05, A07) e para um ou mais CWEs, e o relatório agrupa os achados por categoria.
- **Priorização de risco:** nota 0-100 ponderada por severidade e selo
  Aprovado/Atenção/Reprovado, usados como critério de aceite.
- **Autenticação e autorização:** SL05 (rota sem proteção) e SL01 (credenciais no código).
- **Proteção de senhas:** SL02 aponta texto puro e MD5/SHA-1 e recomenda bcrypt/Argon2.
- **Validação de entrada:** SL03 e SL06 recomendam consultas parametrizadas e allowlist.
- **Princípios de projeto:** fail-safe defaults e mínimo privilégio nas recomendações
  de SL05; defesa em profundidade com CSP na SL04; a própria ferramenta escuta só em
  localhost e não executa código (mínimo privilégio).

### Segurança de Aplicações Web e Móveis
- Vulnerabilidades clássicas cobertas: **XSS** (SL04), **SQL Injection** (SL03),
  **controle de acesso** (SL05), **injeção de comando** (SL06), **cookies e CORS**
  (SL07, relacionados a sequestro de sessão e CSRF).
- Hardcoding de segredos (SL01) é um dos problemas mais comuns em apps mobile
  (chaves de API dentro do APK); citar como evolução regras para `SharedPreferences`
  e `localStorage` com token.

### Segurança de Redes (relação complementar)
- **Superfície de ataque e exposição de serviços:** SL08 aponta serviço escutando em
  `0.0.0.0`; SL07 aponta debug ligado (console Werkzeug exposto) e CORS aberto.
- **Comunicação insegura:** SL08 aponta HTTP sem TLS e verificação de certificado
  desligada, o que permite **man-in-the-middle**.
- **Reconhecimento:** endpoints sensíveis detectados no código (admin, export,
  delete) são exatamente o que um atacante procura numa enumeração.

---

## Perguntas prováveis da banca

**Por que regex e não AST?** Escopo da trilha pede ferramenta simples e explicável;
regex funciona para várias linguagens com o mesmo motor e qualquer pessoa entende a
regra. AST está no roadmap para reduzir falsos positivos.

**Como lida com falso positivo?** Severidade ajuda a priorizar, `seclint: ignore`
suprime casos aceitos, e o relatório deixa claro que é triagem para revisão humana.

**Como garantir que as regras funcionam?** 27 testes unitários com casos positivos e
negativos por regra, mais testes da nota de risco, do mapeamento OWASP/CWE e do modo CI, e o par `samples/vulneravel` x `samples/seguro`
(todas as regras disparam no primeiro, zero achados no segundo).

**Por que o segredo aparece mascarado?** Um relatório de segurança não pode virar
um novo vazamento; ele circula por e-mail, chat e tickets.

**Como a nota de risco é calculada?** Soma de pesos por severidade (Crítica 10, Alta
7, Média 4, Baixa 1) com teto 100. Qualquer achado crítico reprova, porque um único
segredo exposto ou uma SQL injection já basta para um incidente. É simples de propósito:
qualquer pessoa reproduz a conta.

**Por que o código de saída importa?** Ferramentas de CI (GitHub Actions, GitLab CI,
Jenkins) consideram o passo com falha quando o comando sai com código diferente de zero;
assim o merge é bloqueado sem integração especial.

**Qual a diferença para Semgrep/SonarQube/Bandit?** Essas são ferramentas
profissionais com AST e milhares de regras. O SecLint é didático, sem dependências,
com recomendação em português e foco nos tópicos do módulo.
