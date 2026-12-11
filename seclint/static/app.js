// Frontend do SecLint. Todo dado vindo da análise é inserido com
// textContent (nunca innerHTML), para que a ferramenta não tenha XSS.
const $ = (id) => document.getElementById(id);
const SEVERIDADES = ["CRITICA", "ALTA", "MEDIA", "BAIXA"];

async function carregarExemplos() {
  const nomes = await (await fetch("/api/samples")).json();
  for (const n of nomes) {
    const opt = document.createElement("option");
    opt.value = n;
    opt.textContent = n;
    $("exemplos").appendChild(opt);
  }
}

$("exemplos").addEventListener("change", async (ev) => {
  if (!ev.target.value) return;
  const r = await fetch("/api/sample?nome=" + encodeURIComponent(ev.target.value));
  const dados = await r.json();
  $("codigo").value = dados.codigo;
  $("nome").value = dados.nome.split("/").pop();
});

$("arquivo").addEventListener("change", (ev) => {
  const f = ev.target.files[0];
  if (!f) return;
  const leitor = new FileReader();
  leitor.onload = () => {
    $("codigo").value = leitor.result;
    $("nome").value = f.name;
  };
  leitor.readAsText(f);
});

$("analisar").addEventListener("click", async () => {
  $("status").textContent = "Analisando...";
  const r = await fetch("/api/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ codigo: $("codigo").value, nome_arquivo: $("nome").value }),
  });
  const dados = await r.json();
  if (!r.ok) {
    $("status").textContent = "Erro: " + dados.erro;
    return;
  }
  $("status").textContent = "";
  mostrar(dados);
});

function mostrar({ resumo, achados }) {
  $("resultado").hidden = false;
  const cards = $("cards");
  cards.replaceChildren();
  for (const s of SEVERIDADES) {
    const div = document.createElement("div");
    div.className = "card " + s.toLowerCase();
    const b = document.createElement("b");
    b.textContent = resumo.por_severidade[s];
    const span = document.createElement("span");
    span.textContent = s;
    div.append(b, span);
    cards.appendChild(div);
  }
  const SELOS = { APROVADO: "Aprovado", ATENCAO: "Atenção", REPROVADO: "Reprovado" };
  $("score").textContent =
    `Achados: ${resumo.total} · Nota de risco: ${resumo.nota_risco}/100 · Selo: `;
  const selo = document.createElement("span");
  selo.className = "selo " + resumo.selo.toLowerCase();
  selo.textContent = SELOS[resumo.selo].toUpperCase();
  $("score").appendChild(selo);

  const lista = $("achados");
  lista.replaceChildren();
  if (achados.length === 0) {
    const p = document.createElement("p");
    p.textContent = "Nenhum padrão inseguro encontrado pelas regras atuais.";
    lista.appendChild(p);
  }
  const tpl = $("tpl-achado");
  for (const a of achados) {
    const el = tpl.content.cloneNode(true);
    el.querySelector(".achado").classList.add(a.severidade.toLowerCase());
    el.querySelector(".sev").textContent = a.severidade;
    el.querySelector(".regra").textContent = a.regra;
    el.querySelector(".titulo").textContent = a.titulo;
    el.querySelector(".local").textContent = "linha " + a.linha;
    el.querySelector(".trecho").textContent = a.trecho;
    el.querySelector(".owasp").textContent = `${a.owasp} · ${a.cwe}`;
    el.querySelector(".descricao").textContent = a.descricao;
    el.querySelector(".recomendacao").textContent = a.recomendacao;
    el.querySelector(".fix").textContent = a.exemplo_correcao;
    lista.appendChild(el);
  }
}

carregarExemplos();
