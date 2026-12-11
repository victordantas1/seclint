// Versão CORRIGIDA: dados do usuário entram como texto, nunca como HTML.
async function carregarComentarios() {
  const resp = await fetch("/api/comentarios");
  const lista = await resp.json();
  const div = document.getElementById("comentarios");
  for (const c of lista) {
    const p = document.createElement("p");
    const b = document.createElement("b");
    b.textContent = c.autor;
    p.append(b, ": " + c.texto);
    div.appendChild(p);
  }
  const params = new URLSearchParams(location.search);
  document.getElementById("saudacao").textContent = "Bem-vindo, " + params.get("nome");
}
