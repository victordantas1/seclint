// Frontend DELIBERADAMENTE VULNERÁVEL: exibe comentários de usuários.
async function carregarComentarios() {
  const resp = await fetch("/api/comentarios");
  const lista = await resp.json();
  const div = document.getElementById("comentarios");
  for (const c of lista) {
    div.innerHTML += `<p><b>${c.autor}</b>: ${c.texto}</p>`;
  }
  const params = new URLSearchParams(location.search);
  document.write("Bem-vindo, " + params.get("nome"));
  const filtro = new Function("item", "return " + params.get("filtro"));
}
