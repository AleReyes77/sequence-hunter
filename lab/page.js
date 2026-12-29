"use strict";
// Las credenciales de cada persona, solo mientras la página está abierta.
const tokens = {};
let order = "1001";
const user = document.querySelector("#user"), answer = document.querySelector("#answer");

async function send(method, path, body) {
  const headers = { "Content-Type": "application/json" };
  if (tokens[user.value]) headers.Authorization = `Bearer ${tokens[user.value]}`;
  const reply = await fetch(path, { method, headers, body: body && JSON.stringify(body) });
  const text = await reply.text();
  answer.textContent = `${user.value}: ${method} ${path}\n${reply.status}\n${text}`;
  return reply.ok && text.startsWith("{") ? JSON.parse(text) : {};
}

const ACTIONS = {
  "Ver perfil": () => send("GET", "/api/me"),
  "Leer informe": () => send("GET", "/api/reports/7"),
  "Exportar informe": () => send("GET", "/api/reports/7/export"),
  "Descargar acta": () => send("GET", "/api/files/acta"),
  "Abrir contrato": () => send("GET", "/api/docs/3"),
  "Crear pedido": async () => { order = (await send("POST", "/api/orders")).order ?? order; },
  "Pagar": () => send("POST", `/api/orders/${order}/pay`),
  "Factura": () => send("GET", `/api/orders/${order}/invoice`),
  "Enviar": () => send("POST", `/api/orders/${order}/ship`),
  "Bajar a Ana a lectora": () => send("POST", "/api/admin/users/ana/role", { role: "lector" }),
  "Revocar sesiones de Ana": () => send("POST", "/api/admin/users/ana/revoke-sessions"),
  "Cerrar sesión": () => send("POST", "/api/logout"),
};
for (const [name, action] of Object.entries(ACTIONS)) {
  const button = document.createElement("button");
  button.textContent = name;
  button.addEventListener("click", action);
  document.querySelector("#actions").append(button);
}
document.querySelector("#login").addEventListener("submit", async (event) => {
  event.preventDefault();
  delete tokens[user.value];
  tokens[user.value] = (await send("POST", "/api/login", { user: user.value, password: `${user.value}-practica` })).token;
});
