/* La consola de Sequence Hunter. Todo texto entra con textContent: la evidencia viene de
   servidores ajenos y nunca debe poder ejecutarse aquí. */
"use strict";

const $ = (selector) => document.querySelector(selector);
const embedded = document.getElementById("run");
const state = { view: "findings", run: null, info: null, steps: [], roles: {}, trials: [], chosen: 0, phase: 0, text: "", replays: {} };

/** Crea un elemento: h("p", { class: "nota" }, "texto", otroElemento). */
function h(tag, attrs = {}, ...children) {
  const svg = ["svg", "g", "path", "circle", "rect", "line", "text", "tspan", "title"].includes(tag);
  const node = svg ? document.createElementNS("http://www.w3.org/2000/svg", tag) : document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (value !== false && value != null) node.setAttribute(key, value === true ? "" : value);
  }
  node.append(...children.flat().filter((child) => child != null && child !== false));
  return node;
}

/** Habla con el servidor de la consola. La cabecera propia impide que otra página web lo haga. */
async function api(path, body) {
  const options = body === undefined ? {} : {
    method: "POST", headers: { "X-Sequence-Hunter": "1" }, body: typeof body === "string" ? body : JSON.stringify(body),
  };
  const answer = await fetch(path, options);
  const data = await answer.json();
  if (!answer.ok) throw new Error(data.error);
  return data;
}

function notice(text, bad = false) {
  const box = $("#notice");
  box.textContent = text;
  box.className = bad ? "bad" : "";
  box.hidden = !text;
}
const guard = (work) => async (event) => {
  event?.preventDefault?.();
  try { notice(""); await work(event); } catch (error) { notice(error.message, true); }
};

/* ---- La partitura: un carril por persona, los eventos cortan los carriles ---- */

const COLUMN = 126, LANE = 112, LEFT = 116, TOP = 44;
const LOSES = ["session_revoked", "logout", "password_change", "account_disabled",
  "role_change", "permission_removed", "membership_removed", "ownership_transfer"];

function wrap(text, size = 17) {
  const lines = [""];
  for (const word of text.split(" ")) {
    if ((lines.at(-1) + " " + word).trim().length > size && lines.at(-1)) lines.push("");
    lines[lines.length - 1] = (lines.at(-1) + " " + word).trim();
  }
  return lines.slice(0, 3);
}

function score(steps, actions, { omitted = null, seen = [], closed = false } = {}) {
  const info = Object.fromEntries(steps.map((step) => [step.id, step]));
  const columns = actions.map((action) => ({ ...action, info: info[action.step] }));
  if (omitted) columns.splice(-1, 0, { do: "omit", step: omitted, info: info[omitted] });
  const who = (column) => (column.do === "as" ? column.actor : column.info.actor);
  const lanes = [...new Set(columns.flatMap((column) => [who(column), column.info.actor]))];
  const x = (index) => LEFT + 60 + index * COLUMN, y = (actor) => TOP + lanes.indexOf(actor) * LANE;
  const width = LEFT + columns.length * COLUMN, height = lanes.length * LANE + 8;
  const back = h("g"), front = h("g");
  let reading = 0;

  for (const actor of lanes) {
    const cut = columns.findIndex((column) => LOSES.includes(column.info.event) && column.info.subject === actor && column.do === "step");
    const middle = cut < 0 ? width : x(cut);
    back.append(h("text", { x: 4, y: y(actor) + 1, class: "lane-name" }, actor),
      h("text", { x: 4, y: y(actor) + 17, class: "lane-role" }, state.roles[actor] ?? ""),
      h("line", { x1: LEFT, x2: middle, y1: y(actor), y2: y(actor), class: "lane" }));
    if (cut >= 0) back.append(h("line", { x1: middle, x2: width, y1: y(actor), y2: y(actor), class: "lane lost" }));
  }
  columns.forEach((column, index) => {
    const cx = x(index), cy = y(who(column)), node = h("g", { class: `node ${column.do}${column.shot ? (closed ? " shot closed" : " shot") : ""}` });
    let label = column.info.label;
    if (column.info.event && column.do === "step") {
      back.append(h("line", { x1: cx, x2: cx, y1: 10, y2: height - 62, class: "cut" }));
      node.append(h("rect", { x: cx - 9, y: cy - 9, width: 18, height: 18, class: "event" }));
    } else if (column.do === "race") {
      for (let n = 0; n < 5; n++) node.append(h("circle", { cx: cx - 14 + n * 7, cy, r: 8 }));
      label = `${column.times} copias a la vez: ${label}`;
    } else if (column.do === "observe") {
      node.append(h("circle", { cx, cy, r: 5 }));
      if (seen.length) label = `${label}: ${seen[reading++]}`;
    } else if (column.do === "omit") {
      node.append(h("circle", { cx, cy, r: 10 }), h("path", { d: `M${cx - 14} ${cy + 14}L${cx + 14} ${cy - 14}` }));
      label = `Se omite: ${label}`;
    } else {
      node.append(h("circle", { cx, cy, r: column.shot ? 13 : 10 }));
    }
    if (column.do === "freeze") label = `Se prepara, sin enviar: ${label}`;
    if (column.do === "replay") {
      const from = columns.findIndex((other) => other.step === column.step);
      back.append(h("path", { d: `M${x(from)} ${cy - 12}Q${(x(from) + cx) / 2} ${cy - 58} ${cx} ${cy - 15}`, class: "carry" }));
      label = `Petición vieja: ${label}`;
    }
    if (column.do === "as") back.append(h("line", { x1: cx, x2: cx, y1: y(column.info.actor), y2: cy, class: "carry" }));
    node.append(h("text", { x: cx, y: cy + 30, class: "step-name" },
      wrap(label).map((line, row) => h("tspan", { x: cx, dy: row ? 15 : 0 }, line))));
    front.append(node);
  });
  const spoken = columns.map((column) => `${who(column)}: ${column.info.label}`).join(", luego ");
  return h("div", { class: "score", tabindex: 0, role: "group", "aria-label": "Secuencia" },
    h("svg", { viewBox: `0 0 ${width} ${height}`, width, height, role: "img", "aria-label": spoken }, back, front));
}

/** Resume un experimento en curso con las acciones que lo definen. */
function sketch(trial) {
  const chain = trial.chain.map((step) => ({ do: "step", step }));
  const last = { step: trial.probe, shot: true, times: 8, actor: trial.actor };
  if (trial.kind === "skip") return [[{ ...last, do: "step" }], trial.chain[0]];
  if (trial.kind === "stale") return [[{ do: trial.mode === "warm" ? "step" : "freeze", step: trial.probe }, ...chain, { ...last, do: "replay" }], null];
  if (trial.kind === "repeat") return [[{ do: "step", step: trial.probe }, { ...last, do: "replay" }], null];
  return [[...chain, { ...last, do: { cross: "as", race: "race" }[trial.kind] ?? "step" }], null];
}

/** La tira: una marca por experimento. Las altas son fallos. */
function strip(trials) {
  const hits = trials.filter((trial) => trial.hit).length;
  return h("div", { class: "strip", role: "img", "aria-label": `${trials.length} experimentos, ${hits} permitieron algo indebido` },
    trials.map((trial) => h("i", { class: trial.hit ? "hit" : "", title: describe(trial) })));
}
function describe(trial) {
  const name = (id) => state.steps.find((step) => step.id === id)?.label ?? id;
  const chain = trial.chain.map(name).join(", después ");
  const text = { stale: `${name(trial.probe)}, tras: ${chain}`, skip: `${name(trial.probe)} sin: ${chain}`,
    undo: `${name(trial.probe)}, tras: ${chain}`, repeat: `${name(trial.probe)}, dos veces`,
    race: `${name(trial.probe)}, 8 copias a la vez`,
    cross: `${name(trial.probe)} con la sesión de ${proper(trial.actor)}${chain ? `, tras: ${chain}` : ""}` };
  return text[trial.kind];
}

/* ---- Hallazgos ---- */

const proper = (name) => (name ?? "").replace(/^./, (letter) => letter.toUpperCase());
const number = (value) => value.toLocaleString("es");

/** Explica en qué se parece la respuesta vieja a la que se recibía antes del cambio. */
function compared(row) {
  if (row.same === 100) return "Devuelve lo mismo que antes del cambio.";
  return `Cambió ${row.changes.map((change) => `${change.field}: ${change.before} por ${change.after}`).slice(0, 2).join("; ")}.`;
}

function readings(item) {
  return h("div", { class: "readings" }, item.map((row, index) => {
    const wrong = index === item.length - 1 && row.decision === "permite";
    return h("section", { class: wrong ? "wrong" : "" },
      h("h4", {}, row.title), h("p", { class: `status ${row.decision}` }, h("b", {}, String(row.status || "–")), ` ${row.decision}`),
      h("p", { class: "expected" }, row.expected === "referencia" ? "Sirve de comparación" : `Se esperaba: ${row.expected}`,
        wrong && row.changes ? `. ${compared(row)}` : ""),
      h("pre", {}, row.body || "(sin contenido)"));
  }));
}

function evidence(records) {
  return h("ol", { class: "evidence" }, records.map((item) => h("li", { class: item.shot ? "shot" : "" },
    h("details", {}, h("summary", {}, h("span", {}, item.request.split(" HTTP/")[0]), h("span", {}, item.actor),
      h("b", { class: item.decision }, String(item.status)), h("code", { title: item.seal }, item.seal.slice(0, 10))),
    h("div", { class: "pair" }, h("pre", {}, item.request), h("pre", {}, item.response || "(sin contenido)"))))));
}

function detail(item) {
  const again = state.replays[item.id];
  return h("article", { class: "detail" },
    h("h2", {}, item.title), h("p", { class: "summary" }, item.summary),
    h("p", { class: "facts" }, h("code", {}, item.endpoint), h("span", {}, `Gravedad ${item.severity}`), h("span", {}, item.cwe),
      h("span", {}, `Confirmado ${item.confirmed} de ${item.tries} veces`),
      h("span", {}, `Reducido de ${item.original_steps} pasos a ${item.minimal_steps}`)),
    score(state.run.steps, item.actions, { omitted: item.omitted, seen: item.seen }),
    readings(item.readings),
    h("div", { class: "why" },
      h("section", {}, h("h3", {}, "Causa probable"), h("p", {}, item.cause),
        item.affected.length > 1 && h("p", { class: "soft" }, `También afecta a: ${item.affected.join(", ")}.`),
        item.chains.length > 1 && h("p", { class: "soft" }, `Ocurre tras: ${item.chains.join("; ")}.`)),
      h("section", {}, h("h3", {}, "Cómo corregirlo"), h("p", {}, item.fix))),
    !embedded && h("p", { class: "actions" },
      h("button", { onclick: guard(async (event) => {
        event.target.disabled = true;
        try { state.replays[item.id] = await api("/api/replay", { id: item.id }); } finally { event.target.disabled = false; }
        render();
      }) }, "Volver a probar"),
      h("a", { href: `/api/repro?id=${encodeURIComponent(item.id)}`, download: "" }, "Descargar programa que lo repite"),
      again && h("strong", { class: again.open ? "permite" : "niega" }, again.open ? "Sigue abierto" : "Corregido")),
    h("h3", {}, "Evidencia"),
    h("p", { class: "soft" }, "Cada paso lleva una huella que incluye la del anterior. Si alguien cambia uno, la cadena deja de coincidir. Las claves están ocultas."),
    evidence(again?.evidence ?? item.evidence));
}

function findings() {
  const run = state.run;
  if (state.info?.running) return hunting();
  if (!run) return welcome();
  const list = h("ul", { class: "list" }, run.findings.map((item, index) => h("li", {},
    h("button", { "aria-current": index === state.chosen, onclick: () => { state.chosen = index; render(); } },
      h("b", {}, item.title), h("span", {}, item.where_label), h("em", { class: item.severity }, item.severity)))));
  const exports = [["html", "Informe HTML"], ["md", "Markdown"], ["sarif", "SARIF"], ["junit", "JUnit"], ["json", "JSON"]];
  return h("div", { class: "split" },
    h("aside", {},
      h("h2", {}, run.findings.length === 1 ? "1 hallazgo" : `${run.findings.length} hallazgos`),
      h("p", { class: "soft" }, `${number(run.stats.experiments)} experimentos y ${number(run.stats.requests)} peticiones en ${number(run.seconds)} s contra ${run.target}`),
      strip(run.trials), list,
      !embedded && h("p", { class: "exports" }, "Exportar ", exports.map(([format, text]) => h("a", { href: `/api/export?format=${format}`, download: "" }, text)))),
    run.findings.length ? detail(run.findings[state.chosen]) : h("article", { class: "detail" },
      h("h2", {}, "Ningún orden abrió una puerta"),
      h("p", { class: "summary" }, "En todos los experimentos el servidor rechazó lo que debía. Esto cubre los pasos y eventos de este escenario, no toda la aplicación.")));
}

function hunting() {
  const trial = state.trials.at(-1);
  const [actions, omitted] = trial ? sketch(trial) : [[], null];
  return h("div", { class: "hunting" }, h("h2", {}, state.text || "Empezando"),
    strip(state.trials), h("p", { class: "summary" }, trial ? describe(trial) : "Preparando el primer experimento."),
    trial && score(state.steps, actions, { omitted, closed: !trial.hit }));
}

function welcome() {
  const losses = state.steps.filter((step) => LOSES.includes(step.event) && step.actor !== step.subject).slice(0, 2);
  const probe = state.steps.find((step) => !step.login && !step.event && step.actor === losses[0]?.subject);
  const chain = losses.filter((step) => step.subject === probe?.actor).map((step) => step.id);
  const [actions] = probe ? sketch({ kind: "stale", mode: "warm", probe: probe.id, chain }) : [[]];
  return h("div", { class: "hunting" }, h("h2", {}, "¿Una petición vieja todavía abre la puerta?"),
    h("p", { class: "summary" }, "Cada línea amarilla es un evento que quita un permiso. Desde ahí el carril queda punteado: esa credencial ya no debería servir. La búsqueda cruza el corte con peticiones guardadas, en muchos órdenes distintos, y anota las que el servidor todavía acepta."),
    probe && score(state.steps, actions));
}

/* ---- Personas: el comparador ---- */

function people() {
  if (!state.run) return h("p", { class: "summary" }, "Busca fallos primero. Aquí verás qué puede leer cada persona antes y después de cada evento.");
  const table = state.run.matrix[state.phase], names = Object.keys(state.run.actors);
  const rows = state.run.steps.filter((step) => names.some((name) => `${step.id}/${name}` in table.cells));
  return h("div", { class: "split" },
    h("aside", {}, h("h2", {}, "Qué puede leer cada persona"),
      h("p", { class: "soft" }, "Elige un momento. Las celdas marcadas cambiaron respecto al recorrido normal."),
      h("ul", { class: "list" }, state.run.matrix.map((phase, index) => h("li", {},
        h("button", { "aria-current": index === state.phase, onclick: () => { state.phase = index; render(); } },
          h("b", {}, phase.after), h("span", {}, index ? `${phase.changed.length} cambios` : "Punto de partida")))))),
    h("div", { class: "detail" }, h("h2", {}, table.after), h("div", { class: "scroll" }, h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, "Lectura"), names.map((name) => h("th", {}, name, h("small", {}, state.run.actors[name]))))),
      h("tbody", {}, rows.map((step) => h("tr", {}, h("th", {}, step.label, h("small", {}, step.request)), names.map((name) => {
        const key = `${step.id}/${name}`, value = table.cells[key];
        return h("td", { class: `${value} ${table.changed.includes(key) ? "changed" : ""}` }, value ?? "–");
      }))))))));
}

/* ---- Escenario y grabación ---- */

function scenario() {
  const box = h("textarea", { spellcheck: "false", "aria-label": "Escenario en JSON", rows: 30 });
  box.value = JSON.stringify(state.source, null, 2);
  const save = guard(async () => {
    const { name } = await api("/api/scenario", JSON.parse(box.value));
    await refresh(name);
    notice("Escenario guardado.");
  });
  return h("div", { class: "hunting" }, h("h2", {}, state.source?.name ?? "Escenario"),
    state.source?.review?.length > 0 && h("ul", { class: "review" }, state.source.review.map((text) => h("li", {}, text))),
    score(state.steps, state.steps.map((step) => ({ do: "step", step: step.id }))),
    h("p", { class: "actions" }, h("button", { onclick: save }, "Guardar escenario")), box);
}

function capture() {
  const active = state.info.recording;
  const target = h("input", { id: "target", type: "url", value: state.source?.target ?? "", required: true });
  const toggle = guard(async () => {
    const answer = await api("/api/record", active ? {} : { target: target.value });
    if (answer.name) { state.view = "scenario"; }
    await refresh(answer.name);
  });
  const load = guard(async (event) => {
    const { name } = await api("/api/import", await event.target.files[0].text());
    state.view = "scenario";
    await refresh(name);
  });
  return h("div", { class: "hunting" }, h("h2", {}, "Graba una secuencia"),
    h("div", { class: "why" },
      h("section", {}, h("h3", {}, "Usando la aplicación"),
        active ? h("p", {}, "Abre ", h("a", { href: active.address, target: "_blank", rel: "noopener" }, active.address),
          " y haz el recorrido. Inicia sesión con cada persona que participe.") :
          h("p", {}, "Se abre una copia de la aplicación en otro puerto. Cada petición que hagas ahí queda anotada."),
        !active && h("label", {}, "Dirección de la aplicación", target),
        h("p", { class: "actions" }, h("button", { onclick: toggle }, active ? "Terminar y crear escenario" : "Empezar a grabar"))),
      h("section", {}, h("h3", {}, "Desde Burp Suite o el navegador"),
        h("p", {}, "En Burp: Proxy, HTTP history, selecciona las peticiones y elige Save items. En el navegador: pestaña Red, Guardar como HAR."),
        h("label", {}, "Archivo XML de Burp o HAR", h("input", { type: "file", accept: ".xml,.har,.json", onchange: load })))));
}

/* ---- Arranque ---- */

const views = { findings, people, scenario, capture };
function render() {
  document.querySelectorAll("nav button").forEach((button) => button.setAttribute("aria-current", button.dataset.view === state.view));
  const focus = document.activeElement?.closest(".list li") ? state.view : null;
  $("#view").replaceChildren(views[state.view]());
  if (focus) $("#view .list [aria-current=true]")?.focus();
}

async function refresh(name) {
  state.info = await api("/api/state");
  const select = $("#name"), wanted = name ?? (select.value || "boveda");
  select.replaceChildren(...Object.entries(state.info.samples).map(([id, text]) => h("option", { value: id }, text)),
    ...state.info.mine.map((id) => h("option", { value: id }, id)));
  select.value = wanted;
  state.source = await api(`/api/scenario?name=${encodeURIComponent(select.value)}`);
  state.steps = state.source.steps.map((step) => ({ id: step.id, actor: step.actor, label: step.label ?? step.id,
    login: step.login, request: step.request, event: step.event?.type, subject: step.event?.subject }));
  state.roles = Object.fromEntries(Object.entries(state.source.actors).map(([name, actor]) => [name, actor.role]));
  if (state.info.ready && !state.run) state.run = await api("/api/run");
  render();
}

async function follow() {
  let since = 0, running = true;
  while (running) {
    const news = await api(`/api/progress?since=${since}`);
    since += news.events.length;
    running = news.running;
    for (const event of news.events) {
      if (event.type === "phase") state.text = event.text;
      if (event.type === "trial") state.trials.push(event);
      if (event.type === "failed") notice(event.text, true);
    }
    if (state.view === "findings") render();
    await new Promise((done) => setTimeout(done, 350));
  }
  $("#hunt .main").disabled = false;
  await refresh();
}

document.querySelectorAll("nav button").forEach((button) => button.addEventListener("click", () => { state.view = button.dataset.view; render(); }));
if (embedded) {
  document.body.classList.add("report");
  state.run = JSON.parse(embedded.textContent);
  state.steps = state.run.steps;
  state.roles = state.run.actors;
  document.title = `${state.run.scenario}: informe de Sequence Hunter`;
  render();
} else {
  $("#name").addEventListener("change", guard(async () => { state.run = null; await refresh($("#name").value); }));
  $("#hunt").addEventListener("submit", guard(async () => {
    await api("/api/hunt", { name: $("#name").value, depth: Number($("#depth").value) });
    $("#hunt .main").disabled = true;
    Object.assign(state, { run: null, trials: [], chosen: 0, phase: 0, replays: {}, view: "findings", info: { ...state.info, running: true } });
    await follow();
  }));
  guard(async () => { await refresh(); if (state.info.running) await follow(); })();
}
