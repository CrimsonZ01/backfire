"use strict";
// Account names, addresses and reasons come from alerts that an attacker can shape, so they only
// ever reach the page as text nodes and attributes. Nothing here builds HTML out of a string.

const $ = id => document.getElementById(id);
const SVG = "http://www.w3.org/2000/svg";

function build(node, props, children) {
  for (const [name, value] of Object.entries(props ?? {})) {
    if (value == null || value === false) continue;
    if (name === "on") for (const [event, run] of Object.entries(value)) node.addEventListener(event, run);
    else node.setAttribute(name, value === true ? "" : value);
  }
  node.append(...children.flat(Infinity).filter(child => child != null && child !== false));
  return node;
}
const h = (tag, props, ...children) => build(document.createElement(tag), props, children);
const s = (tag, props, ...children) => build(document.createElementNS(SVG, tag), props, children);
const icon = name => s("svg", { class: "icon", "aria-hidden": "true" }, s("use", { href: "#i-" + name }));

/* ---- What the engine says, in the analyst's words ------------------------------------------ */

const who = name => name ?? "Alguien";
const TECHNIQUES = {
  password_spray: ["Password spraying", "T1110.003", a => `${who(a.source_ip)} falló al entrar con muchas cuentas distintas en muy poco tiempo.`],
  asrep_roast: ["AS-REP roasting", "T1558.004", a => `${who(a.source_ip)} pidió el hash de ${a.named ?? "una cuenta"}, que no exige preautenticación.`],
  kerberoast: ["Kerberoasting", "T1558.003", a => `${who(a.actor)} pidió un ticket con cifrado débil de una cuenta de servicio.`],
  cert_request: ["Petición de certificado ajeno", "T1649", a => `${who(a.actor)} pidió un certificado a nombre de ${a.named ?? "otro"}.`],
  cert_issued: ["Certificado ajeno emitido", "T1649", a => `${who(a.actor)} consiguió un certificado a nombre de ${a.named ?? "otro"}.`],
  cert_suspended: ["Certificado ajeno descubierto", "T1649", a => `El servidor descubrió que ${who(a.actor)} tenía un certificado a nombre de ${a.named ?? "otro"}.`],
  cert_logon: ["Inicio de sesión con certificado", "T1649", a => `${who(a.actor)} entró con un certificado${a.source_ip ? " desde " + a.source_ip : ""}.`],
  dcsync: ["DCSync", "T1003.006", a => `${who(a.actor)} pidió una copia de las contraseñas del dominio.`],
};
const KINDS = { block_ip: "Bloquear IP", disable_user: "Desactivar cuenta", revoke_cert: "Revocar certificado" };
const STATES = {
  pending: "Espera aprobación", running: "Ejecutando", sent: "Enviada, sin confirmar", active: "Aplicada",
  reverting: "Revirtiendo", reverted: "Revertida", failed: "Fallida", denied: "Denegada", rejected: "Rechazada",
};
const STATE_ICONS = { running: "sent", reverting: "reverted" };
const REASONS = {
  "attributable and within budget": "Se sabe quién fue y no se ha superado el límite de acciones automáticas, así que el motor actuó solo.",
  "high impact: needs an analyst": "Puede dejar sin acceso a alguien que no ha hecho nada, así que decide una persona.",
  "automatic budget spent: possible abuse": "Se agotó el límite de acciones automáticas. Tantas seguidas pueden ser un intento de abusar del propio SOC.",
  "protected account": "Es una cuenta protegida. El motor nunca la desactiva, diga lo que diga la alerta.",
  "protected address": "Es una dirección protegida. El motor nunca la bloquea, diga lo que diga la alerta.",
  "machine account": "Es la cuenta de un equipo, no de una persona.",
  "address outside the known networks": "La dirección no pertenece a ninguna red conocida, así que decide una persona.",
  "the server did it by itself": "El servidor lo hizo por su cuenta, sin esperar la orden del motor.",
  "address seen in the alert": "El perfil sin protecciones actúa contra cualquier dirección que aparezca en la alerta.",
  "account seen in the alert": "El perfil sin protecciones actúa contra cualquier cuenta que aparezca en la alerta.",
};
const PERIODS = { all: ["Todo", Infinity], hour: ["Última hora", 3600], day: ["Últimas 24 horas", 86400], week: ["Últimos 7 días", 604800] };
const VERBS = { approve: "Aprobar", reject: "Rechazar", revert: "Revertir" };
const CHOICES = { pending: ["reject", "approve"], active: ["revert"] };
const STAGES = [["detected", "Alerta"], ["ordered", "Orden"], ["effective", "Confirmación"]];

/* ---- Text and time ------------------------------------------------------------------------- */

const plain = text => String(text ?? "").normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
function dater(options) { const format = new Intl.DateTimeFormat("es-ES", options); return t => format.format(t * 1000); }
const clock = dater({ timeStyle: "medium" }), day = dater({ day: "numeric", month: "short" });
const instant = dater({ hour: "2-digit", minute: "2-digit", second: "2-digit", fractionalSecondDigits: 1 });
const secs = x => x.toLocaleString("es-ES", { minimumFractionDigits: 1, maximumFractionDigits: x < 0.95 ? 2 : 1 }) + " s";
function span(seconds) {
  const m = Math.round(seconds / 60);
  if (m < 1) return "menos de un minuto";
  if (m < 60) return m + " min";
  if (m < 48 * 60) return Math.floor(m / 60) + " h" + (m % 60 && m < 600 ? ` ${m % 60} min` : "");
  return Math.floor(m / 1440) + " días";
}

/* ---- State --------------------------------------------------------------------------------- */

let token = sessionStorage.getItem("t") || "";
let actions = [], server = { profile: "", now: 0, ttl: {} }, drawn = "", newest = null, asked = 0;
const view = { q: "", period: "all", state: new Set(), technique: new Set(), kind: new Set(), sort: "id", down: true, open: null, near: null };

function read(raw) {
  const [name, mitre, says] = TECHNIQUES[raw.technique] ?? [raw.technique, "", () => "El motor recibió una alerta que este panel no conoce."];
  const since = t => t != null && raw.event_time != null ? t - raw.event_time : null;
  const a = {
    ...raw, name, mitre, phrase: says(raw), title: KINDS[raw.kind] ?? raw.kind,
    state: raw.state === "active" && raw.confirmed == null ? "sent" : raw.state,
    subject: raw.kind === "revoke_cert" ? `petición ${raw.target}, a nombre de ${raw.named ?? "otro"}` : raw.target,
    why: REASONS[raw.reason] ?? raw.reason, base: raw.state,   // base: as the engine calls it
    detected: since(raw.alert_time), ordered: since(raw.executed), effective: since(raw.confirmed),
  };
  a.what = a.title[0].toLowerCase() + a.title.slice(1) + (raw.kind === "revoke_cert" ? ", " : " ") + a.subject;
  a.text = plain([a.id, a.title, a.subject, a.name, a.mitre, a.rule_id, a.phrase, a.source_ip, a.actor, a.named, STATES[a.state], a.error].join(" "));
  return a;
}

/* ---- Search and filters -------------------------------------------------------------------- */

const FIELDS = {
  id: a => a.id, regla: a => a.rule_id, tecnica: a => `${a.name} ${a.mitre}`, estado: a => STATES[a.state], accion: a => a.title,
  ip: a => [a.source_ip, a.kind === "block_ip" && a.target].filter(Boolean).join(" "),
  cuenta: a => [a.actor, a.named, a.kind === "disable_user" && a.target].filter(Boolean).join(" "),
};
const terms = query => plain(query).split(/\s+/).filter(Boolean).map(word => {
  const [, field, value] = word.match(/^([a-z]+):(.+)$/) ?? [];
  return Object.hasOwn(FIELDS, field) ? { field, value } : { value: word };
});
const fits = (a, list) => list.every(({ field, value }) =>
  field === "id" ? String(a.id) === value : (field ? plain(FIELDS[field](a)) : a.text).includes(value));

const GROUPS = { state: ["Estado", a => a.state, key => STATES[key]], technique: ["Técnica", a => a.technique, key => (TECHNIQUES[key] ?? [key])[0]], kind: ["Acción", a => a.kind, key => KINDS[key] ?? key] };
function chosen(except) {
  const list = terms(view.q), oldest = server.now - PERIODS[view.period][1];
  return actions.filter(a => fits(a, list) && (except === "period" || a.created >= oldest)
    && Object.entries(GROUPS).every(([group, [, value]]) => group === except || !view[group].size || view[group].has(value(a))));
}
function clear() {
  view.q = $("q").value = ""; view.period = "all";
  for (const group of Object.keys(GROUPS)) view[group].clear();
  draw();
}
function drawTries() {
  const first = pick => actions.map(pick).find(Boolean), state = first(a => STATES[a.state]);
  const tries = [["cuenta", first(a => a.actor), "Quién actuó o a quién se nombró"], ["ip", first(a => a.source_ip), "Equipo de origen"],
    ["tecnica", first(a => a.mitre), "Por nombre o por código ATT&CK"], ["regla", first(a => a.rule_id), "Regla de Wazuh"],
    ["estado", state && plain(state).split(" ")[0], "En qué punto está"]].filter(([, value]) => value);
  swap($("tries"), h("p", {}, "Escribe lo que buscas o concreta el campo:"), tries.map(([field, value, meaning]) =>
    h("button", { type: "button", on: { pointerdown: event => event.preventDefault(), click: () => look(`${field}:${value}`) } }, h("code", {}, `${field}:${value}`), h("span", {}, meaning))));
}
function look(text) { view.q = $("q").value = text; draw(); $("q").focus(); }

/* ---- Drawing ------------------------------------------------------------------------------- */

// Replaces the content but leaves the keyboard where it was: the page refreshes by itself.
function swap(box, ...nodes) {
  const key = box.contains(document.activeElement) ? document.activeElement.dataset.key : null;
  box.replaceChildren(...nodes.flat(Infinity).filter(Boolean));
  if (key) box.querySelector(`[data-key="${CSS.escape(key)}"]`)?.focus({ preventScroll: true });
}
function lit(text) {
  const words = terms(view.q).filter(t => t.value.length > 1).map(t => t.value), flat = plain(text);
  if (!words.length || flat.length !== text.length) return text;   // an accent changed the length: do not guess
  const out = [];
  for (let i = 0; i < text.length;) {
    const hits = words.map(w => [flat.indexOf(w, i), w.length]).filter(([at]) => at >= 0).sort((x, y) => x[0] - y[0] || y[1] - x[1]);
    if (!hits.length) { out.push(text.slice(i)); break; }
    const [at, size] = hits[0];
    out.push(text.slice(i, at), h("mark", {}, text.slice(at, at + size)));
    i = at + size;
  }
  return out;
}
const badge = a => h("span", { class: "state " + a.state }, icon(STATE_ICONS[a.state] ?? a.state), STATES[a.state] ?? a.state);
function buttons(a, where) {
  return (CHOICES[a.base] ?? []).map(verb => h("button", {
    type: "button", class: verb === "approve" && where !== "row" ? "primary" : null, "data-key": `${where}-${verb}-${a.id}`,
    "aria-label": `${VERBS[verb]}: ${a.what}`,
    on: { click: event => { event.stopPropagation(); decide(a, verb); } },
  }, VERBS[verb]));
}
function note(a) {
  if (a.base === "active") return a.expires ? `Se deshace sola en ${span(a.expires - server.now)}` : "No caduca";
  if (a.state === "pending") return `Desde hace ${span(server.now - a.created)}`;
  if (a.decided_by) return a.decided_by === "timer" ? "Al caducar" : "Por una persona";
  return a.state === "denied" ? "El motor se negó" : "";
}

function drawTop() {
  const safe = server.profile === "hardened";
  swap($("profile"), icon(safe ? "active" : "failed"), safe ? "Perfil protegido" : "Perfil sin protecciones");
  $("profile").className = "profile" + (safe ? "" : " risky");
  $("profile").title = safe ? "Solo actúa contra quien se autenticó, respeta las cuentas protegidas y limita las acciones automáticas."
    : "Actúa contra cualquier dato que aparezca en la alerta. Sirve para comparar, no para defender.";
  const waiting = actions.filter(a => a.state === "pending").length;
  document.title = (waiting ? `(${waiting}) ` : "") + "Backfire";
}

function drawQueue() {
  const waiting = actions.filter(a => a.state === "pending").reverse();   // first come, first served
  $("queue").hidden = !waiting.length;
  // It ignores the filters on purpose: a decision must not hide behind a search.
  swap($("queue"), h("h2", {}, icon("pending"), waiting.length === 1 ? "Una acción espera tu aprobación" : `${waiting.length} acciones esperan tu aprobación`),
    h("ul", {}, waiting.map(a => h("li", {},
      h("button", { type: "button", class: "go", "data-key": "queue-" + a.id, on: { click: () => show(a.id) } },
        h("strong", {}, a.title, " ", h("span", { class: "subject" }, a.subject)), h("span", { class: "phrase" }, a.phrase)),
      h("div", { class: "buttons" }, buttons(a, "queue"))))));
}

function drawRail() {
  const option = (group, key, label, count, on) => h("label", { class: count ? "" : "none" },
    h("input", { type: group === "period" ? "radio" : "checkbox", name: group, checked: on, "data-key": `${group}-${key}`, on: { change: () => {
      if (group === "period") view.period = key; else if (!view[group].delete(key)) view[group].add(key);
      draw();
    } } }), h("span", {}, label), h("b", {}, count));
  const groups = Object.entries(GROUPS).map(([group, [title, value, name]]) => {
    const counts = new Map(actions.map(a => [value(a), 0]));
    for (const a of chosen(group)) counts.set(value(a), counts.get(value(a)) + 1);
    const order = Object.keys({ state: STATES, technique: TECHNIQUES, kind: KINDS }[group]);
    const keys = [...counts.keys()].sort((x, y) => order.indexOf(x) - order.indexOf(y));
    return keys.length > 0 && h("fieldset", {}, h("legend", {}, title), keys.map(key => option(group, key, name(key), counts.get(key), view[group].has(key))));
  });
  const recent = chosen("period");
  swap($("rail"), h("div", { class: "rail-head" }, h("h2", {}, "Filtros"),
      h("button", { type: "button", class: "quiet close-rail", "data-key": "close-rail", "aria-label": "Cerrar filtros", on: { click: () => $("app").classList.remove("rail-open") } }, icon("rejected"))),
    h("fieldset", {}, h("legend", {}, "Periodo"), Object.entries(PERIODS).map(([key, [label, length]]) =>
      option("period", key, label, recent.filter(a => a.created >= server.now - length).length, view.period === key))), groups);
}

/* The race: how long after the attack each step of the defence arrived. Logarithmic, because a
   tenth of a second and half a minute both matter here. */
const FROM = 0.1, TICKS = [0.1, 1, 10, 100, 1000, 10000];
let to = 60;   // grows if something took longer than a minute
const place = x => Math.log(Math.min(Math.max(x, FROM), to) / FROM) / Math.log(to / FROM);
const shape = (stage, x, y, size = 1) => stage === "detected" ? s("circle", { class: "detected", cx: x, cy: y, r: 3.5 * size })
  : stage === "ordered" ? s("rect", { class: "ordered", x: x - 1.75, y: y - 5.5 * size, width: 3.5, height: 11 * size, rx: 1.5 })
  : s("circle", { class: "effective", cx: x, cy: y, r: 4.5 * size });
const timed = a => a.verdict === "auto" || a.detected != null ? STAGES.filter(([stage]) => a[stage] != null && (stage === "detected" || a.verdict === "auto")) : [];

function drawRace() {
  const box = $("race"), list = chosen().filter(a => timed(a).length), width = Math.max(box.clientWidth - 2, 240);
  if (!list.length) return swap(box, h("h2", {}, "Tiempo de respuesta"), h("p", { class: "quietly" }, actions.length ? "Ninguna de estas acciones tiene tiempos medidos." : "Aquí verás cuánto tarda cada respuesta en llegar."));
  const left = 112, right = 62, lane = 36, top = 6, plot = width - left - right, bottom = top + lane * STAGES.length, X = x => left + place(x) * plot;
  const marks = [], rows = [], ticks = TICKS.filter(t => t <= to), minor = ticks.map(t => t * 3).filter(t => t <= to);
  STAGES.forEach(([stage, label], i) => {
    const y = top + lane * i + lane / 2, points = list.filter(a => timed(a).some(([name]) => name === stage)).map(a => ({ a, x: X(a[stage]) })).sort((p, q) => p.x - q.x);
    rows.push(s("line", { class: "lane", x1: left, x2: left + plot, y1: y, y2: y }), shape(stage, 7, y), s("text", { x: 19, y: y + 4 }, label));
    if (points.length) {
      const sorted = points.map(p => p.a[stage]).sort((p, q) => p - q), half = sorted.length >> 1;
      rows.push(s("text", { class: "median", x: width - 2, y: y + 4, "text-anchor": "end" }, secs(sorted.length % 2 ? sorted[half] : (sorted[half - 1] + sorted[half]) / 2)));
    }
    const placed = [];
    for (const p of points) {   // dots that would cover each other step aside
      p.y = y + ([0, -8, 8, -4, 4].find(d => !placed.some(o => Math.abs(o.x - p.x) < 9 && Math.abs(o.d - d) < 8)) ?? 0);
      placed.push({ x: p.x, d: p.y - y });
      marks.push({ ...p, stage, label });
    }
  });
  const drawing = s("svg", { width, height: bottom + 22, role: "img", "data-key": "race", tabindex: 0,
    "aria-label": `Segundos entre el ataque y cada paso de la respuesta, en ${list.length} acciones. Los mismos datos están en la tabla. Flechas para recorrerlas.`,
    on: { keydown: event => walk(event, list), blur: () => hint(null) } },
    minor.map(t => s("line", { class: "minor", x1: X(t), x2: X(t), y1: top, y2: bottom })),
    ticks.map(t => s("line", { class: "tick", x1: X(t), x2: X(t), y1: top, y2: bottom })),
    ticks.map(t => s("text", { class: "axis", x: X(t), y: bottom + 16, "text-anchor": "middle" }, t.toLocaleString("es-ES") + " s")),
    s("text", { class: "axis", x: width - 2, y: bottom + 16, "text-anchor": "end" }, "mediana"), rows,
    s("polyline", { class: "run" }),
    marks.map(m => s("g", { class: "mark", "data-id": m.a.id,
        on: { pointerenter: event => hint(m, event.currentTarget), pointerleave: () => hint(null), click: () => show(m.a.id) } },
      s("circle", { class: "reach", cx: m.x, cy: m.y, r: 12 }), shape(m.stage, m.x, m.y))));
  swap(box, h("h2", {}, "Tiempo de respuesta"), h("p", { class: "quietly" }, "Segundos desde el ataque hasta cada paso. Cada marca es una acción."), drawing);
  shade();
}
function hint(mark, at) {
  $("tip").hidden = !mark;
  if (mark) {
    $("tip").replaceChildren(h("strong", {}, secs(mark.a[mark.stage])), h("span", {}, `${mark.label}: ${mark.a.what}`));
    const spot = at.getBoundingClientRect(), tip = $("tip").getBoundingClientRect();
    $("tip").style.left = Math.min(Math.max(8, spot.left + spot.width / 2 - tip.width / 2), innerWidth - tip.width - 8) + "px";
    $("tip").style.top = spot.top - tip.height - 6 + "px";
  }
  mind(mark?.a.id ?? null);
}
function mind(id) {   // the same action lights up in the chart and in the table
  view.near = id;
  for (const row of $("rows").children) row.classList.toggle("near", Number(row.dataset.id) === id);
  shade();
}
function shade() {
  const marks = [...$("race").querySelectorAll(".mark")], focus = view.near ?? view.open;
  const near = marks.filter(mark => Number(mark.dataset.id) === focus);
  for (const mark of marks) mark.setAttribute("class", "mark" + (!near.length ? "" : near.includes(mark) ? " near" : " far"));
  $("race").querySelector(".run")?.setAttribute("points", near.map(mark => ["cx", "cy"].map(at => mark.firstChild.getAttribute(at))).join(" "));
}
function walk(event, list) {
  const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[event.key];
  if (event.key === "Enter" && view.near) return show(view.near);
  if (!step) return;
  event.preventDefault();
  const at = list.findIndex(a => a.id === view.near), next = list[(at + step + list.length) % list.length], last = timed(next).at(-1);
  mind(next.id);
  const spot = [...$("race").querySelectorAll(".mark.near")].at(-1);
  if (spot) hint({ a: next, stage: last[0], label: last[1] }, spot);
}

function track(a) {
  const steps = timed(a);
  if (!steps.length) return null;
  const width = 116, X = x => 6 + place(x) * (width - 12);
  return s("svg", { class: "track", width, height: 14, "aria-hidden": "true" }, s("line", { class: "lane", x1: 2, x2: width - 2, y1: 7, y2: 7 }),
    steps.map(([stage]) => shape(stage, X(a[stage]), 7, 0.8)));
}
const pace = a => a.verdict !== "auto" ? null : a.effective ?? a.ordered;

const COLUMNS = [["id", "Hora", a => a.id], ["title", "Acción", a => a.title + a.subject], ["name", "Técnica", a => a.name],
  ["state", "Estado", a => Object.keys(STATES).indexOf(a.state)], ["pace", "Respuesta", a => pace(a) ?? Infinity], [null, ""]];
function drawTable() {
  const list = chosen(), value = COLUMNS.find(([key]) => key === view.sort)[2];
  list.sort((x, y) => (value(x) > value(y) ? 1 : value(x) < value(y) ? -1 : x.id - y.id) * (view.down ? -1 : 1));
  swap($("head"), COLUMNS.map(([key, label]) => !key ? h("th", {}, h("span", { class: "unseen" }, "Decidir")) : h("th", { class: "c-" + key, "aria-sort": view.sort === key ? (view.down ? "descending" : "ascending") : null },
    h("button", { type: "button", "data-key": "sort-" + key, title: key === "pace" ? "Segundos desde el ataque hasta que el servidor confirma. Las marcas son las mismas que en el gráfico." : null,
      on: { click: () => { view.down = view.sort === key ? !view.down : key === "id"; view.sort = key; draw(); } } }, label))));
  const today = day(server.now);
  swap($("rows"), list.map(a => h("tr", { "data-id": a.id, class: [view.open === a.id && "open", view.near === a.id && "near", newest != null && a.id > newest && "fresh"].filter(Boolean).join(" "),
      on: { click: () => show(a.id), pointerenter: () => mind(a.id), pointerleave: () => mind(null) } },
    h("td", { class: "c-id" }, h("time", {}, clock(a.created)), h("small", {}, day(a.created) === today ? "n.º " + a.id : day(a.created))),
    h("td", { class: "c-title" }, h("div", { class: "what" }, icon(a.kind), h("div", {}, h("button", { type: "button", class: "go", "data-key": "row-" + a.id, "aria-expanded": String(view.open === a.id) }, h("strong", {}, a.title), " ", h("span", { class: "subject" }, lit(a.subject))), h("small", {}, lit(a.phrase))))),
    h("td", { class: "c-name" }, lit(a.name), h("small", {}, lit(a.mitre), a.mitre && ", ", "regla ", lit(a.rule_id ?? "desconocida"))),
    h("td", { class: "c-state" }, badge(a), h("small", {}, note(a))),
    h("td", { class: "c-pace" }, pace(a) == null ? h("span", { class: "quietly" }, { auto: "Sin medir", deny: "No se actúa" }[a.verdict] ?? "Decide una persona") : h("b", {}, secs(pace(a))), track(a)),
    h("td", { class: "c-do" }, buttons(a, "row")))));
  const older = actions.at(-1)?.id > 1, all = older ? `las ${actions.length} más recientes` : actions.length;   // the engine sends the last 200
  $("count").textContent = list.length === actions.length ? (older ? `solo ${all}` : all) : `${list.length} de ${all}`;
  const chips = [view.q.trim() && [`«${view.q.trim()}»`, () => { view.q = $("q").value = ""; }], view.period !== "all" && [PERIODS[view.period][0], () => { view.period = "all"; }],
    ...Object.entries(GROUPS).flatMap(([group, [, , name]]) => [...view[group]].map(key => [name(key), () => view[group].delete(key)]))].filter(Boolean);
  swap($("chips"), chips.map(([label, drop]) => h("button", { type: "button", class: "chip", "data-key": "chip-" + label, "aria-label": "Quitar filtro " + label, on: { click: () => { drop(); draw(); } } }, h("span", {}, label), icon("rejected"))),
    chips.length > 1 && h("button", { type: "button", class: "quiet", "data-key": "clear", on: { click: clear } }, "Quitar todos"));
  $("export").disabled = !list.length;
  $("empty").hidden = !!list.length;
  if (!list.length) swap($("empty"), ...(actions.length
    ? [h("h3", {}, "Nada coincide con esta búsqueda"), h("p", {}, "Prueba con menos palabras o quita algún filtro."), h("button", { type: "button", "data-key": "empty-clear", on: { click: clear } }, "Quitar filtros")]
    : [h("h3", {}, "Todavía no ha pasado nada"), h("p", {}, "Cuando Wazuh detecte un ataque, aquí aparecerá qué ha decidido el motor y por qué.")]));
}

function drawDetail() {
  const a = actions.find(x => x.id === view.open), box = $("detail");
  box.hidden = !a;
  if (!a) return;
  const steps = [[a.event_time, "Ocurre en Windows"], [a.alert_time, "Wazuh avisa"], [a.received, "El motor lo recibe"],
    [a.executed, a.reason === "the server did it by itself" ? "El servidor actúa por su cuenta" : "Se envía la orden"],
    [a.confirmed !== a.executed ? a.confirmed : null, "El servidor confirma"], [a.reverted, a.decided_by === "timer" ? "Caduca y se deshace" : "Una persona la revierte"]]
    .filter(([t]) => t != null).sort((x, y) => x[0] - y[0]);
  const pivot = (value, fallback, query = value) => value ? h("button", { type: "button", class: "pivot", title: "Buscar todo lo relacionado", "data-key": "pivot-" + query, on: { click: () => look(query) } }, value) : h("span", { class: "quietly" }, fallback);
  const facts = rows => h("dl", {}, rows.filter(Boolean).map(([label, ...value]) => h("div", {}, h("dt", {}, label), h("dd", {}, ...value))));
  swap(box,
    h("div", { class: "detail-head" }, h("h2", {}, icon(a.kind), a.title), h("button", { type: "button", class: "quiet square", "data-key": "close", "aria-label": "Cerrar detalle", on: { click: () => show(null) } }, icon("rejected"))),
    h("p", { class: "who" }, a.subject), badge(a), h("p", { class: "phrase" }, a.phrase),
    a.error && h("p", { class: "wrong" }, a.error),
    (CHOICES[a.base] ?? []).length > 0 && h("div", { class: "buttons" }, buttons(a, "detail")),
    h("h3", {}, "Por qué"), h("p", {}, a.why),
    h("h3", {}, "Cronología"), h("ol", {}, steps.map(([t, label]) => h("li", {}, h("span", {}, label), h("time", {}, instant(t)),
      h("b", {}, a.event_time == null || t === a.event_time ? "" : "+" + (t - a.event_time < 120 ? secs(t - a.event_time) : span(t - a.event_time)))))),
    a.base === "active" && h("p", { class: "quietly" }, note(a) + "."),
    h("h3", {}, "Quién es quién"), facts([
      ["Actuó", pivot(a.actor, "La alerta no lo dice")],
      a.named && ["Nombrada", pivot(a.named), h("small", {}, a.actor || !a.reason.endsWith("seen in the alert") ? "No se toca: ese nombre lo elige el atacante."
        : "Este perfil la castiga, aunque ese nombre lo elija el atacante.")],
      a.source_ip && ["Desde", pivot(a.source_ip)]]),
    h("h3", {}, "Detección"), facts([
      ["Técnica", a.mitre ? h("a", { href: "https://attack.mitre.org/techniques/" + a.mitre.replace(".", "/") + "/", target: "_blank", rel: "noreferrer" }, `${a.name}, ${a.mitre}`) : a.name],
      ["Regla de Wazuh", pivot(a.rule_id, "Desconocida", "regla:" + a.rule_id)], ["Equipo", "Agente " + a.agent_id], ["Alerta", h("code", {}, a.alert_id)], ["Acción", "n.º " + a.id]]));
}
function show(id) {
  const from = view.open;
  view.open = id === from ? null : id;
  draw();
  if (view.open == null && from != null) $("rows").querySelector(`[data-key="row-${from}"]`)?.focus({ preventScroll: true });
  else if (view.open != null) $("detail").scrollTop = 0;
}
function draw() { drawRail(); drawRace(); drawTable(); drawDetail(); }

/* ---- Deciding ------------------------------------------------------------------------------ */

// A question only where a mistake would hurt: an account of a real person, or a forged certificate.
function doubt(a, verb) {
  const length = server.ttl?.[a.kind];
  if (verb === "approve" && a.kind === "disable_user") return [`¿Desactivar ${a.target}?`, `No podrá iniciar sesión.${length ? ` Se deshace sola en ${span(length)}, o antes si la reviertes.` : ""}`];
  if (verb === "revert" && a.kind === "revoke_cert") return ["¿Revertir la revocación?", `El certificado volverá a servir para entrar como ${a.named ?? "otra cuenta"}. Hazlo solo si has comprobado que es legítimo.`];
  return null;
}
function ask(title, text, yes) {
  $("ask-title").textContent = title; $("ask-text").textContent = text; $("ask-yes").textContent = yes;
  $("ask").showModal();
  return new Promise(done => {
    const end = answer => { $("ask").close(); $("ask-yes").onclick = $("ask-no").onclick = $("ask").onclose = null; done(answer); };
    $("ask-yes").onclick = () => end(true); $("ask-no").onclick = () => end(false); $("ask").onclose = () => end(false);
  });
}
const DONE = { approve: a => `Aprobada. Orden enviada: ${a.what}.`, reject: a => `Rechazada. No se hará nada con ${a.subject}.`,
  revert: a => a.kind === "block_ip" ? `Revertida. ${a.target} ya no está bloqueada.` : a.kind === "disable_user" ? `Revertida. ${a.target} vuelve a estar activa.` : `Revertida. El certificado ${a.target} vuelve a ser válido.` };
async function decide(a, verb) {
  const question = doubt(a, verb);
  if (sending.has(a.id) || (question && !await ask(...question, VERBS[verb]))) return;
  let answer;
  sending.add(a.id); say("Enviando…");
  try { answer = await call(`/api/actions/${a.id}/${verb}`, "POST"); } catch { return say("No hay respuesta del motor. Mira el estado de la acción antes de repetirlo.", true); } finally { sending.delete(a.id); }
  await load(true);
  if (answer.ok) say(DONE[verb](a));
  else if (answer.status === 409) say(`No se pudo ${VERBS[verb].toLowerCase()}. Mira su estado: puede que ya estuviera decidida o que el servidor no respondiera.`, true);
}
const sending = new Set();
let quiet, busy = false, moved = -Infinity;
function say(text, wrong) {
  $("toast").textContent = text; $("toast").className = "toast shown" + (wrong ? " wrong" : "");
  clearTimeout(quiet); quiet = setTimeout(() => $("toast").classList.remove("shown"), wrong ? 9000 : 5000);
}

function save() {
  const number = x => x == null ? "" : x.toFixed(2).replace(".", ",");
  // Excel runs cells that start like a formula, and these names come from attackers.
  const cell = x => { const t = String(x ?? ""); return `"${(/^[=+\-@\t\r]/.test(t) && !/^-[\d,]+$/.test(t) ? "'" + t : t).replaceAll('"', '""')}"`; };
  const lines = [["n.º", "fecha", "acción", "objetivo", "estado", "técnica", "ATT&CK", "regla", "origen", "actuó", "nombrada", "motivo", "alerta (s)", "orden (s)", "confirmación (s)"],
    ...chosen().map(a => [a.id, new Date(a.created * 1000).toISOString(), a.title, a.subject, STATES[a.state], a.name, a.mitre, a.rule_id, a.source_ip, a.actor, a.named, a.why, number(a.detected), number(a.ordered), number(a.effective)])];
  const url = URL.createObjectURL(new Blob(["\ufeff" + lines.map(line => line.map(cell).join(";")).join("\r\n")], { type: "text/csv" }));
  h("a", { href: url, download: `backfire-${new Date().toISOString().slice(0, 10)}.csv` }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  say(`Exportadas ${lines.length - 1} acciones.`);
}

/* ---- Talking to the engine ----------------------------------------------------------------- */

const call = (path, method = "GET") => fetch(path, { method, headers: { "X-Operator-Token": token }, signal: AbortSignal.timeout(25000) });
function enter(message) {   // back to the door
  sessionStorage.removeItem("t"); token = "";
  $("app").hidden = true; $("signin").hidden = false; $("token-error").textContent = message ?? "";
  $("token").value = ""; $("token").focus();
}
function online(yes) {
  const text = yes ? "En directo" : "Sin conexión con el motor";
  if ($("link").textContent !== text) $("link").textContent = text;   // or a screen reader would repeat it
  $("link").className = "live" + (yes ? "" : " lost"); $("work").classList.toggle("stale", !yes);
}
async function load(now) {
  if (!token || (busy && !now)) return;
  let answer, data;
  busy = true;
  try { answer = await call("/api/actions"); if (answer.ok) data = await answer.json(); } catch { /* no answer: handled below */ }
  busy = false;
  if (answer?.status === 401) return enter("Ese token no es correcto.");
  const first = $("app").hidden;
  online(!!data);
  if (!data) {   // keep the token: it will get in by itself when the engine is back
    if (first) { $("signin").hidden = false; $("token-error").textContent = "El motor no responde. ¿Está encendido el laboratorio?"; }
    return;
  }
  if (first) { $("signin").hidden = true; $("app").hidden = false; }
  server = data;
  const print = JSON.stringify(data.actions) + data.profile;
  if (!now && !first && print === drawn && data.now - asked < 30) return;   // relative times still need a repaint now and then
  if (!now && !first && performance.now() - moved < 1200) return;   // rows must not slide under a hand about to click
  const last = Math.max(0, ...actions.map(a => a.id));
  newest = first ? null : print === drawn ? newest : last;
  drawn = print; asked = data.now; actions = data.actions.map(read);
  to = Math.max(60, ...actions.flatMap(a => timed(a).map(([stage]) => a[stage])));
  drawTop(); drawTries(); drawQueue(); draw();
}

/* ---- Wiring -------------------------------------------------------------------------------- */

function theme(name) {
  document.documentElement.dataset.theme = name;
  const other = name === "dark" ? "claro" : "oscuro";
  swap($("theme"), icon(name === "dark" ? "sun" : "moon"));
  $("theme").setAttribute("aria-label", "Cambiar a tema " + other); $("theme").title = "Cambiar a tema " + other;
}
theme(localStorage.getItem("theme") === "light" ? "light" : "dark");
$("theme").onclick = () => { const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark"; localStorage.setItem("theme", next); theme(next); };
$("login").onsubmit = event => {
  event.preventDefault();
  // People paste the whole line of the file, or leave a blank at the end.
  token = $("token").value.trim().replace(/^BACKFIRE_OPERATOR_TOKEN\s*=\s*/, "");
  if (!token) return void ($("token-error").textContent = "Escribe el token.");
  sessionStorage.setItem("t", token); load(true);
};
$("exit").onclick = () => enter();
$("export").onclick = save;
for (const id of ["queue", "rows", "detail"]) $(id).addEventListener("pointermove", () => { moved = performance.now(); });
$("open-rail").onclick = () => { $("app").classList.add("rail-open"); $("rail").querySelector("input")?.focus(); };
$("q").oninput = () => { view.q = $("q").value; draw(); };
document.addEventListener("keydown", event => {
  const typing = /^(INPUT|TEXTAREA)$/.test(document.activeElement?.tagName) && document.activeElement.type !== "checkbox" && document.activeElement.type !== "radio";
  if (event.key === "/" && !typing && !$("app").hidden && !$("ask").open) { event.preventDefault(); $("q").select(); $("q").focus(); }
  if (event.key !== "Escape" || $("ask").open) return;
  if (document.activeElement === $("q")) { if (view.q) { view.q = $("q").value = ""; draw(); } else $("q").blur(); }
  else if ($("app").classList.contains("rail-open")) $("app").classList.remove("rail-open");
  else if (view.open != null) show(null);
});
let wide = 0;
new ResizeObserver(([{ contentRect }]) => { if (contentRect.width && contentRect.width !== wide) { wide = contentRect.width; drawRace(); } }).observe($("race"));
if (token) load(true); else enter();
setInterval(() => load(), 3000);
