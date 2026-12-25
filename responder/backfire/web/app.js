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

const MITRE = { password_spray: "T1110.003", asrep_roast: "T1558.004", kerberoast: "T1558.003", cert_request: "T1649", cert_issued: "T1649",
  cert_suspended: "T1649", cert_logon: "T1649", dcsync: "T1003.006" };
const PERIODS = { all: Infinity, hour: 3600, day: 86400, week: 604800 };
const CHOICES = { pending: ["reject", "approve"], active: ["revert"] };
const STAGES = ["detected", "ordered", "effective"];
const STATE_ICONS = { running: "sent", reverting: "reverted" };

/* ---- Words, dates and numbers -------------------------------------------------------------- */

let L, clock, day, instant, secs;   // the language in use, and how it writes
const plain = text => String(text ?? "").normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
// One pass, so a name that looks like a placeholder is not filled in turn.
const fill = (template, values) => template.replace(/\{(\w+)\}/g, (_, key) => values[key] ?? "");
function span(seconds) {
  const m = Math.round(seconds / 60), hours = Math.floor(m / 60), units = L.units;
  if (m < 1) return units.moment;
  if (m < 60) return fill(units.minutes, { n: m });
  if (m < 48 * 60) return fill(units.hours, { n: hours }) + (m % 60 && m < 600 ? " " + fill(units.minutes, { n: m % 60 }) : "");
  return fill(units.days, { n: Math.floor(m / 1440) });
}
function speak(code) {
  L = TEXT[code];
  document.documentElement.lang = code;
  const date = options => { const format = new Intl.DateTimeFormat(L.locale, options); return t => format.format(t * 1000); };
  clock = date({ timeStyle: "medium" }); day = date({ day: "numeric", month: "short" });
  instant = date({ hour: "2-digit", minute: "2-digit", second: "2-digit", fractionalSecondDigits: 1 });
  const [rough, fine] = [1, 2].map(digits => new Intl.NumberFormat(L.locale, { minimumFractionDigits: 1, maximumFractionDigits: digits }));
  secs = x => (x < 0.95 ? fine : rough).format(x) + " s";
  for (const node of document.querySelectorAll("[data-t]")) node.textContent = L[node.dataset.t];
  for (const node of document.querySelectorAll("[data-label]")) node.setAttribute("aria-label", L[node.dataset.label]);
  $("q").placeholder = L.search;
  for (const node of document.querySelectorAll(".language")) { node.textContent = code === "es" ? "EN" : "ES"; node.title = L.other; node.setAttribute("aria-label", L.other); }
  theme(document.documentElement.dataset.theme);
  if (server.actions) { online(!$("link").classList.contains("lost")); actions = server.actions.map(read); drawAll(); }
}

/* ---- State --------------------------------------------------------------------------------- */

let token = sessionStorage.getItem("t") || "";
let actions = [], server = { profile: "", now: 0, ttl: {} }, drawn = "", newest = null, asked = 0;
const view = { q: "", period: "all", state: new Set(), technique: new Set(), kind: new Set(), sort: "id", down: true, open: null, near: null };

function read(raw) {
  const [name, says] = L.techniques[raw.technique] ?? [raw.technique, L.unknown_alert], title = L.kinds[raw.kind] ?? raw.kind;
  const since = t => t != null && raw.event_time != null ? t - raw.event_time : null, named = raw.named ?? L.somebody;
  const subject = raw.kind === "revoke_cert" ? fill(L.certificate, { id: raw.target, named }) : raw.target;
  const phrase = fill(says, { ip: raw.source_ip ?? L.somewhere, actor: raw.actor ?? L.someone, named });
  const a = {
    ...raw, name, title, subject, mitre: MITRE[raw.technique] ?? "", why: L.reasons[raw.reason] ?? raw.reason,
    state: raw.state === "active" && raw.confirmed == null ? "sent" : raw.state, base: raw.state,   // base: as the engine calls it
    // Account names keep their case; only our own words get a capital.
    phrase: [L.someone, L.somewhere].some(word => phrase.startsWith(word)) ? phrase[0].toUpperCase() + phrase.slice(1) : phrase,
    what: title[0].toLowerCase() + title.slice(1) + (raw.kind === "revoke_cert" ? ", " : " ") + subject,
    detected: since(raw.alert_time), ordered: since(raw.executed), effective: since(raw.confirmed),
  };
  a.text = plain([a.id, a.title, a.subject, a.name, a.mitre, a.rule_id, a.phrase, a.source_ip, a.actor, a.named, L.states[a.state], a.error].join(" "));
  return a;
}

/* ---- Search and filters -------------------------------------------------------------------- */

const FIELDS = {
  id: a => a.id, rule: a => a.rule_id, technique: a => `${a.name} ${a.mitre}`, status: a => L.states[a.state], action: a => a.title,
  ip: a => [a.source_ip, a.kind === "block_ip" && a.target].filter(Boolean).join(" "),
  account: a => [a.actor, a.named, a.kind === "disable_user" && a.target].filter(Boolean).join(" "),
};
// Whoever learnt the field names in one language can keep using them in the other.
const NAMES = Object.fromEntries([["id", "id"], ["action", "action"], ["accion", "action"],
  ...Object.values(TEXT).flatMap(words => Object.entries(words.fields).map(([field, [name]]) => [name, field]))]);
const terms = query => plain(query).split(/\s+/).filter(Boolean).map(word => {
  const [, name, value] = word.match(/^([a-z]+):(.+)$/) ?? [];
  return Object.hasOwn(NAMES, name) ? { field: NAMES[name], value } : { value: word };
});
const fits = (a, list) => list.every(({ field, value }) =>
  field === "id" ? String(a.id) === value : (field ? plain(FIELDS[field](a)) : a.text).includes(value));

const GROUPS = { state: [a => a.state, key => L.states[key] ?? key], technique: [a => a.technique, key => (L.techniques[key] ?? [key])[0]], kind: [a => a.kind, key => L.kinds[key] ?? key] };
function chosen(except) {
  const list = terms(view.q), oldest = server.now - PERIODS[view.period];
  return actions.filter(a => fits(a, list) && (except === "period" || a.created >= oldest)
    && Object.entries(GROUPS).every(([group, [value]]) => group === except || !view[group].size || view[group].has(value(a))));
}
function clear() {
  view.q = $("q").value = ""; view.period = "all";
  for (const group of Object.keys(GROUPS)) view[group].clear();
  draw();
}
function drawTries() {
  const first = pick => actions.map(pick).find(Boolean);
  const samples = { account: first(a => a.actor), ip: first(a => a.source_ip), technique: first(a => a.mitre), rule: first(a => a.rule_id),
    status: plain(first(a => L.states[a.state])).split(/[ ,]/)[0] };
  swap($("tries"), h("p", {}, L.search_try), Object.entries(L.fields).filter(([field]) => samples[field]).map(([field, [name, meaning]]) =>
    h("button", { type: "button", on: { pointerdown: event => event.preventDefault(), click: () => look(`${name}:${samples[field]}`) } }, h("code", {}, `${name}:${samples[field]}`), h("span", {}, meaning))));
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
const badge = a => h("span", { class: "state " + a.state }, icon(STATE_ICONS[a.state] ?? a.state), L.states[a.state] ?? a.state);
function buttons(a, where) {
  return (CHOICES[a.base] ?? []).map(verb => h("button", {
    type: "button", class: verb === "approve" && where !== "row" ? "primary" : null, "data-key": `${where}-${verb}-${a.id}`,
    "aria-label": `${L.verbs[verb]}: ${a.what}`,
    on: { click: event => { event.stopPropagation(); decide(a, verb); } },
  }, L.verbs[verb]));
}
function note(a) {
  if (a.base === "active") return a.expires ? fill(L.undoes, { time: span(a.expires - server.now) }) : L.never;
  if (a.state === "pending") return fill(L.since, { time: span(server.now - a.created) });
  if (a.decided_by) return a.decided_by === "timer" ? L.expired : L.by_person;
  return a.state === "denied" ? L.refused : "";
}

function drawTop() {
  const safe = server.profile === "hardened";
  swap($("profile"), icon(safe ? "active" : "failed"), safe ? L.safe : L.risky);
  $("profile").className = "profile" + (safe ? "" : " risky");
  $("profile").title = safe ? L.safe_why : L.risky_why;
  const waiting = actions.filter(a => a.state === "pending").length;
  document.title = (waiting ? `(${waiting}) ` : "") + "Backfire";
}

function drawQueue() {
  const waiting = actions.filter(a => a.state === "pending").reverse();   // first come, first served
  $("queue").hidden = !waiting.length;
  // It ignores the filters on purpose: a decision must not hide behind a search.
  swap($("queue"), h("h2", {}, icon("pending"), waiting.length === 1 ? L.queue_one : fill(L.queue_many, { n: waiting.length })),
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
  const groups = Object.entries(GROUPS).map(([group, [value, name]]) => {
    const counts = new Map(actions.map(a => [value(a), 0]));
    for (const a of chosen(group)) counts.set(value(a), counts.get(value(a)) + 1);
    const order = Object.keys({ state: L.states, technique: L.techniques, kind: L.kinds }[group]);
    const keys = [...counts.keys()].sort((x, y) => order.indexOf(x) - order.indexOf(y));
    return keys.length > 0 && h("fieldset", {}, h("legend", {}, L[group]), keys.map(key => option(group, key, name(key), counts.get(key), view[group].has(key))));
  });
  const recent = chosen("period");
  swap($("rail"), h("div", { class: "rail-head" }, h("h2", {}, L.filters),
      h("button", { type: "button", class: "quiet close-rail", "data-key": "close-rail", "aria-label": L.filters_close, on: { click: () => $("app").classList.remove("rail-open") } }, icon("rejected"))),
    h("fieldset", {}, h("legend", {}, L.period), Object.entries(PERIODS).map(([key, length]) =>
      option("period", key, L.periods[key], recent.filter(a => a.created >= server.now - length).length, view.period === key))), groups);
}

/* The race: how long after the attack each step of the defence arrived. Logarithmic, because a
   tenth of a second and half a minute both matter here. */
const FROM = 0.1, TICKS = [0.1, 1, 10, 100, 1000, 10000];
let to = 60;   // grows if something took longer than a minute
const place = x => Math.log(Math.min(Math.max(x, FROM), to) / FROM) / Math.log(to / FROM);
const shape = (stage, x, y, size = 1) => stage === "detected" ? s("circle", { class: "detected", cx: x, cy: y, r: 3.5 * size })
  : stage === "ordered" ? s("rect", { class: "ordered", x: x - 1.75, y: y - 5.5 * size, width: 3.5, height: 11 * size, rx: 1.5 })
  : s("circle", { class: "effective", cx: x, cy: y, r: 4.5 * size });
const timed = a => a.verdict === "auto" || a.detected != null ? STAGES.filter(stage => a[stage] != null && (stage === "detected" || a.verdict === "auto")) : [];

function drawRace() {
  const box = $("race"), list = chosen().filter(a => timed(a).length), width = Math.max(box.clientWidth - 2, 240);
  if (!list.length) return swap(box, h("h2", {}, L.race), h("p", { class: "quietly" }, actions.length ? L.race_none : L.race_empty));
  const left = 112, right = 62, lane = 36, top = 6, plot = width - left - right, bottom = top + lane * STAGES.length, X = x => left + place(x) * plot;
  const marks = [], rows = [], ticks = TICKS.filter(t => t <= to), minor = ticks.map(t => t * 3).filter(t => t <= to);
  STAGES.forEach((stage, i) => {
    const y = top + lane * i + lane / 2, points = list.filter(a => timed(a).includes(stage)).map(a => ({ a, x: X(a[stage]) })).sort((p, q) => p.x - q.x);
    rows.push(s("line", { class: "lane", x1: left, x2: left + plot, y1: y, y2: y }), shape(stage, 7, y), s("text", { x: 19, y: y + 4 }, L.stages[stage]));
    if (points.length) {
      const sorted = points.map(p => p.a[stage]).sort((p, q) => p - q), half = sorted.length >> 1;
      rows.push(s("text", { class: "median", x: width - 2, y: y + 4, "text-anchor": "end" }, secs(sorted.length % 2 ? sorted[half] : (sorted[half - 1] + sorted[half]) / 2)));
    }
    const placed = [];
    for (const p of points) {   // dots that would cover each other step aside
      p.y = y + ([0, -8, 8, -4, 4].find(d => !placed.some(o => Math.abs(o.x - p.x) < 9 && Math.abs(o.d - d) < 8)) ?? 0);
      placed.push({ x: p.x, d: p.y - y });
      marks.push({ ...p, stage });
    }
  });
  const drawing = s("svg", { width, height: bottom + 22, role: "img", "data-key": "race", tabindex: 0,
    "aria-label": fill(L.race_label, { n: list.length }),
    on: { keydown: event => walk(event, list), blur: () => hint(null) } },
    minor.map(t => s("line", { class: "minor", x1: X(t), x2: X(t), y1: top, y2: bottom })),
    ticks.map(t => s("line", { class: "tick", x1: X(t), x2: X(t), y1: top, y2: bottom })),
    ticks.map(t => s("text", { class: "axis", x: X(t), y: bottom + 16, "text-anchor": "middle" }, t.toLocaleString(L.locale) + " s")),
    s("text", { class: "axis", x: width - 2, y: bottom + 16, "text-anchor": "end" }, L.median), rows,
    s("polyline", { class: "run" }),
    marks.map(m => s("g", { class: "mark", "data-id": m.a.id,
        on: { pointerenter: event => hint(m, event.currentTarget), pointerleave: () => hint(null), click: () => show(m.a.id) } },
      s("circle", { class: "reach", cx: m.x, cy: m.y, r: 12 }), shape(m.stage, m.x, m.y))));
  swap(box, h("h2", {}, L.race), h("p", { class: "quietly" }, L.race_help), drawing);
  shade();
}
function hint(mark, at) {
  $("tip").hidden = !mark;
  if (mark) {
    $("tip").replaceChildren(h("strong", {}, secs(mark.a[mark.stage])), h("span", {}, `${L.stages[mark.stage]}: ${mark.a.what}`));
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
  if (spot) hint({ a: next, stage: last }, spot);
}

function track(a) {
  const steps = timed(a);
  if (!steps.length) return null;
  const width = 116, X = x => 6 + place(x) * (width - 12);
  return s("svg", { class: "track", width, height: 14, "aria-hidden": "true" }, s("line", { class: "lane", x1: 2, x2: width - 2, y1: 7, y2: 7 }),
    steps.map(stage => shape(stage, X(a[stage]), 7, 0.8)));
}
const pace = a => a.verdict !== "auto" ? null : a.effective ?? a.ordered;

// Column, the word that heads it, and what it sorts by.
const COLUMNS = [["id", "time", a => a.id], ["title", "kind", a => a.title + a.subject], ["name", "technique", a => a.name],
  ["state", "state", a => Object.keys(L.states).indexOf(a.state)], ["pace", "response", a => pace(a) ?? Infinity], [null, "decide"]];
function drawTable() {
  const list = chosen(), value = COLUMNS.find(([key]) => key === view.sort)[2];
  list.sort((x, y) => (value(x) > value(y) ? 1 : value(x) < value(y) ? -1 : x.id - y.id) * (view.down ? -1 : 1));
  swap($("head"), COLUMNS.map(([key, word]) => !key ? h("th", {}, h("span", { class: "unseen" }, L[word])) : h("th", { class: "c-" + key, "aria-sort": view.sort === key ? (view.down ? "descending" : "ascending") : null },
    h("button", { type: "button", "data-key": "sort-" + key, title: key === "pace" ? L.response_help : null,
      on: { click: () => { view.down = view.sort === key ? !view.down : key === "id"; view.sort = key; draw(); } } }, L[word]))));
  const today = day(server.now);
  swap($("rows"), list.map(a => h("tr", { "data-id": a.id, class: [view.open === a.id && "open", view.near === a.id && "near", newest != null && a.id > newest && "fresh"].filter(Boolean).join(" "),
      on: { click: () => show(a.id), pointerenter: () => mind(a.id), pointerleave: () => mind(null) } },
    h("td", { class: "c-id" }, h("time", {}, clock(a.created)), h("small", {}, day(a.created) === today ? fill(L.number, a) : day(a.created))),
    h("td", { class: "c-title" }, h("div", { class: "what" }, icon(a.kind), h("div", {}, h("button", { type: "button", class: "go", "data-key": "row-" + a.id, "aria-expanded": String(view.open === a.id) }, h("strong", {}, a.title), " ", h("span", { class: "subject" }, lit(a.subject))), h("small", {}, lit(a.phrase))))),
    h("td", { class: "c-name" }, lit(a.name), h("small", {}, lit(a.mitre), a.mitre && ", ", lit(fill(L.rule, { id: a.rule_id ?? L.unknown })))),
    h("td", { class: "c-state" }, badge(a), h("small", {}, note(a))),
    h("td", { class: "c-pace" }, pace(a) == null ? h("span", { class: "quietly" }, { auto: L.unmeasured, deny: L.no_action }[a.verdict] ?? L.human) : h("b", {}, secs(pace(a))), track(a)),
    h("td", { class: "c-do" }, buttons(a, "row")))));
  const older = actions.at(-1)?.id > 1, all = older ? fill(L.recent, { n: actions.length }) : actions.length;   // the engine sends the last 200
  $("count").textContent = list.length === actions.length ? (older ? fill(L.only, { all }) : all) : fill(L.count, { n: list.length, all });
  const chips = [view.q.trim() && [`«${view.q.trim()}»`, () => { view.q = $("q").value = ""; }], view.period !== "all" && [L.periods[view.period], () => { view.period = "all"; }],
    ...Object.entries(GROUPS).flatMap(([group, [, name]]) => [...view[group]].map(key => [name(key), () => view[group].delete(key)]))].filter(Boolean);
  swap($("chips"), chips.map(([label, drop]) => h("button", { type: "button", class: "chip", "data-key": "chip-" + label, "aria-label": fill(L.drop, { name: label }), on: { click: () => { drop(); draw(); } } }, h("span", {}, label), icon("rejected"))),
    chips.length > 1 && h("button", { type: "button", class: "quiet", "data-key": "clear", on: { click: clear } }, L.clear_all));
  $("export").disabled = !list.length;
  $("empty").hidden = !!list.length;
  if (!list.length) swap($("empty"), ...(actions.length
    ? [h("h3", {}, L.nothing), h("p", {}, L.nothing_help), h("button", { type: "button", "data-key": "empty-clear", on: { click: clear } }, L.clear)]
    : [h("h3", {}, L.calm), h("p", {}, L.calm_help)]));
}

function drawDetail() {
  const a = actions.find(x => x.id === view.open), box = $("detail");
  box.hidden = !a;
  if (!a) return;
  const steps = [[a.event_time, L.step_event], [a.alert_time, L.step_alert], [a.received, L.step_received],
    [a.executed, a.reason === "the server did it by itself" ? L.step_itself : L.step_order],
    [a.confirmed !== a.executed ? a.confirmed : null, L.step_confirmed], [a.reverted, a.decided_by === "timer" ? L.step_expired : L.step_reverted]]
    .filter(([t]) => t != null).sort((x, y) => x[0] - y[0]);
  const pivot = (value, fallback, query = value) => value ? h("button", { type: "button", class: "pivot", title: L.related, "data-key": "pivot-" + query, on: { click: () => look(query) } }, value) : h("span", { class: "quietly" }, fallback);
  const facts = rows => h("dl", {}, rows.filter(Boolean).map(([label, ...value]) => h("div", {}, h("dt", {}, label), h("dd", {}, ...value))));
  swap(box,
    h("div", { class: "detail-head" }, h("h2", {}, icon(a.kind), a.title), h("button", { type: "button", class: "quiet square", "data-key": "close", "aria-label": L.detail_close, on: { click: () => show(null) } }, icon("rejected"))),
    h("p", { class: "who" }, a.subject), badge(a), h("p", { class: "phrase" }, a.phrase),
    a.error && h("p", { class: "wrong" }, a.error),
    (CHOICES[a.base] ?? []).length > 0 && h("div", { class: "buttons" }, buttons(a, "detail")),
    h("h3", {}, L.why), h("p", {}, a.why),
    h("h3", {}, L.timeline), h("ol", {}, steps.map(([t, label]) => h("li", {}, h("span", {}, label), h("time", {}, instant(t)),
      h("b", {}, a.event_time == null || t === a.event_time ? "" : "+" + (t - a.event_time < 120 ? secs(t - a.event_time) : span(t - a.event_time)))))),
    a.base === "active" && h("p", { class: "quietly" }, note(a) + "."),
    h("h3", {}, L.who), facts([
      [L.acted, pivot(a.actor, L.unsaid)],
      a.named && [L.named, pivot(a.named), h("small", {}, a.actor || !a.reason.endsWith("seen in the alert") ? L.named_safe : L.named_risky)],
      a.source_ip && [L.from, pivot(a.source_ip)]]),
    h("h3", {}, L.detection), facts([
      [L.technique, a.mitre ? h("a", { href: "https://attack.mitre.org/techniques/" + a.mitre.replace(".", "/") + "/", target: "_blank", rel: "noreferrer" }, `${a.name}, ${a.mitre}`) : a.name],
      [L.wazuh_rule, pivot(a.rule_id, L.unknown, `${L.fields.rule[0]}:${a.rule_id}`)], [L.host, fill(L.agent, { id: a.agent_id })], [L.alert, h("code", {}, a.alert_id)], [L.kind, fill(L.number, a)]]));
}
function show(id) {
  const from = view.open;
  view.open = id === from ? null : id;
  draw();
  if (view.open == null && from != null) $("rows").querySelector(`[data-key="row-${from}"]`)?.focus({ preventScroll: true });
  else if (view.open != null) $("detail").scrollTop = 0;
}
function draw() { drawRail(); drawRace(); drawTable(); drawDetail(); }
function drawAll() { drawTop(); drawTries(); drawQueue(); draw(); }

/* ---- Deciding ------------------------------------------------------------------------------ */

// A question only where a mistake would hurt: an account of a real person, or a forged certificate.
function doubt(a, verb) {
  const length = server.ttl?.[a.kind];
  if (verb === "approve" && a.kind === "disable_user") return [fill(L.ask_disable, a), L.ask_disable_text + (length ? " " + fill(L.ask_disable_ttl, { time: span(length) }) : "")];
  if (verb === "revert" && a.kind === "revoke_cert") return [L.ask_revoke, fill(L.ask_revoke_text, { named: a.named ?? L.somebody })];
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
async function decide(a, verb) {
  const question = doubt(a, verb);
  if (sending.has(a.id) || (question && !await ask(...question, L.verbs[verb]))) return;
  let answer;
  sending.add(a.id); say(L.sending);
  try { answer = await call(`/api/actions/${a.id}/${verb}`, "POST"); } catch { return say(L.no_answer, true); } finally { sending.delete(a.id); }
  await load(true);
  if (answer.ok) say(fill(L["done_" + (verb === "revert" ? a.kind : verb)] ?? "", a));
  else if (answer.status === 409) say(L.conflict, true);
}
const sending = new Set();
let quiet, busy = false, moved = -Infinity;
function say(text, wrong) {
  $("toast").textContent = text; $("toast").className = "toast shown" + (wrong ? " wrong" : "");
  clearTimeout(quiet); quiet = setTimeout(() => $("toast").classList.remove("shown"), wrong ? 9000 : 5000);
}

function save() {
  const number = x => x == null ? "" : x.toFixed(2).replace(".", L.csv.decimal);
  // Excel runs cells that start like a formula, and these names come from attackers.
  const cell = x => { const t = String(x ?? ""); return `"${(/^[=+\-@\t\r]/.test(t) && !/^-[\d.,]+$/.test(t) ? "'" + t : t).replaceAll('"', '""')}"`; };
  const lines = [L.csv.headers,
    ...chosen().map(a => [a.id, new Date(a.created * 1000).toISOString(), a.title, a.subject, L.states[a.state], a.name, a.mitre, a.rule_id, a.source_ip, a.actor, a.named, a.why, number(a.detected), number(a.ordered), number(a.effective)])];
  const url = URL.createObjectURL(new Blob(["\ufeff" + lines.map(line => line.map(cell).join(L.csv.separator)).join("\r\n")], { type: "text/csv" }));
  h("a", { href: url, download: `backfire-${new Date().toISOString().slice(0, 10)}.csv` }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  say(fill(L.exported, { n: lines.length - 1 }));
}

/* ---- Talking to the engine ----------------------------------------------------------------- */

const call = (path, method = "GET") => fetch(path, { method, headers: { "X-Operator-Token": token }, signal: AbortSignal.timeout(25000) });
function enter(message) {   // back to the door
  sessionStorage.removeItem("t"); token = "";
  $("app").hidden = true; $("signin").hidden = false; $("token-error").textContent = message ?? "";
  $("token").value = ""; $("token").focus();
}
function online(yes) {
  const text = yes ? L.live : L.offline;
  if ($("link").textContent !== text) $("link").textContent = text;   // or a screen reader would repeat it
  $("link").className = "live" + (yes ? "" : " lost"); $("work").classList.toggle("stale", !yes);
}
async function load(now) {
  if (!token || (busy && !now)) return;
  let answer, data;
  busy = true;
  try { answer = await call("/api/actions"); if (answer.ok) data = await answer.json(); } catch { /* no answer: handled below */ }
  busy = false;
  if (answer?.status === 401) return enter(L.token_bad);
  const first = $("app").hidden;
  online(!!data);
  if (!data) {   // keep the token: it will get in by itself when the engine is back
    if (first) { $("signin").hidden = false; $("token-error").textContent = L.engine_down; }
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
  to = Math.max(60, ...actions.flatMap(a => timed(a).map(stage => a[stage])));
  drawAll();
}

/* ---- Wiring -------------------------------------------------------------------------------- */

function theme(name) {
  document.documentElement.dataset.theme = name;
  swap($("theme"), icon(name === "dark" ? "sun" : "moon"));
  $("theme").title = name === "dark" ? L.to_light : L.to_dark; $("theme").setAttribute("aria-label", $("theme").title);
}
document.documentElement.dataset.theme = localStorage.getItem("theme") === "light" ? "light" : "dark";
const chosenLanguage = localStorage.getItem("lang");
speak(Object.hasOwn(TEXT, chosenLanguage) ? chosenLanguage : /^(es|ca|gl|eu)\b/.test(navigator.language) ? "es" : "en");
for (const node of document.querySelectorAll(".language")) node.onclick = () => {
  const code = document.documentElement.lang === "es" ? "en" : "es";
  localStorage.setItem("lang", code); speak(code);
};
$("theme").onclick = () => { const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark"; localStorage.setItem("theme", next); theme(next); };
$("login").onsubmit = event => {
  event.preventDefault();
  // People paste the whole line of the file, or leave a blank at the end.
  token = $("token").value.trim().replace(/^BACKFIRE_OPERATOR_TOKEN\s*=\s*/, "");
  if (!token) return void ($("token-error").textContent = L.token_empty);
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
