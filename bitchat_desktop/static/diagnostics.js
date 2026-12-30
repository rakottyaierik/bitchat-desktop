"use strict";
const $ = id => document.getElementById(id);
const el = (tag, props = {}, ...kids) => {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...kids);
  return node;
};
const svg = (tag, attrs = {}, text) => {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (text !== undefined) node.textContent = text;
  return node;
};
const plural = (n, one, many = one + "s") => `${n.toLocaleString()} ${n === 1 ? one : many}`;
const SPAN = 300;
let samples = [], report = null, before = new Map();

function connect() {
  const ws = new WebSocket(`ws://${location.host}/ws/diagnostics`);
  ws.onmessage = e => {
    const d = JSON.parse(e.data);
    if (d.type === "history") { samples = d.samples; before = new Map(); return; }
    samples.push(d.sample);
    while (samples.length > SPAN) samples.shift();
    report = d.report;
    document.body.classList.remove("off");
    draw(d.events);
  };
  ws.onclose = () => {  // the node forgets when it stops, and so does this page
    samples = []; report = null; before = new Map();
    document.body.classList.add("off");
    health({ level: "bad", title: "bitchat is not running", notes: ["Waiting for it to start again."] });
    $("about").textContent = "";
    for (const id of ["tiles", "lines", "flow", "dots", "events", "chart"]) $(id).replaceChildren();
    for (const id of ["direct", "relayed", "types"]) $(id).tBodies[0].replaceChildren();
    $("extra").textContent = "";
    setTimeout(connect, 1500);
  };
}

const ICONS = {
  good: "M10 2a8 8 0 1 0 0 16a8 8 0 1 0 0-16M6.500 10.200l2.500 2.500l4.500-5", wait: "M10 2a8 8 0 1 0 0 16a8 8 0 1 0 0-16M10 6v4.500l3 1.500",
  warn: "M10 2.500l8 14.500H2zM10 8v4M10 14.500v.1", bad: "M10 2a8 8 0 1 0 0 16a8 8 0 1 0 0-16M7 7l6 6M13 7l-6 6",
};
function health(h) {
  $("health").dataset.level = h.level;
  $("health").querySelector("path").setAttribute("d", ICONS[h.level]);
  if ($("verdict").textContent !== h.title) $("verdict").textContent = h.title;
  $("notes").replaceChildren(...h.notes.map(n => el("li", { textContent: n })));
}

const lasted = s => s < 60 ? `${Math.round(s)} s` : s < 3600 ? `${Math.floor(s / 60)} min` : `${Math.floor(s / 3600)} h ${Math.floor(s % 3600 / 60)} min`;
const signal = v => v == null ? null : v >= -60 ? ["good", "strong"] : v >= -75 ? ["good", "good"] : v >= -85 ? ["fair", "fair"] : ["weak", "weak"];
const dbm = v => `${String(v).replace("-", "\u2212")} dBm`;

function draw(events) {
  const r = report, direct = r.nodes.filter(n => n.direct), relayed = r.nodes.filter(n => !n.direct);
  health(r.health);
  $("about").textContent = `${r.me.nick}, running for ${lasted(r.now - r.started)}`;
  const s = r.stats, drops = events.filter(e => e.kind === "lost" && r.now - e.t < SPAN).length;
  $("tiles").replaceChildren(...[
    ["nodes, including you", r.nodes.length + 1], ["direct", direct.length], ["relayed", relayed.length],
    ["packets received", s.received ?? 0], ["packets relayed for others", s.relayed ?? 0], ["drops in 5 minutes", drops],
  ].map(([name, n]) => el("div", {}, el("dt", { textContent: name }), el("dd", { textContent: n.toLocaleString() }))));
  drawMap(r);
  table("direct", direct.map(n => [
    who(n), signalCell(n), roundTrip(n), lost(n), lasted(r.now - n.since), n.drops,
    amount(n.received, n.bytes_in), amount(n.sent, n.bytes_out), n.queued, ago(n.heard)]), "No one is connected directly.");
  const nick = new Map(r.nodes.map(n => [n.id, n.nick]));
  table("relayed", relayed.map(n => [
    who(n), n.route === "unknown" && !n.parent ? none("not reported") : nick.get(n.parent) + (n.route === "unknown" ? " (probably)" : ""),
    n.ping.hops ?? n.depth, roundTrip(n), lost(n), ago(n.heard)]), "No one is reached through others.");
  table("types", r.types.map(t => [t.name, t.received.toLocaleString(), t.sent.toLocaleString()]), "No packets yet.");
  $("extra").textContent = [
    `${plural(s.duplicates ?? 0, "duplicate")} ignored (normal: the same packet arrives over several links).`,
    `${plural(s.unverified ?? 0, "packet")} could not be verified yet or had a bad signature.`,
    `${plural(s.old_refused ?? 0, "old message")} refused.`, `${plural(s.clock_skew ?? 0, "packet")} rejected for a wrong clock.`,
    r.radio && `${plural(r.strangers, "advertiser")} in radio range not matched to a connection.`,
    r.radio && `Being found by phones: ${r.radio.peripheral}.`].filter(Boolean).join(" ");
  drawChart();
  $("events").replaceChildren(...events.slice().reverse().map(e => el("li", { className: e.kind },
    el("time", { textContent: new Date(e.t * 1000).toLocaleTimeString([], { hour12: false }) }), `${e.nick} ${EVENTS[e.kind]}`)));
  if (!events.length) $("events").append(el("li", { textContent: "Nothing yet." }));
}
const EVENTS = { connected: "connected", lost: "lost its connection", left: "said goodbye", reachable: "is reachable through others", quiet: "has gone quiet" };

const none = text => el("span", { className: "mark", textContent: text });
const who = n => el("span", { title: n.id }, el("b", { textContent: n.nick }));
const ago = s => s < 2 ? "now" : `${lasted(s)} ago`;
const size = b => b < 1024 ? `${b} B` : b < 1048576 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1048576).toFixed(1)} MB`;
const amount = (n, bytes) => el("span", {}, n.toLocaleString() + " ", el("small", { textContent: size(bytes) }));
const roundTrip = n => n.ping.state === "ok" ? (n.ping.median == null ? none("no replies") : `${n.ping.median} ms`)
  : none(n.ping.state === "silent" ? "doesn't answer pings" : "measuring");
const lost = n => n.ping.state === "ok" ? `${n.ping.lost} of ${n.ping.of}` : "";

function signalCell(n) {
  const s = signal(n.rssi), box = el("div", { className: "signal" });
  const values = samples.map(x => [x.t, x.rssi[n.id]]).filter(x => x[1] != null);
  if (values.length > 1) {
    const x = t => 110 - (report.now - t) / SPAN * 110, y = v => 26 - (Math.max(-100, Math.min(-40, v)) + 100) / 60 * 24;
    let d = "", last = -Infinity;
    for (const [t, v] of values) { d += `${t - last > 5 ? "M" : "L"}${x(t).toFixed(1)} ${y(v).toFixed(1)}`; last = t; }
    const g = svg("svg", { viewBox: "0 0 110 28", "aria-hidden": "true" });
    g.append(svg("line", { x1: 0, x2: 110, y1: y(-85), y2: y(-85) }), svg("path", { d }));
    box.append(g);
  }
  box.append(s ? el("span", { className: "mark " + s[0], textContent: `${dbm(n.rssi)}, ${s[1]}` }) : none("no reading"));
  return box;
}

function table(id, rows, empty) {
  const head = $(id).tHead.rows[0].cells.length;
  $(id).tBodies[0].replaceChildren(...rows.length
    ? rows.map(r => el("tr", {}, ...r.map(c => el("td", {}, c instanceof Node ? c : String(c)))))
    : [el("tr", {}, el("td", { colSpan: head, className: "none", textContent: empty }))]);
}

/* ---- map: a tree growing to the right from this computer ---- */

const short = s => s.length > 16 ? s.slice(0, 15) + "\u2026" : s;
function drawMap(r) {
  const kids = new Map(), at = new Map(), ME = "me";
  for (const n of r.nodes) kids.set(n.parent ?? ME, [...(kids.get(n.parent ?? ME) ?? []), n]);
  const deepest = Math.max(1, ...r.nodes.map(n => n.depth));
  const width = Math.max($("map-box").clientWidth, 130 + deepest * 150);
  const step = Math.min(300, (width - 130) / deepest), left = (width - step * deepest) / 2;
  let row = 0;
  (function place(id, depth) {
    const mine = kids.get(id) ?? [];
    mine.forEach(n => place(n.id, n.depth));
    const y = mine.length ? (at.get(mine[0].id).y + at.get(mine.at(-1).id).y) / 2 : 40 + 78 * row++;
    at.set(id, { x: left + depth * step, y });
  })(ME, 0);
  const height = 40 + 78 * Math.max(1, row);
  for (const [k, v] of Object.entries({ width, height, viewBox: `0 0 ${width} ${height}` })) $("map").setAttribute(k, v);

  const curve = (a, b) => `M${a.x} ${a.y}C${(a.x + b.x) / 2} ${a.y} ${(a.x + b.x) / 2} ${b.y} ${b.x} ${b.y}`;
  const bow = (a, b) => `M${a.x} ${a.y}Q${(a.x + b.x) / 2 + 46} ${(a.y + b.y) / 2} ${b.x} ${b.y}`;
  const lines = r.extra.map(e => svg("path", { class: "extra", d: bow(at.get(e.a), at.get(e.b)) })), dots = [];
  for (const n of r.nodes) {
    const a = at.get(n.parent ?? ME), b = at.get(n.id), s = n.direct && signal(n.rssi);
    lines.push(svg("path", { class: s ? s[0] : n.route, d: curve(a, b) }));
    if (s) dots.push(svg("text", { class: "sub", x: a.x + (b.x - a.x) * 0.72, y: b.y - (b.y - a.y) * 0.13 + (b.y > a.y + 1 ? 20 : -10) }, dbm(n.rssi)));
    const c = svg("circle", { class: n.direct ? "direct" : "", cx: b.x, cy: b.y, r: 9 });
    c.append(svg("title", {}, `${n.nick}, ${n.direct ? "direct" : plural(n.depth, "hop") + " away"}`));
    dots.push(c, svg("text", { x: b.x, y: b.y + 27 }, short(n.nick)));
  }
  const me = at.get(ME);
  dots.push(svg("circle", { class: "me", cx: me.x, cy: me.y, r: 12 }), svg("text", { x: me.x, y: me.y + 30 }, "You"));
  $("lines").replaceChildren(...lines);
  $("dots").replaceChildren(...dots);
  flow(r, me, at);
}

const still = matchMedia("(prefers-reduced-motion: reduce)");
function flow(r, me, at) {
  for (const n of r.nodes.filter(n => n.direct)) {
    const old = before.get(n.id), b = at.get(n.id);
    before.set(n.id, n);
    if (!old || still.matches || document.hidden) continue;
    for (const [kind, count, from, to] of [["out", n.sent - old.sent, me, b], ["in", n.received - old.received, b, me]])
      for (let i = 0; i < Math.min(4, count); i++) {
        const dot = svg("circle", { class: kind, r: 4, cx: 0, cy: 0 }), mid = (from.x + to.x) / 2;
        $("flow").append(dot);
        const steps = [...Array(13).keys()].map(k => {  // along the same curve as the line
          const t = k / 12, u = 1 - t;
          const x = u ** 3 * from.x + 3 * u * t * mid + t ** 3 * to.x;
          const y = (u ** 3 + 3 * u * u * t) * from.y + (3 * u * t * t + t ** 3) * to.y;
          return { transform: `translate(${x}px, ${y}px)` };
        });
        dot.animate(steps, { duration: 900, delay: i * 220, fill: "backwards" }).onfinish = () => dot.remove();
      }
  }
}

/* ---- packets per second, averaged over 5 seconds ---- */

let hover = null;
function rates() {
  const out = [];
  for (let i = samples.length - 1; i >= 5; i -= 5) {
    const a = samples[i - 5], b = samples[i], dt = b.t - a.t || 1;
    out.unshift({ t: b.t, in: (b.received - a.received) / dt, out: (b.sent - a.sent) / dt });
  }
  return out;
}
function drawChart() {
  const g = $("chart"), W = g.clientWidth, H = 200, L = 34, B = 22, points = rates();
  const peak = Math.max(1, ...points.flatMap(p => [p.in, p.out]));
  const unit = 10 ** Math.floor(Math.log10(peak)), top = [1, 2, 5, 10].map(m => m * unit).find(v => v >= peak);
  const x = t => W - 6 - (report.now - t) / SPAN * (W - L - 6), y = v => H - B - v / top * (H - B - 10);
  const parts = [0, top / 2, top].flatMap(v => [svg("line", { x1: L, x2: W, y1: y(v), y2: y(v) }), svg("text", { x: L - 8, y: y(v) + 4, "text-anchor": "end" }, v)]);
  parts.push(svg("text", { x: L, y: H - 4 }, "5 min ago"), svg("text", { x: W, y: H - 4, "text-anchor": "end" }, "now"));
  for (const k of ["out", "in"])
    if (points.length > 1) parts.push(svg("path", { class: k, d: "M" + points.map(p => `${x(p.t).toFixed(1)} ${y(p[k]).toFixed(1)}`).join("L") }));
  const near = hover != null && points.length ? points.reduce((a, b) => Math.abs(x(b.t) - hover) < Math.abs(x(a.t) - hover) ? b : a) : null;
  $("tip").hidden = !near;
  if (near) {
    const px = x(near.t);
    parts.push(svg("line", { class: "cross", x1: px, x2: px, y1: 6, y2: H - B }));
    $("tip").replaceChildren(...[["in", "received"], ["out", "sent"]].map(([k, name]) => el("div", { className: "key" }, el("span", { className: k }, el("b", { textContent: near[k].toFixed(1) }), ` ${name}`))),
      `${lasted(report.now - near.t)} ago`);
    $("tip").style.left = Math.max(0, px > W / 2 ? px - $("tip").offsetWidth - 10 : px + 10) + "px";
  }
  g.replaceChildren(...parts);
}
$("chart").onpointermove = e => { hover = e.offsetX; if (report) drawChart(); };
$("chart").onpointerleave = $("chart").onblur = () => { hover = null; if (report) drawChart(); };
$("chart").onkeydown = e => {
  const move = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
  if (!move || !report) return;
  const W = $("chart").clientWidth;
  hover = Math.min(W, Math.max(34, (hover ?? W) + move * W / 60));
  drawChart();
};
onresize = () => { if (report) { drawMap(report); drawChart(); } };

connect();
