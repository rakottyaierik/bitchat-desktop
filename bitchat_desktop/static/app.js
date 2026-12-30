"use strict";
const $ = id => document.getElementById(id);
const el = (tag, props = {}, ...kids) => {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...kids);
  return node;
};

let ws, state = null, current = "mesh", away = 0;  // away: messages that came while the page was not in focus
const chats = new Map();   // chat id -> messages, plus local notes
const names = new Map();   // peer id -> last known name
const chat = id => chats.get(id) ?? chats.set(id, []).get(id);
const send = data => {
  if (ws?.readyState === WebSocket.OPEN) { ws.send(JSON.stringify(data)); return true; }
  note("Not sent: the connection to bitchat on this computer was lost.");
  return false;
};

function connect() {
  ws = new WebSocket(`ws://${location.host}/ws`);
  ws.onmessage = e => receive(JSON.parse(e.data));
  ws.onclose = () => { forget(); setTimeout(connect, 1500); };
}

/* The node keeps everything in memory only, so when it stops this tab must forget too.
   After a brief disconnection the node sends the history again. */
function forget() {
  state = null;
  current = "mesh";
  calm();
  chats.clear();
  names.clear();
  for (const id of ["text", "nick"]) $(id).value = "";
  render();
  drawLog(true);
}

function receive(d) {
  if (d.type === "state") {
    const joined = !state;
    state = d;
    if (joined) drawLog(true);
    d.peers.forEach(p => names.set(p.id, p.nick));
    if (document.activeElement !== $("nick")) $("nick").value = d.nick;
  } else if (d.type === "history") {
    chats.clear();
    d.messages.forEach(m => add(m));
    drawLog(true);
  } else if (d.type === "message") {
    add(d.message);
    if (d.message.chat === current) drawLog();
    alertUser(d.message);
  } else if (d.type === "status") {
    const m = chat(d.chat).find(m => m.id === d.id);
    if (m) m.status = d.status;
    if (d.chat === current) drawLog();
  } else if (d.type === "cleared") {
    chats.set(d.chat, []);
    drawLog();
  } else if (d.type === "wiped") {
    chats.clear(); names.clear(); open("mesh");
    note("Identity and history erased. You have a new identity.");
  } else if (d.type === "error") {
    note(d.text);
  }
  markRead();
  render();
}

function add(m) {
  if (m.peer && !m.mine) names.set(m.peer, m.nick);
  const list = chat(m.chat);
  let i = list.length;
  while (i && !list[i - 1].note && list[i - 1].ts > m.ts) i--;  // synced history arrives late
  if (m.mine || (m.chat === current && document.hasFocus())) m.seen = true;
  list.splice(i, 0, m);
}

function note(text) {
  chat(current).push({ note: text, ts: Date.now(), seen: true });
  drawLog();
}

const mentionsMe = m => !m.mine && state && m.text?.toLowerCase().includes("@" + state.nick.toLowerCase());

/* ---- alerts ---- */

const kindOf = id => id.split(":")[0];

function alertUser(m) {
  const looking = document.hasFocus();
  if (m.mine || (looking && m.chat === current)) return;
  const wanted = state?.alerts[kindOf(m.chat)];
  if (!looking && (wanted || kindOf(m.chat) === "dm" || mentionsMe(m))) away++;
  if (wanted) {
    ding();
    flash();
    if (!looking) {
      const text = kindOf(m.chat) === "dm" ? "New private message" : "New message";
      blinkTitle(text);
      notify(text, m.chat);
    }
  } else if (!blinking) showTitle();
}

const showTitle = () => { document.title = away ? `(${away}) bitchat` : "bitchat"; };
let blinking = 0;
function blinkTitle(text) {
  clearInterval(blinking);
  let on = true;
  document.title = text;
  blinking = setInterval(() => { on = !on; on ? document.title = text : showTitle(); }, 1000);
}
function calm() {
  clearInterval(blinking);
  blinking = away = 0;
  showTitle();
  notes.forEach(n => n.close());
  notes.clear();
}

/* The system may keep notifications on disk, so they never say who wrote or what. */
const notes = new Map();
const canNotify = () => "Notification" in window && Notification.permission === "granted";
function notify(text, id) {
  if (!canNotify()) return;
  const n = new Notification("bitchat", { body: text, tag: kindOf(id), renotify: true, silent: soundReady() });
  n.onclick = () => { window.focus(); open(id); n.close(); };
  notes.set(kindOf(id), n);
}
let declined = false;
$("ask-yes").onclick = async () => { await Notification.requestPermission(); render(); };
$("ask-no").onclick = () => { declined = true; render(); };

/* Holding a lock keeps browsers from putting this tab to sleep in the background. */
navigator.locks?.request("bitchat-awake", { mode: "shared" }, () => new Promise(() => {}));

function flash() {
  const f = $("flash");
  f.classList.remove("on");
  void f.offsetWidth;  // restart the animation
  f.classList.add("on");
}
$("flash").onanimationend = () => $("flash").classList.remove("on");

/* On Windows the program plays the sound. Elsewhere the page does, and browsers
   keep a page silent until it has been clicked or typed in once. */
const soundReady = () => !!state?.sound || audio.state === "running";
const audio = new AudioContext();
let wasSilent = false, lastDing = 0;
audio.onstatechange = () => render();
for (const type of ["pointerdown", "keydown", "click"])
  addEventListener(type, () => {
    if (type !== "click") wasSilent = !soundReady();
    if (audio.state !== "running") audio.resume();
  }, true);

function ding() {
  if (!soundReady() || Date.now() - lastDing < 1500) return;
  lastDing = Date.now();
  if (state?.sound) return void send({ op: "ding" });
  for (const [pitch, delay] of [[880, 0], [1318.5, 0.12]]) {
    const at = audio.currentTime + delay, tone = audio.createOscillator(), volume = audio.createGain();
    tone.frequency.value = pitch;
    volume.gain.setValueAtTime(0, at);
    volume.gain.linearRampToValueAtTime(0.25, at + 0.01);
    volume.gain.exponentialRampToValueAtTime(0.001, at + 0.7);
    tone.connect(volume).connect(audio.destination);
    tone.start(at);
    tone.stop(at + 0.75);
  }
}

$("alerts").onclick = async () => {
  const kind = kindOf(current), on = state.alerts[kind];
  if (on && wasSilent) {  // this click was the one that allowed sound
    await audio.resume();
    return ding();
  }
  if (!send({ op: "alerts", kind, on: !on }) || on) return;
  await audio.resume();
  ding();
  flash();
};

function markRead() {
  if (!document.hasFocus()) return;
  let unread = false;
  for (const m of chat(current)) {
    m.seen = true;
    if (m.unread) { unread = true; delete m.unread; }
  }
  if (unread && current.startsWith("dm:")) send({ op: "read", peer: current.slice(3) });
}

function open(id) {
  current = id;
  document.body.classList.remove("open");
  $("menu").setAttribute("aria-expanded", "false");
  markRead();
  render();
  drawLog(true);
  $("text").focus();
}

/* ---- drawing ---- */

function row(id, name, info) {
  const unseen = chat(id).filter(m => !m.seen).length;
  const b = el("button", { type: "button", onclick: () => open(id) },
    el("span", { className: "name", textContent: name }));
  if (unseen) b.append(el("span", { className: "count", textContent: unseen, title: `${unseen} new` }));
  else if (info) b.append(el("small", { textContent: info }));
  if (id === current) b.setAttribute("aria-current", "true");
  return el("li", {}, b);
}

const peerInfo = () => state?.peers.find(p => "dm:" + p.id === current);
const plural = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;

function render() {
  const peers = state?.peers ?? [];
  $("channels").replaceChildren(row("mesh", "#mesh", "nearby"));
  const listed = new Set(peers.map(p => "dm:" + p.id));
  const gone = [...chats.keys()].filter(c => c.startsWith("dm:") && !listed.has(c) && (chat(c).length || c === current));
  $("people-title").textContent = peers.length ? `People nearby (${peers.length})` : "People nearby";
  $("people").replaceChildren(
    ...peers.map(p => row("dm:" + p.id, p.nick, p.blocked ? "blocked" : p.direct ? "direct" : "relayed")),
    ...gone.map(c => row(c, names.get(c.slice(3)) ?? c.slice(3, 11), "away")));
  if (!peers.length && !gone.length)
    $("people").append(el("li", { className: "empty", textContent: "No one in range yet" }));

  const p = peerInfo(), [kind, id] = [current.split(":")[0], current.slice(3)];
  const who = p?.nick ?? names.get(id) ?? id.slice(0, 8);
  $("title").textContent = kind === "mesh" ? "#mesh" : who;
  $("subtitle").textContent =
    !state ? "Connecting to bitchat on this computer" :
    kind === "mesh" ? "Everyone in Bluetooth range, and whoever they can relay to" :
    p ? (p.secure ? "End-to-end encrypted" : "Encryption starts with your first message") + (p.direct ? ", connected directly" : ", reached through other people") :
    "Out of range. Messages wait here until they return, while bitchat keeps running.";
  $("act").hidden = !p;
  $("act").textContent = p?.blocked ? "Unblock" : "Block";
  const alerts = state?.alerts[kind], silent = alerts && !soundReady();
  $("alerts").hidden = !state;
  $("alerts").setAttribute("aria-pressed", !!alerts);
  $("alerts").lastElementChild.textContent = silent ? "Click to allow sound" : alerts ? "Alerts on" : "Alerts off";
  $("alerts").title = "Sound and flash for " + (kind === "dm" ? "all private messages" : "messages in #mesh");
  const anyAlerts = state && Object.values(state.alerts).some(Boolean);
  const ask = anyAlerts && !declined && "Notification" in window && Notification.permission === "default";
  $("ask").hidden = !ask && !(anyAlerts && !soundReady());
  $("ask").firstElementChild.textContent = ask ? "Get a notification when this window is minimized or behind another one?" : "Click anywhere to allow the alert sound.";
  $("ask-yes").hidden = $("ask-no").hidden = !ask;
  $("text").placeholder = kind === "dm" ? `Private message to ${who}` : "Message everyone in " + $("title").textContent;

  const r = state?.radio, links = state?.links ?? [];
  let trouble = "";
  if (state && !r) trouble = "Running without Bluetooth, so the mesh is off.";
  else if (r && r.central !== "scanning" && r.central !== "starting") trouble = "Mesh is off. " + r.central;
  else if (state && Math.abs(state.skew) > 120) trouble = `A nearby phone's clock differs from this computer's by ${Math.round(Math.abs(state.skew) / 60)} minutes. Messages are rejected beyond 2 minutes, so check the time on both.`;
  $("banner").hidden = !trouble;
  $("banner").textContent = trouble;
  $("radio").textContent = !r ? "Bluetooth off" :
    `${plural(links.length, "Bluetooth link")}, ${plural(state.stats.relayed ?? 0, "packet")} relayed for others.` +
    (r.peripheral === "advertising" ? "" : ` Phones cannot find this computer (${r.peripheral}), but it can still connect to them.`);
  $("my-print").textContent = state ? state.fingerprint.match(/.{4}/g).join(" ") : "";
}

const hue = s => [...s].reduce((h, c) => (h * 31 + c.charCodeAt(0)) >>> 0, 7) % 360;
const clock = t => new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });

function body(text) {
  const p = el("p");
  let last = 0;
  for (const m of text.matchAll(/https?:\/\/[^\s<>"]+[^\s<>".,;:!?)\]']/g)) {
    p.append(text.slice(last, m.index), el("a", { href: m[0], textContent: m[0], target: "_blank", rel: "noopener noreferrer" }));
    last = m.index + m[0].length;
  }
  p.append(text.slice(last));
  return p;
}

function media(m) {
  const f = m.media;
  if (f.kind === "image") return el("a", { href: f.url, target: "_blank" }, el("img", { src: f.url, alt: `Picture from ${m.nick}`, onload: stick }));
  if (f.kind === "audio") return el("audio", { src: f.url, controls: true, preload: "none" });
  return el("p", {}, el("a", { href: f.url, download: f.name, textContent: `${f.name} (${Math.ceil(f.size / 1024)} KB)` }));
}

const STATUS = { sending: "Waiting to send", sent: "Sent", delivered: "Delivered", read: "Read", failed: "Not delivered" };
let pinned = true;
const stick = () => { if (pinned) $("log").scrollTop = $("log").scrollHeight; };
$("log").onscroll = () => { const l = $("log"); pinned = l.scrollHeight - l.scrollTop - l.clientHeight < 60; };

function drawLog(jump) {
  const list = chat(current), out = [];
  let prev;
  for (const m of list) {
    if (m.note) { out.push(el("div", { className: "note", textContent: m.note })); prev = null; continue; }
    const first = !prev || prev.peer !== m.peer || m.ts - prev.ts > 300000;
    const cell = el("div");
    if (first) {
      cell.append(el("b", { textContent: m.nick }));
      if (m.hops) cell.append(" ", el("small", { textContent: `via ${plural(m.hops, "relay")}` }));
    }
    cell.append(m.media ? media(m) : body(m.text));
    if (m.insecure) cell.append(el("small", { textContent: "Sent without encryption by an older app" }));
    if (m.status) cell.append(el("small", { className: m.status, textContent: STATUS[m.status] }));
    const line = el("div", { className: `msg${first ? " first" : ""}${m.mine ? " mine" : ""}${mentionsMe(m) ? " ping" : ""}` },
      el("time", { textContent: first || clock(prev.ts) !== clock(m.ts) ? clock(m.ts) : "" }), cell);
    line.style.setProperty("--h", hue(m.peer ?? ""));
    out.push(line);
    prev = m;
  }
  if (!list.length) {
    const [head, text] = !state
      ? ["bitchat is not running", "Messages and your identity were erased. Start it again to join with a new identity."]
      : current === "mesh"
      ? ["Nothing heard yet", "You see messages sent while you are here, not earlier ones. Type /help for commands."]
      : ["No messages yet", "Only the two of you can read what is written here."];
    out.push(el("div", { className: "blank" }, el("strong", { textContent: head }), text));
  }
  $("log").replaceChildren(...out);
  if (jump) pinned = true;
  stick();
}

/* ---- input ---- */

const HELP = `/nick name          change your name
/msg name text      private message
/who                who is here
/hug name, /slap name
/block name, /unblock name
/clear              clear this chat on this computer`;

function find(name) {
  const n = (name ?? "").replace(/^@/, "").toLowerCase();
  const hits = (state?.peers ?? []).filter(p => p.nick.toLowerCase() === n);
  if (hits.length === 1) return hits[0];
  note(!n ? "Say who, for example /msg sam hello" : hits.length ? `More than one person is called ${name}. Pick one from the list.` : `No one called ${name} is nearby.`);
}

function command(text) {
  const [cmd, arg, ...rest] = text.slice(1).trim().split(/\s+/);
  const publish = t => send({ op: "send", chat: current, text: t });
  const me = state?.nick, target = arg?.replace(/^@/, "");
  switch (cmd.toLowerCase()) {
    case "help": return note(HELP);
    case "nick": return arg ? send({ op: "nick", nick: [arg, ...rest].join(" ") }) : note("Say which name, for example /nick sam");
    case "w": case "who": {
      const people = state?.peers ?? [];
      return note(people.length ? "Here: " + people.map(p => p.nick).join(", ") : "No one else is here.");
    }
    case "m": case "msg": {
      const p = find(arg);
      if (!p) return;
      open("dm:" + p.id);
      return rest.length ? send({ op: "send", chat: "dm:" + p.id, text: rest.join(" ") }) : undefined;
    }
    case "clear": chats.set(current, []); drawLog(); return send({ op: "clear", chat: current });
    case "hug": return target ? publish(`* 🫂 ${me} hugs ${target} *`) : note("Say who to hug.");
    case "slap": return target ? publish(`* 🐟 ${me} slaps ${target} around a bit with a large trout *`) : note("Say who to slap.");
    case "block": case "unblock": {
      const p = find(arg);
      if (p && send({ op: "block", peer: p.id, on: cmd === "block" })) note(`${p.nick} is ${cmd === "block" ? "blocked" : "no longer blocked"}.`);
      return;
    }
    default: note(`There is no /${cmd} command. Type /help for the list.`);
  }
}

const grow = () => { const t = $("text"); t.style.height = "auto"; t.style.height = t.scrollHeight + 2 + "px"; };
$("text").oninput = grow;
$("text").onkeydown = e => {
  if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); $("composer").requestSubmit(); }
};
$("composer").onsubmit = e => {
  e.preventDefault();
  const text = $("text").value.trim();
  if (!text) return;
  if (text.startsWith("/")) command(text);
  else {
    const size = new TextEncoder().encode(text).length;
    if (current.startsWith("dm:") && size > 255) return note(`Private messages can be at most 255 bytes, the limit phones accept. This one is ${size}.`);
    pinned = true;
    if (!send({ op: "send", chat: current, text })) return;
  }
  $("text").value = "";
  grow();
};
$("nick-form").onsubmit = e => { e.preventDefault(); $("nick").blur(); };
$("nick").onchange = () => { if ($("nick").value.trim()) send({ op: "nick", nick: $("nick").value }); };
$("act").onclick = () => {
  const p = peerInfo();
  if (p) send({ op: "block", peer: p.id, on: !p.blocked });
};
$("menu").onclick = () => $("menu").setAttribute("aria-expanded", document.body.classList.toggle("open"));
document.querySelector("main").addEventListener("click", e => {
  if (!e.target.closest("#menu")) { document.body.classList.remove("open"); $("menu").setAttribute("aria-expanded", "false"); }
});

let armed;
$("wipe").onclick = () => {
  if (armed) { clearTimeout(armed); armed = 0; send({ op: "wipe" }); $("wipe").textContent = "Erase and start over"; return; }
  $("wipe").textContent = "Click again to erase for good";
  armed = setTimeout(() => { armed = 0; $("wipe").textContent = "Erase and start over"; }, 4000);
};

/* Pictures are redrawn as small JPEGs: phones cap mesh transfers, and it drops location metadata. */
async function shrink(file) {
  const img = await createImageBitmap(file);
  for (let side = 1024, q = 0.75; side > 200; side *= 0.8, q = Math.max(0.5, q - 0.05)) {
    const s = Math.min(1, side / Math.max(img.width, img.height));
    const c = el("canvas", { width: Math.max(1, img.width * s), height: Math.max(1, img.height * s) });
    c.getContext("2d").drawImage(img, 0, 0, c.width, c.height);
    const blob = await new Promise(r => c.toBlob(r, "image/jpeg", q));
    if (blob.size < 95000) return blob;
  }
  throw new Error("That picture could not be made small enough to send.");
}
$("attach").onclick = () => $("picker").click();
$("picker").onchange = async () => {
  const file = $("picker").files[0];
  $("picker").value = "";
  if (!file) return;
  const target = current;
  try {
    const r = await fetch("/upload?chat=" + encodeURIComponent(target), { method: "POST", body: await shrink(file), headers: { "Content-Type": "image/jpeg" } });
    if (!r.ok) note("Picture not sent: " + await r.text());
  } catch (e) { note("Picture not sent: " + e.message); }
};

window.onfocus = () => { calm(); markRead(); render(); };
render();
drawLog(true);
connect();
