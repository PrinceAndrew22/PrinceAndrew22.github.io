/* Chris Ma, Chris Child
 *
 * There is no server. Every player's browser makes its own secret key and
 * sends the host only the public half. The draw locks each result with that
 * player's public key, so a result opens only in the browser that joined.
 * The host's browser never shows or saves the full list.
 */
"use strict";

const MIN = 3, MAX = 40, NAME_MAX = 24;
const app = document.getElementById("app");
const subtle = window.crypto && crypto.subtle;
const BASE = location.origin + location.pathname;

/* ---------- small helpers ---------- */

function el(tag, props, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else if (k === "class") node.className = v;
    else node.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) node.append(kid);
  return node;
}
function show(...kids) { app.replaceChildren(...kids.flat().filter(Boolean)); }

let toastTimer;
function toast(text) {
  const t = document.getElementById("toast");
  t.textContent = text; t.className = "on";
  clearTimeout(toastTimer); toastTimer = setTimeout(() => { t.className = ""; }, 2600);
}

// A last "0" is added because chat apps can cut "-" or "_" off the end of a link.
function enc(bytes) {
  let s = ""; for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") + "0";
}
function dec(text) {
  const s = atob(text.slice(0, -1).replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(s, c => c.charCodeAt(0));
}
const encJson = o => enc(new TextEncoder().encode(JSON.stringify(o)));
const decJson = t => JSON.parse(new TextDecoder().decode(dec(t)));
function join(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0; for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

const store = {
  get(kind, id) { try { return JSON.parse(localStorage.getItem(`chrisma:${kind}:${id}`)); } catch { return null; } },
  set(kind, id, value) {
    try { localStorage.setItem(`chrisma:${kind}:${id}`, JSON.stringify(value)); return true; }
    catch { return false; }
  },
  del(kind, id) { try { localStorage.removeItem(`chrisma:${kind}:${id}`); } catch { /* nothing saved */ } },
  all(kind) {
    const out = [];
    try {
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        if (k.startsWith(`chrisma:${kind}:`)) out.push(JSON.parse(localStorage.getItem(k)));
      }
    } catch { /* storage is off */ }
    return out.sort((a, b) => b.t - a.t);
  }
};

async function copy(text, done) {
  try { await navigator.clipboard.writeText(text); toast(done); }
  catch { window.prompt("Copy this:", text); }
}
const whatsapp = text => "https://wa.me/?text=" + encodeURIComponent(text);
function shareButtons(label, text) {
  return el("div", { class: "actions" },
    el("a", { class: "btn", href: whatsapp(text), target: "_blank", rel: "noopener" }, label),
    el("button", { class: "btn quiet", type: "button", onclick: () => copy(text, "Message copied") }, "Copy the message"));
}

/* ---------- keys, locking and the draw ---------- */

const EC = { name: "ECDH", namedCurve: "P-256" };
const PUB = 65, ID = 6, BOX = 17; // BOX: one byte for the person, 16 for the seal

async function newKeys() {
  const pair = await subtle.generateKey(EC, true, ["deriveBits"]);
  return {
    pub: enc(new Uint8Array(await subtle.exportKey("raw", pair.publicKey))),
    key: await subtle.exportKey("jwk", pair.privateKey)
  };
}
const readPub = bytes => subtle.importKey("raw", bytes, EC, true, []);

async function boxKey(priv, pub, id, idx, use) {
  const secret = await subtle.deriveBits({ name: "ECDH", public: pub }, priv, 256);
  const base = await subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: dec(id), info: new Uint8Array([67, 77, 1, idx]) },
    base, { name: "AES-GCM", length: 256 }, false, [use]);
}
// Each draw makes a fresh key for each person, so a fixed IV is used only once per key.
const IV = new Uint8Array(12);

function randomBelow(n) {
  const limit = Math.floor(0x100000000 / n) * n, buf = new Uint32Array(1);
  do crypto.getRandomValues(buf); while (buf[0] >= limit);
  return buf[0] % n;
}
// Shuffle until nobody has their own name and no two people have each other.
// Every valid result is equally likely.
function pickChits(n) {
  const a = Array.from({ length: n }, (_, i) => i);
  do {
    for (let i = n - 1; i > 0; i--) { const j = randomBelow(i + 1); [a[i], a[j]] = [a[j], a[i]]; }
  } while (a.some((v, i) => v === i || a[v] === i));
  return a;
}

async function makeDraw(game) {
  const n = game.names.length;
  const chits = pickChits(n);
  const pair = await subtle.generateKey(EC, true, ["deriveBits"]);
  const time = new Uint8Array(4);
  new DataView(time.buffer).setUint32(0, Math.floor(Date.now() / 1000));
  const parts = [dec(game.id), time, new Uint8Array(await subtle.exportKey("raw", pair.publicKey))];
  for (let i = 0; i < n; i++) {
    const k = await boxKey(pair.privateKey, await readPub(dec(game.codes[i])), game.id, i, "encrypt");
    parts.push(new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: IV }, k, new Uint8Array([chits[i]]))));
  }
  chits.fill(0);
  return enc(join(...parts));
}
function readDraw(text) {
  const b = dec(text), head = ID + 4 + PUB;
  if (b.length < head + MIN * BOX || (b.length - head) % BOX) throw new Error("bad draw");
  return {
    id: enc(b.slice(0, ID)),
    time: new DataView(b.buffer).getUint32(ID) * 1000,
    pub: b.slice(ID + 4, head),
    box: i => b.slice(head + i * BOX, head + (i + 1) * BOX)
  };
}
async function openChit(me) {
  const d = readDraw(me.draw);
  const priv = await subtle.importKey("jwk", me.key, EC, false, ["deriveBits"]);
  const k = await boxKey(priv, await readPub(d.pub), me.id, me.idx, "decrypt");
  const out = new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: IV }, k, d.box(me.idx)));
  return me.names[out[0]];
}

/* ---------- links ---------- */

const inviteLink = g => BASE + "#g=" + encJson({ i: g.id, n: g.names });
const codeLink = me => BASE + "#j=" + enc(join(dec(me.id), [me.idx], dec(me.pub)));
const drawLink = draw => BASE + "#r=" + draw;
const backupLink = me => BASE + "#b=" + encJson({ i: me.id, n: me.names, x: me.idx, k: me.key, p: me.pub });

function readCode(text) {
  const b = dec(text);
  if (b.length !== ID + 1 + PUB) throw new Error("bad code");
  return { id: enc(b.slice(0, ID)), idx: b[ID], pub: enc(b.slice(ID + 1)) };
}
function checkGroup(o) {
  if (typeof o.i !== "string" || dec(o.i).length !== ID || !Array.isArray(o.n) || o.n.length < MIN || o.n.length > MAX ||
      !o.n.every(x => typeof x === "string" && x && x.length <= NAME_MAX)) throw new Error("bad group");
  return o;
}
function go(hash, replace) {
  if (replace) { history.replaceState(null, "", hash || BASE); route(); }
  else if (location.hash === hash) route();
  else location.hash = hash;
}

/* ---------- the paper star ---------- */

function star(points, lit) {
  const C = 150, R = 118, inner = points < 5 ? 48 : points < 9 ? 56 : 68;
  const at = (r, a) => [(C + r * Math.sin(a)).toFixed(1), (C - r * Math.cos(a)).toFixed(1)].join(" ");
  let s = `<svg viewBox="0 -60 300 340"><path d="M${C} -60V${C - R}" stroke="#c9dcee" stroke-width="2"/>`;
  const half = Math.PI / points;
  for (let i = 0; i < points; i++) {
    const a = 2 * half * i, on = i < lit;
    s += `<path d="M${C} ${C}L${at(inner, a - half)}L${at(R, a)}Z" fill="${on ? "#ffc531" : "#1b4a74"}"/>`;
    s += `<path d="M${C} ${C}L${at(inner, a + half)}L${at(R, a)}Z" fill="${on ? "#f08a24" : "#143b60"}"/>`;
  }
  s += `<circle cx="${C}" cy="${C}" r="13" fill="${lit ? "#e23d77" : "#0c2f4f"}"/></svg>`;
  document.getElementById("lantern").innerHTML = s; // numbers only, no player text
}

/* ---------- screens ---------- */

const draft = { names: ["", "", "", ""] };

function homeScreen() {
  const list = el("div", { class: "sheet" }), err = el("p", { class: "err", role: "alert" });
  const out = el("output", { "aria-live": "polite" }), tight = el("p", { class: "note", hidden: true },
    "With 3 people, anyone who opens their own chit can work out everyone else's. Add one more person to keep it a secret.");
  const less = el("button", { type: "button", "aria-label": "One less person", onclick: () => { draft.names.pop(); fill(); } }, "−");
  const more = el("button", { type: "button", "aria-label": "One more person", onclick: () => { draft.names.push(""); fill(); } }, "+");

  function fill() {
    const n = draft.names.length;
    out.textContent = n; less.disabled = n <= MIN; more.disabled = n >= MAX; tight.hidden = n !== 3;
    star(n, n);
    list.replaceChildren(...draft.names.map((name, i) => {
      const input = el("input", {
        type: "text", maxlength: NAME_MAX, autocomplete: "off", autocapitalize: "words", enterkeyhint: "next",
        placeholder: i ? "Friend's name" : "Your name", "aria-label": i ? `Name of person ${i + 1}` : "Your name",
        oninput: e => { draft.names[i] = e.target.value; err.textContent = ""; },
        onkeydown: e => {
          if (e.key !== "Enter") return;
          const next = list.querySelectorAll("input")[i + 1];
          if (next) { e.preventDefault(); next.focus(); }
        }
      });
      input.value = name;
      return el("div", { class: "row" }, el("span", { class: "num" }, String(i + 1)), input);
    }));
  }

  async function create(e) {
    e.preventDefault();
    const names = draft.names.map(x => x.trim().replace(/\s+/g, " "));
    const empty = names.indexOf("");
    if (empty >= 0) {
      err.textContent = empty ? `Type a name on line ${empty + 1}, or lower the number of people.` : "Type your own name on line 1.";
      list.querySelectorAll("input")[empty].focus(); return;
    }
    const twice = names.find((x, i) => names.findIndex(y => y.toLowerCase() === x.toLowerCase()) !== i);
    if (twice) { err.textContent = `${twice} is there twice. Add an initial so people can tell them apart.`; return; }
    const id = enc(crypto.getRandomValues(new Uint8Array(ID)));
    const keys = await newKeys();
    const ok = store.set("me", id, { id, names, idx: 0, ...keys, draw: null, t: Date.now() }) &&
      store.set("host", id, { id, names, codes: { 0: keys.pub }, draw: null, stale: false, t: Date.now() });
    if (!ok) { err.textContent = "This browser isn't saving data. Leave private mode, or free up some storage, and try again."; return; }
    draft.names = ["", "", "", ""];
    go("#host=" + id);
  }

  const games = [...store.all("host").map(g => [g, true]), ...store.all("me").filter(m => !store.get("host", m.id)).map(g => [g, false])];
  show(
    el("h1", {}, "Chris Ma, Chris Child"),
    el("p", { class: "lead" }, "Pick chits with friends who are far apart. Each person sees only their own Chris Child, and that includes you."),
    games.length > 0 && el("div", { class: "sheet" }, games.map(([g, host]) =>
      el("button", { class: "row", type: "button", onclick: () => go((host ? "#host=" : "#me=") + g.id) },
        el("span", { class: "num" }, String(g.names.length)),
        el("span", { class: "body hand" }, host ? "Your game" : `${g.names[0]}'s game`),
        el("span", { class: "state" }, "Open")))),
    el("form", { onsubmit: create, novalidate: true },
      el("div", { class: "count" }, el("label", {}, "How many are playing?"), less, out, more),
      list, tight, err,
      el("div", { class: "actions" }, el("button", { class: "btn", type: "submit" }, "Create the game"))),
    el("section", { class: "how" },
      el("h2", {}, "How it stays a secret"),
      el("ol", {},
        el("li", {}, "Your friends open the invite and tap their name. Their phone makes a secret key and keeps it."),
        el("li", {}, "They send you a join link. It adds them to the game and gives nothing away."),
        el("li", {}, "You draw the chits. Each one is locked for one phone, so you all share a single link and each person sees a different name.")),
      el("p", { class: "small" }, "You are never shown the full list, and it isn't saved anywhere."))
  );
  fill();
}

function hostScreen(id, notice) {
  const g = store.get("host", id);
  if (!g) return problem("This game isn't on this phone", "Open it in the browser where you created it.");
  const n = g.names.length, joined = g.names.filter((_, i) => g.codes[i]).length, ready = joined === n;
  const waiting = g.names.filter((_, i) => !g.codes[i]);
  star(n, joined);

  const box = el("textarea", { id: "paste", "aria-label": "Join messages from your friends", placeholder: "Paste one or more join messages here" });
  const draw = async () => {
    const now = store.get("host", id);
    now.draw = await makeDraw(now); now.stale = false; store.set("host", id, now);
    const me = store.get("me", id);
    if (me) { me.draw = now.draw; store.set("me", id, me); }
    hostScreen(id); toast("Chits drawn");
    document.getElementById("share").scrollIntoView({ block: "center" });
  };

  show(
    el("h1", {}, g.draw && !g.stale ? "The chits are drawn" : ready ? "Everyone's here" : `${joined} of ${n} have joined`),
    notice,
    el("ol", { class: "steps" },
      el("li", {},
        el("h2", {}, "1. Invite your friends"),
        el("p", { class: "small" }, "Send this to your group. Everyone uses the same link."),
        shareButtons("Send invite on WhatsApp",
          `Let's play Chris Ma, Chris Child! 🌟\nOpen this link, tap your name, then send me the join link it gives you.\n${inviteLink(g)}`)),
      el("li", {},
        el("h2", {}, "2. Add them as they reply"),
        el("p", { class: "small" }, "Tap the join link each friend sends you, here on this phone. They'll be ticked off below."),
        el("div", { class: "sheet" }, g.names.map((name, i) =>
          el("div", { class: "row" },
            el("span", { class: "num" }, String(i + 1)),
            el("span", { class: "body hand" }, name),
            el("span", { class: g.codes[i] ? "state in" : "state" }, g.codes[i] ? (i ? "Joined ✓" : "You ✓") : "Waiting")))),
        el("details", {},
          el("summary", {}, "Paste join messages instead"),
          box,
          el("div", { class: "actions" }, el("button", { class: "btn quiet", type: "button", onclick: () => addCodes(id, box.value) }, "Add friends")))),
      el("li", { id: "share" },
        el("h2", {}, "3. Draw the chits"),
        g.draw && !g.stale ? [
          el("p", { class: "small" }, "Send this one link to the group. Each phone opens only its own chit."),
          shareButtons("Send chits on WhatsApp",
            `The Chris Ma chits are ready! 🌟\nOpen this on the same phone and browser you joined with. Only you can see your Chris Child, so keep it secret!\n${drawLink(g.draw)}`),
          el("div", { class: "actions" }, el("button", { class: "btn quiet", type: "button", onclick: () => go("#me=" + id) }, "Open my own chit")),
          el("button", { class: "text", type: "button", onclick: () => {
            if (confirm("Draw again? Everyone gets a new Chris Child, and you'll need to send the new link.")) draw();
          } }, "Draw again")
        ] : [
          el("p", { class: "small" }, g.stale ? "A friend joined again with a new key. Draw again so their chit opens, then send the new link."
            : ready ? "Nobody gets their own name, and your Chris Child can't be your Chris Ma. You won't see the list."
            : `Waiting for ${waiting.length > 3 ? waiting.length + " friends" : new Intl.ListFormat("en").format(waiting)}.`),
          el("div", { class: "actions" }, el("button", { class: "btn", type: "button", disabled: !ready, onclick: e => { e.target.disabled = true; draw(); } }, "Draw the chits"))
        ])),
    el("div", { class: "foot" },
      el("button", { class: "text", type: "button", onclick: () => go("#new") }, "Start another game"),
      el("button", { class: "text", type: "button", onclick: () => {
        if (!confirm("Delete this game from this phone? You won't be able to open your chit.")) return;
        store.del("host", id); store.del("me", id); go("#new");
      } }, "Delete this game"))
  );
}

async function addCodes(id, text) {
  const found = [...text.matchAll(/#j=([\w-]+)/g)].map(m => m[1]);
  if (!found.length) return toast("No join link found in that message");
  const g = store.get("host", id);
  const added = [], clash = []; let other = 0;
  for (const raw of found) {
    try {
      const c = readCode(raw);
      if (c.id !== id || c.idx < 1 || c.idx >= g.names.length) { other++; continue; }
      await readPub(dec(c.pub));
      if (!g.codes[c.idx]) { g.codes[c.idx] = c.pub; added.push(g.names[c.idx]); }
      else if (g.codes[c.idx] !== c.pub) clash.push(c);
    } catch { other++; }
  }
  store.set("host", id, g);

  const notice = clash.length > 0 && el("div", { class: "note" },
    clash.map(c => el("div", {},
      el("p", {}, `${g.names[c.idx]} has already joined, and this is a different phone or browser. Check with ${g.names[c.idx]} before you switch.`),
      el("div", { class: "actions" }, el("button", { class: "btn quiet", type: "button", onclick: () => {
        const now = store.get("host", id);
        now.codes[c.idx] = c.pub; if (now.draw) now.stale = true;
        store.set("host", id, now); hostScreen(id); toast(`${g.names[c.idx]} switched`);
      } }, `Use the new one for ${g.names[c.idx]}`)))));
  history.replaceState(null, "", "#host=" + id);
  hostScreen(id, notice);
  if (added.length) toast(`${new Intl.ListFormat("en").format(added)} joined`);
  else if (!clash.length) toast(other ? "That link is from another game or is cut off" : "Already added");
}

function joinScreen(group) {
  const { i: id, n: names } = group;
  if (store.get("host", id)) return go("#host=" + id, true);
  if (store.get("me", id)) return go("#me=" + id, true);
  star(names.length, 1);
  const err = el("p", { class: "err", role: "alert" });
  const pick = async idx => {
    if (!confirm(`Join as ${names[idx]}?`)) return;
    const keys = await newKeys();
    if (!store.set("me", id, { id, names, idx, ...keys, draw: null, t: Date.now() })) {
      err.textContent = "This browser isn't saving data. Leave private mode and open the invite again."; return;
    }
    go("#me=" + id, true);
  };
  show(
    el("h1", {}, "Which one are you?"),
    el("p", { class: "lead" }, `${names[0]} invited you to play Chris Ma, Chris Child. Tap your name.`),
    el("div", { class: "sheet" }, names.map((name, i) => i > 0 &&
      el("button", { class: "row", type: "button", onclick: () => pick(i) },
        el("span", { class: "num" }), el("span", { class: "body hand" }, name)))),
    err,
    el("p", { class: "small", style: "margin-top:18px" }, "Use the phone and browser you'll open your chit with. Private or incognito mode won't work.")
  );
}

function meScreen(id) {
  const me = store.get("me", id);
  if (!me) return problem("You haven't joined on this phone", "Open the link in the browser where you tapped your name. If you can't, ask your host for the invite and join again.");
  if (me.draw) return chitScreen(me);
  const host = store.get("host", id);
  if (host) return go("#host=" + id, true);
  const boss = me.names[0];
  star(me.names.length, me.idx + 1);
  show(
    el("h1", {}, `One more step, ${me.names[me.idx]}`),
    el("p", { class: "lead" }, `Send your join link to ${boss}. You're in the game once ${boss} taps it.`),
    shareButtons(`Send join link to ${boss}`,
      `I'm in for Chris Ma, Chris Child! 🌟 ${boss}, tap this to add me (${me.names[me.idx]}):\n${codeLink(me)}`),
    el("p", { class: "note" }, `When everyone has joined, ${boss} will send a link with the chits. Open it on this phone, in this same browser.`),
    keyTools(me)
  );
}

function keyTools(me) {
  return el("div", { class: "foot" },
    el("button", { class: "text", type: "button", onclick: () => {
      if (confirm("This copies a private link that opens your chit on another phone. Keep it to yourself. Copy it?")) copy(backupLink(me), "Private link copied. Don't share it.");
    } }, "Changing phones? Copy my private link"),
    !me.draw && el("button", { class: "text", type: "button", onclick: () => {
      if (!confirm("Leave and pick a different name? You'll need to send a new join link.")) return;
      store.del("me", me.id); go("#g=" + encJson({ i: me.id, n: me.names }), true);
    } }, `Not ${me.names[me.idx]}? Pick again`));
}

function chitScreen(me) {
  star(me.names.length, me.names.length);
  const err = el("p", { class: "err", role: "alert" });
  const name = el("div", { class: "name" });
  const top = el("p", {}, ""), low = el("p", {}, "");
  const after = el("div", { class: "actions", hidden: true });
  const chit = el("div", { class: "chit" },
    el("div", { class: "strip mid" }, el("div", { class: "face", "aria-live": "polite" }, name)),
    el("div", { class: "strip low" }, el("div", { class: "face" }, low), el("div", { class: "face back" })),
    el("div", { class: "strip top" }, el("div", { class: "face" }, top),
      el("div", { class: "face back" }, el("div", { class: "name" + (me.names[me.idx].length > 12 ? " long" : "") }, me.names[me.idx]), el("p", {}, "Tap to unfold"))),
    el("button", { type: "button", "aria-label": "Unfold your chit", onclick: unfold }));
  const wrap = el("div", { class: "closed-only" }, chit);
  const title = el("h1", {}, "Your chit is ready");
  const lead = el("p", { class: "lead" }, "Make sure nobody is looking at your screen.");

  async function unfold() {
    try {
      const child = await openChit(me); // unlocked only now, never before the tap
      name.textContent = child; name.className = "name" + (child.length > 12 ? " long" : "");
      top.textContent = "Your Chris Child is"; low.textContent = "Shh. Don't tell anyone.";
      title.textContent = "You're the Chris Ma"; lead.textContent = `Send ${child} small surprises and don't get caught.`;
      wrap.className = ""; chit.classList.add("open"); after.hidden = false;
    } catch {
      err.textContent = `This chit isn't locked to this phone. ${me.names[0]} may have added a different join link for ${me.names[me.idx]}. Send yours again and ask for a new draw.`;
      if (store.get("host", me.id)) return;
      after.replaceChildren(shareButtons(`Send join link to ${me.names[0]}`,
        `${me.names[0]}, my chit didn't open. Tap this to add me again (${me.names[me.idx]}):\n${codeLink(me)}`));
      after.hidden = false;
    }
  }
  after.append(el("button", { class: "btn quiet", type: "button", onclick: () => chitScreen(store.get("me", me.id)) }, "Fold it back"));
  const when = new Date(readDraw(me.draw).time).toLocaleString("en-IN", { day: "numeric", month: "short", hour: "numeric", minute: "2-digit" });
  show(title, lead, wrap, err, after,
    el("p", { class: "small", style: "margin-top:24px" }, `Drawn on ${when}. If your host sent more than one link, use the newest.`),
    store.get("host", me.id) && el("button", { class: "text", type: "button", onclick: () => go("#host=" + me.id) }, "Back to the game"),
    keyTools(me));
}

function problem(title, text) {
  star(5, 0);
  show(el("h1", {}, title), el("p", { class: "lead" }, text),
    el("div", { class: "actions" }, el("button", { class: "btn quiet", type: "button", onclick: () => go("#new") }, "Go to the start page")));
}

/* ---------- which screen to show ---------- */

async function route() {
  if (!subtle) return problem("Open this in a newer browser", "Chrome or Safari over https will work.");
  const [, kind, value] = location.hash.match(/^#(\w+)(?:=(.*))?$/) || [];
  try {
    if (kind === "g") joinScreen(checkGroup(decJson(value)));
    else if (kind === "host") hostScreen(value);
    else if (kind === "me") meScreen(value);
    else if (kind === "j") {
      const c = readCode(value);
      if (store.get("host", c.id)) await addCodes(c.id, location.hash);
      else problem("This link is for the host", "Only the person who created the game needs to tap it, in the browser where they created it.");
    } else if (kind === "r") {
      const d = readDraw(value), me = store.get("me", d.id);
      if (!me) return problem("You didn't join on this phone", "Open this link in the same phone and browser where you tapped your name. If you can't, ask your host for the invite, join again and ask for a new draw.");
      // An older link tapped by mistake must not replace a newer draw.
      if (!me.draw || readDraw(me.draw).time <= d.time) { me.draw = value; store.set("me", d.id, me); }
      go("#me=" + d.id, true);
    } else if (kind === "b") {
      const o = checkGroup(decJson(value));
      if (!Number.isInteger(o.x) || o.x < 0 || o.x >= o.n.length || !o.k) throw new Error("bad backup");
      const old = store.get("me", o.i);
      store.set("me", o.i, { id: o.i, names: o.n, idx: o.x, key: o.k, pub: o.p, draw: old && old.draw, t: Date.now() });
      go("#me=" + o.i, true); toast("Moved to this phone");
    } else homeScreen();
  } catch {
    problem("This link is cut off", "Copy the whole link from the chat and open it again.");
  }
  window.scrollTo(0, 0);
}

window.addEventListener("hashchange", route);
// Join links open in a new tab, so keep the host's first tab up to date.
window.addEventListener("storage", e => {
  const id = (location.hash.match(/^#host=(.+)$/) || [])[1];
  if (id && e.key === `chrisma:host:${id}` && e.newValue) hostScreen(id);
});
route();
