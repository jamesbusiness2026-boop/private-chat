"use strict";
/* Private Chat: locked, encrypted-at-rest chat client. No external dependencies. */
const API = "https://darkc0de-chat.hf.space/v1/chat/completions";   // change here to point at another endpoint (also update connect-src in index.html)
const K_META = "pc_meta_v1", K_DATA = "pc_data_v1", K_PREF = "pc_prefs_v1";
const ITER = 600000;                 // PBKDF2-SHA256 iterations for new passcodes
const LOCK_MS = 5 * 60 * 1000;       // lock after this long in the background
const MIN_PASS = 6;

const $ = s => document.querySelector(s);
const te = new TextEncoder(), td = new TextDecoder();

/* ---------- byte helpers ---------- */
const u8 = x => x instanceof Uint8Array ? x : new Uint8Array(x);
const rand = n => crypto.getRandomValues(new Uint8Array(n));
function b64(x) { const a = u8(x); let s = ""; for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode.apply(null, a.subarray(i, i + 0x8000)); return btoa(s); }
function unb64(s) { const b = atob(s), a = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) a[i] = b.charCodeAt(i); return a; }

/* ---------- crypto ---------- */
async function passKek(pass, salt, iter) {
  const base = await crypto.subtle.importKey("raw", te.encode(pass), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iter }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function faceKek(prfOut) {
  const base = await crypto.subtle.importKey("raw", u8(prfOut), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: te.encode("private-chat/face-unlock/v1") }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function seal(key, bytes) { const iv = rand(12); const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, bytes); return { iv: b64(iv), ct: b64(ct) }; }
async function open(key, o) { return crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(o.iv) }, key, unb64(o.ct)); }
const newDataKey = () => crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
const wrapDataKey = async (kek, dk) => seal(kek, await crypto.subtle.exportKey("raw", dk));
const unwrapDataKey = async (kek, o) => crypto.subtle.importKey("raw", await open(kek, o), { name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);

/* ---------- storage ---------- */
const getMeta = () => { try { return JSON.parse(localStorage.getItem(K_META) || "null"); } catch { return null; } };
const setMeta = m => localStorage.setItem(K_META, JSON.stringify(m));
const getPrefs = () => { try { return JSON.parse(localStorage.getItem(K_PREF) || "null") || { web: false, think: false }; } catch { return { web: false, think: false }; } };
const setPrefs = p => localStorage.setItem(K_PREF, JSON.stringify(p));
const newState = () => ({ session: b64(rand(16)).replace(/[^a-z0-9]/gi, "").toLowerCase() + b64(rand(8)).replace(/[^a-z0-9]/gi, "").toLowerCase(), messages: [] });

let pendingKey = null;
let meta = null, dataKey = null, st = null, locked = true, ctrl = null;
let saveChain = Promise.resolve();
function save() {
  if (!dataKey || !st) return saveChain;
  const key = dataKey, snap = JSON.stringify(st);
  saveChain = saveChain.then(async () => { localStorage.setItem(K_DATA, JSON.stringify(await seal(key, te.encode(snap)))); }).catch(() => {});
  return saveChain;
}
async function loadState() {
  const raw = localStorage.getItem(K_DATA);
  if (!raw) return newState();
  try { const s = JSON.parse(td.decode(await open(dataKey, JSON.parse(raw)))); if (s && Array.isArray(s.messages) && s.session) return s; } catch {}
  return newState();
}

/* ---------- views ---------- */
function showView(name) {
  for (const v of ["busy", "setup", "unlock", "faceoffer"]) $("#v-" + v).hidden = v !== name;
}
const busy = t => { $("#busy-text").textContent = t; showView("busy"); };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const hasFace = () => !!(meta && meta.face);
async function platformAuthAvailable() {
  try { return !!(window.PublicKeyCredential && window.isSecureContext && await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()); } catch { return false; }
}

function showLock(auto) {
  meta = getMeta();
  $("#lock").hidden = false;
  if (!meta) { showView("setup"); $("#s-p1").value = $("#s-p2").value = ""; $("#s-msg").textContent = ""; return; }
  showView("unlock");
  $("#u-p").value = ""; $("#u-msg").textContent = "";
  $("#u-face").hidden = !hasFace();
  if (hasFace() && auto) faceUnlock(true);
}

function lock() {
  locked = true;
  if (ctrl) { try { ctrl.abort(); } catch {} }
  ctrl = null; st = null; dataKey = null; pendingKey = null; resetSendBtn();
  $("#log").textContent = "";
  $("#q").value = "";
  $("#app").hidden = true;
  $("#settings").hidden = true;
  resetSettingsForms();
  showLock(false);
}

async function enterApp(key) {
  dataKey = key;
  st = await loadState();
  locked = false;
  renderAll();
  $("#lock").hidden = true;
  $("#app").hidden = false;
  $("#settings").hidden = true;
  const p = getPrefs(); $("#opt-web").checked = $("#set-web").checked = p.web; $("#opt-think").checked = $("#set-think").checked = p.think;
  autoGrow();
}

/* ---------- first run ---------- */
$("#v-setup").onsubmit = async e => {
  e.preventDefault();
  const p1 = $("#s-p1").value, p2 = $("#s-p2").value, msg = $("#s-msg");
  if (p1.length < MIN_PASS) { msg.textContent = "Use at least " + MIN_PASS + " characters."; return; }
  if (p1 !== p2) { msg.textContent = "Passcodes don't match."; return; }
  busy("Securing…");
  try {
    const salt = rand(16), dk = await newDataKey();
    const kek = await passKek(p1, salt, ITER);
    meta = { v: 1, kdf: "PBKDF2-SHA256", iter: ITER, salt: b64(salt), wrap: await wrapDataKey(kek, dk), face: null };
    setMeta(meta);
    dataKey = dk; st = newState(); await save();
    $("#s-p1").value = $("#s-p2").value = "";
    if (await platformAuthAvailable()) { $("#fo-msg").textContent = ""; showView("faceoffer"); pendingKey = dk; }
    else await enterApp(dk);
  } catch (err) { showView("setup"); msg.textContent = "Setup failed: " + err.message; }
};
$("#fo-no").onclick = () => { const k = pendingKey; pendingKey = null; enterApp(k); };
$("#fo-yes").onclick = async () => {
  const k = pendingKey, msg = $("#fo-msg"); msg.className = "msg"; msg.textContent = "";
  const r = await enableFace(k);
  if (r.ok) { pendingKey = null; enterApp(k); }
  else msg.textContent = r.msg + " You can continue with your passcode.";
};

/* ---------- unlock ---------- */
let failCount = 0;
$("#v-unlock").onsubmit = async e => {
  e.preventDefault();
  const pass = $("#u-p").value, msg = $("#u-msg");
  if (!pass) return;
  $("#u-go").disabled = true; msg.textContent = "";
  try {
    const kek = await passKek(pass, unb64(meta.salt), meta.iter);
    let dk;
    try { dk = await unwrapDataKey(kek, meta.wrap); }
    catch { failCount++; await sleep(Math.min(failCount, 5) * 800); msg.textContent = "Wrong passcode."; $("#u-p").value = ""; return; }
    failCount = 0; $("#u-p").value = "";
    await enterApp(dk);
  } catch (err) { msg.textContent = "Unlock failed: " + err.message; }
  finally { $("#u-go").disabled = false; }
};
$("#u-face").onclick = () => faceUnlock(false);

/* ---------- Face ID (WebAuthn platform passkey + PRF) ---------- */
let faceBusy = false;
const RP = () => location.hostname;
function prfOutput(cred) { const r = cred.getClientExtensionResults && cred.getClientExtensionResults(); return r && r.prf && r.prf.results && r.prf.results.first || null; }
async function faceGet(credId, salt) {
  return navigator.credentials.get({ publicKey: {
    challenge: rand(32), rpId: RP(), timeout: 60000, userVerification: "required",
    allowCredentials: [{ type: "public-key", id: credId, transports: ["internal", "hybrid"] }],
    extensions: { prf: { eval: { first: salt } } } } });
}
async function enableFace(key) {
  if (!key) return { ok: false, msg: "Unlock first." };
  if (!window.PublicKeyCredential || !window.isSecureContext) return { ok: false, msg: "Face ID isn't supported on this device or connection, so your passcode is used." };
  const unsupported = { ok: false, msg: "Face ID isn't supported on this device (it needs iOS 18 or later with iCloud Keychain passkeys), so your passcode is used." };
  try {
    const salt = rand(32);
    const cred = await navigator.credentials.create({ publicKey: {
      rp: { id: RP(), name: "Private Chat" },
      user: { id: rand(16), name: "owner", displayName: "Private Chat" },
      challenge: rand(32), timeout: 60000, attestation: "none",
      pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
      authenticatorSelection: { authenticatorAttachment: "platform", residentKey: "preferred", userVerification: "required" },
      extensions: { prf: {} } } });
    const ext = cred.getClientExtensionResults() || {};
    if (!ext.prf || ext.prf.enabled === false) return unsupported;
    let out = prfOutput(cred);
    if (!out) { const a = await faceGet(cred.rawId, salt); out = prfOutput(a); }   // some platforms only evaluate PRF on get()
    if (!out) return unsupported;
    const wrap = await wrapDataKey(await faceKek(out), key);
    meta = getMeta(); meta.face = { cred: b64(cred.rawId), salt: b64(salt), wrap }; setMeta(meta);
    return { ok: true };
  } catch (err) {
    if (err && err.name === "NotAllowedError") return { ok: false, msg: "Face ID was cancelled or not allowed." };
    if (err && err.name === "NotSupportedError") return unsupported;
    return { ok: false, msg: "Face ID setup failed: " + (err && err.message || err) + "." };
  }
}
async function faceUnlock(auto) {
  if (faceBusy || !hasFace() || !locked) return;
  faceBusy = true; const msg = $("#u-msg");
  try {
    const f = meta.face, salt = unb64(f.salt);
    const a = await faceGet(unb64(f.cred), salt);
    const out = prfOutput(a);
    if (!out) throw new Error("This device did not return a Face ID key.");
    const dk = await unwrapDataKey(await faceKek(out), f.wrap);
    await enterApp(dk);
  } catch (err) {
    if (!auto) msg.textContent = (err && err.name === "NotAllowedError") ? "Face ID cancelled. Use your passcode." : "Face ID failed. Use your passcode.";
  } finally { faceBusy = false; }
}

/* ---------- chat ---------- */
const log = $("#log");
const esc = t => t.replace(/[&<>]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
function fmt(t) { return esc(t).replace(/```(\w*)\n?([\s\S]*?)(```|$)/g, (_, l, c) => "<pre><code>" + c + "</code></pre>").replace(/`([^`\n]+)`/g, "<code>$1</code>").replace(/\*\*([^*\n]+)\*\*/g, "<b>$1</b>"); }
function add(role, text) {
  if (locked) return null;
  const d = document.createElement("div"); d.className = "m " + (role === "user" ? "u" : "a");
  if (role === "user") d.textContent = text; else d.innerHTML = fmt(text);
  log.appendChild(d); log.scrollTop = log.scrollHeight; return d;
}
function status(t) {
  let s = $("#status");
  if (!t) { if (s) s.remove(); return; }
  if (locked) return;
  if (!s) { s = document.createElement("div"); s.id = "status"; s.className = "st"; log.appendChild(s); }
  s.textContent = t; log.scrollTop = log.scrollHeight;
}
function renderAll() { log.textContent = ""; st.messages.forEach(m => add(m.role, m.content)); }

function newChat() { if (ctrl) ctrl.abort(); ctrl = null; resetSendBtn(); st = newState(); save(); log.textContent = ""; }
$("#btn-new").onclick = newChat;

const q = $("#q");
function autoGrow() { q.style.height = "auto"; q.style.height = Math.min(q.scrollHeight, 140) + "px"; }
q.addEventListener("input", autoGrow);
q.addEventListener("keydown", e => { if (e.key === "Enter" && !e.shiftKey && matchMedia("(pointer:fine)").matches) { e.preventDefault(); $("#composer").requestSubmit(); } });
const prefChange = () => { const p = { web: $("#opt-web").checked, think: $("#opt-think").checked }; $("#set-web").checked = p.web; $("#set-think").checked = p.think; setPrefs(p); };
$("#opt-web").onchange = $("#opt-think").onchange = prefChange;
$("#set-web").onchange = () => { $("#opt-web").checked = $("#set-web").checked; prefChange(); };
$("#set-think").onchange = () => { $("#opt-think").checked = $("#set-think").checked; prefChange(); };

$("#composer").onsubmit = async e => {
  e.preventDefault();
  if (locked) return;
  if (ctrl) { ctrl.abort(); return; }
  const text = q.value.trim(); if (!text) return;
  q.value = ""; autoGrow();
  st.messages.push({ role: "user", content: text }); save(); add("user", text);
  status("Waiting in the queue (free hardware, can take a few minutes)…");
  const myCtrl = ctrl = new AbortController(); $("#btn-send").textContent = "Stop";
  let out = "", el = null;
  try {
    const r = await fetch(API, { method: "POST", headers: { "Content-Type": "application/json" }, referrerPolicy: "no-referrer", credentials: "omit",
      body: JSON.stringify({ messages: st.messages, fast: !$("#opt-think").checked, web: $("#opt-web").checked, session_id: st.session }), signal: myCtrl.signal });
    if (!r.ok) throw new Error("HTTP " + r.status);
    const rd = r.body.getReader(), dec = new TextDecoder(); let buf = "";
    while (true) {
      const { done, value } = await rd.read(); if (done) break;
      if (locked) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
        if (!line.startsWith("data: ")) continue; const d = line.slice(6); if (d === "[DONE]") continue;
        try { for (const c of JSON.parse(d).choices || []) { const t = (c.delta || {}).content || ""; if (t) { if (!el) { status(); el = add("assistant", ""); } out += t; el.innerHTML = fmt(out); log.scrollTop = log.scrollHeight; } } } catch {}
      }
    }
  } catch (err) { if (err.name !== "AbortError" && !locked) { status(); add("assistant", "⚠️ " + err.message); } }
  if (locked || ctrl !== myCtrl) return;      // locked or chat reset mid-request: state already handled
  status();
  if (out) st.messages.push({ role: "assistant", content: out }); else if (!el) st.messages.pop();
  save(); ctrl = null; $("#btn-send").textContent = "Send";
};
// after lock() the send button label is reset when the chat reappears
function resetSendBtn() { $("#btn-send").textContent = "Send"; }

/* ---------- settings ---------- */
function refreshFaceUI() {
  const on = hasFace();
  $("#face-state").textContent = on ? "Face ID is on." : "Face ID is off. Passcode is used to unlock.";
  $("#set-face-off").hidden = !on;
  platformAuthAvailable().then(ok => { $("#set-face-on").hidden = on || !ok; if (!on && !ok) $("#face-state").textContent = "Face ID isn't available here (needs iOS 18+ Safari/home-screen app with iCloud Keychain passkeys over HTTPS). Passcode is used."; });
}
function resetSettingsForms() {
  $("#cp-form").hidden = true; $("#cp-form").reset(); $("#cp-msg").textContent = ""; $("#face-msg").textContent = "";
  wipeArmed = false; $("#set-wipe").textContent = "Wipe all data";
}
$("#btn-settings").onclick = () => { meta = getMeta(); resetSettingsForms(); refreshFaceUI(); $("#settings").hidden = false; };
$("#set-close").onclick = () => { $("#settings").hidden = true; resetSettingsForms(); };
$("#set-new").onclick = () => { newChat(); resetSendBtn(); $("#settings").hidden = true; };
$("#set-lock").onclick = lock;

$("#set-face-on").onclick = async () => {
  const m = $("#face-msg"); m.className = "msg"; m.textContent = "";
  const r = await enableFace(dataKey);
  meta = getMeta();
  if (r.ok) { m.className = "msg ok"; m.textContent = "Face ID enabled."; } else m.textContent = r.msg;
  refreshFaceUI();
};
$("#set-face-off").onclick = () => {
  meta = getMeta(); meta.face = null; setMeta(meta); refreshFaceUI();
  const m = $("#face-msg"); m.className = "msg ok"; m.textContent = "Face ID turned off. (The passkey itself stays in your device's Passwords app; you can delete it there.)";
};

$("#set-cp-open").onclick = () => { $("#cp-form").hidden = !$("#cp-form").hidden; };
$("#cp-form").onsubmit = async e => {
  e.preventDefault();
  const o = $("#cp-old").value, n1 = $("#cp-new").value, n2 = $("#cp-new2").value, m = $("#cp-msg"); m.className = "msg";
  if (n1.length < MIN_PASS) { m.textContent = "Use at least " + MIN_PASS + " characters."; return; }
  if (n1 !== n2) { m.textContent = "New passcodes don't match."; return; }
  m.textContent = "Working…";
  try {
    meta = getMeta();
    try { await unwrapDataKey(await passKek(o, unb64(meta.salt), meta.iter), meta.wrap); } catch { m.textContent = "Current passcode is wrong."; return; }
    const salt = rand(16), kek = await passKek(n1, salt, ITER);
    meta.salt = b64(salt); meta.iter = ITER; meta.wrap = await wrapDataKey(kek, dataKey); setMeta(meta);
    $("#cp-form").reset(); $("#cp-form").hidden = true; m.className = "msg ok"; m.textContent = "Passcode changed.";
  } catch (err) { m.textContent = "Failed: " + err.message; }
};

let wipeArmed = false, wipeTimer = 0;
$("#set-wipe").onclick = async () => {
  if (!wipeArmed) { wipeArmed = true; $("#set-wipe").textContent = "Tap again to erase everything"; clearTimeout(wipeTimer); wipeTimer = setTimeout(() => { wipeArmed = false; $("#set-wipe").textContent = "Wipe all data"; }, 5000); return; }
  if (ctrl) ctrl.abort();
  [K_META, K_DATA, K_PREF].forEach(k => localStorage.removeItem(k));
  meta = null; dataKey = null; st = null; locked = true; ctrl = null; failCount = 0;
  log.textContent = ""; $("#app").hidden = true; $("#settings").hidden = true; resetSettingsForms(); resetSendBtn();
  showLock(false);
};

/* ---------- lock on background, privacy cover ---------- */
let hiddenAt = 0, bgTimer = 0;
function onHide() { hiddenAt = hiddenAt || Date.now(); $("#cover").hidden = false; clearTimeout(bgTimer); if (!locked) bgTimer = setTimeout(() => { if (document.hidden) lock(); }, LOCK_MS); }
function onShow() {
  clearTimeout(bgTimer);
  if (!locked && hiddenAt && Date.now() - hiddenAt >= LOCK_MS) { lock(); resetSendBtn(); if (hasFace()) faceUnlock(true); }
  hiddenAt = 0; $("#cover").hidden = true;
}
document.addEventListener("visibilitychange", () => document.hidden ? onHide() : onShow());
window.addEventListener("pagehide", onHide);
window.addEventListener("pageshow", e => { if (e.persisted && !document.hidden) onShow(); });

/* ---------- viewport (iOS keyboard) ---------- */
function vv() { const h = window.visualViewport ? visualViewport.height : innerHeight; document.documentElement.style.setProperty("--h", h + "px"); if (!locked) { window.scrollTo(0, 0); log.scrollTop = log.scrollHeight; } }
if (window.visualViewport) { visualViewport.addEventListener("resize", vv); visualViewport.addEventListener("scroll", () => window.scrollTo(0, 0)); }
addEventListener("resize", vv); vv();

/* ---------- boot ---------- */
if ("serviceWorker" in navigator && location.protocol !== "file:") navigator.serviceWorker.register("sw.js").catch(() => {});
showLock(true);
