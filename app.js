/* Plan Tracker: turns any timetable (plan JSON) into a daily tracker.
   You log in with email + passphrase. Everything is encrypted on the device with keys
   derived from them (PBKDF2-SHA-256, 600,000 rounds, then HKDF and AES-256-GCM). The keys
   live only in memory while the app is unlocked. Your account on the sync server stores
   only ciphertext under hashed ids. No third-party scripts are loaded. */
(() => {
"use strict";

// ---------- helpers ----------
const $ = id => document.getElementById(id);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const pad = n => String(n).padStart(2, "0");
const keyOf = d => d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate());
const parseDay = s => { const [y, m, d] = s.split("-").map(Number); return new Date(y, m - 1, d); };
const fmt = d => pad(d.getDate()) + "/" + pad(d.getMonth() + 1);
const addDays = (d, n) => new Date(d.getFullYear(), d.getMonth(), d.getDate() + n);
const clone = o => JSON.parse(JSON.stringify(o ?? {}));
const DN = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const DK = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
const dowOf = d => (d.getDay() + 6) % 7;
const todayNow = () => { const t = new Date(); t.setHours(0, 0, 0, 0); return t; };
let today = todayNow();
const status = t => { $("status").textContent = t || ""; };
const ls = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); return true; } catch { return false; } },
  del(k) { try { localStorage.removeItem(k); } catch {} }
};
const msg = (id, text, kind) => { const m = $(id); m.className = "msg" + (kind ? " " + kind : ""); m.textContent = text || ""; };

// ---------- crypto ----------
const te = new TextEncoder(), td = new TextDecoder();
const b64 = buf => { const a = new Uint8Array(buf); let s = ""; for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode.apply(null, a.subarray(i, i + 0x8000)); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const rand = n => crypto.getRandomValues(new Uint8Array(n));
const ITER = 600000, MAX_ITER = 5000000, MIN_PASS = 12, CHECK = "plan-tracker-vault";
const normEmail = e => String(e || "").trim().toLowerCase();
const emailOk = e => e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);

/* One email + passphrase does everything. PBKDF2-SHA-256 (600,000 rounds, salted with the email)
   gives a master key, and HKDF splits it into three: an AES-256-GCM key for your data, an HMAC key
   that hashes row ids, and a sign-in secret. The server only ever sees the sign-in secret, which
   cannot be turned back into the master key or the data key. */
async function deriveAll(email, pass, iter = ITER) {
  const salt = new Uint8Array(await crypto.subtle.digest("SHA-256", te.encode("plan-tracker/v3|" + normEmail(email))));
  const base = await crypto.subtle.importKey("raw", te.encode(pass.normalize("NFKC")), "PBKDF2", false, ["deriveBits"]);
  const master = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iter }, base, 256));
  const hk = await crypto.subtle.importKey("raw", master, "HKDF", false, ["deriveBits"]);
  master.fill(0);
  const part = async info => new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: te.encode(info) }, hk, 256));
  const [e, m, a] = await Promise.all([part("enc"), part("mac"), part("auth")]);
  const aes = await crypto.subtle.importKey("raw", e, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  const mac = await crypto.subtle.importKey("raw", m, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const auth = b64(a);
  e.fill(0); m.fill(0); a.fill(0);
  return { aes, mac, auth };
}
// key derivation of the previous version, used once to bring old data on this device across
async function deriveV2(pass, saltB64, iter) {
  const base = await crypto.subtle.importKey("raw", te.encode(pass.normalize("NFKC")), "PBKDF2", false, ["deriveBits"]);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: unb64(saltB64), iterations: iter }, base, 512));
  const aes = await crypto.subtle.importKey("raw", bits.slice(0, 32), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  bits.fill(0);
  return { aes };
}
async function seal(k, obj, aad) {
  const iv = rand(12);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: te.encode(aad) }, k.aes, te.encode(JSON.stringify(obj)));
  return { iv: b64(iv), ct: b64(ct) };
}
async function unseal(k, box, aad) {
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(box.iv), additionalData: te.encode(aad) }, k.aes, unb64(box.ct));
  return JSON.parse(td.decode(pt));
}
async function hid(k, id) {
  const s = await crypto.subtle.sign("HMAC", k.mac, te.encode(id));
  return [...new Uint8Array(s)].map(x => x.toString(16).padStart(2, "0")).join("");
}
async function checkOk(k, box) { try { return (await unseal(k, box, "check")) === CHECK; } catch { return false; } }
const boxOk = b => !!b && typeof b.iv === "string" && typeof b.ct === "string";
const iterOk = n => Number.isInteger(n) && n >= ITER && n <= MAX_ITER;
const err = (message, flag) => { const e = new Error(message); if (flag) e[flag] = true; return e; };

// ---------- vault (encrypted local store) ----------
const VKEY = "tracker.vault.v3", OLDKEY = "tracker.vault.v2";
let keys = null;     // CryptoKeys, memory only, cleared on lock
let vault = null;    // { v, email, iter, check, blob } as stored
let state = null;    // decrypted { docs, session, auth, pending, needsSignup, ui }, memory only

function readVault() {
  try { const v = JSON.parse(ls.get(VKEY)); return v && v.v === 3 && emailOk(v.email) && iterOk(v.iter) && boxOk(v.check) && boxOk(v.blob) ? v : null; } catch { return null; }
}
function readOld() {
  try { const v = JSON.parse(ls.get(OLDKEY)); return v && v.v === 2 && v.kdf && iterOk(v.kdf.iter) && boxOk(v.check) && boxOk(v.blob) ? v : null; } catch { return null; }
}
let saveChain = Promise.resolve();
function saveState() {
  if (!keys || !state) return saveChain;
  const snap = clone(state), k = keys, v = vault;
  saveChain = saveChain.then(async () => {
    v.blob = await seal(k, snap, "blob");
    if (!ls.set(VKEY, JSON.stringify(v))) status("Could not save on this device (storage full or blocked).");
  }).catch(() => status("Could not save on this device."));
  return saveChain;
}
async function newVault(email, k) {
  keys = k;
  vault = { v: 3, email: normEmail(email), iter: ITER, check: await seal(k, CHECK, "check"), blob: null };
  state = { docs: {}, session: null, auth: k.auth, pending: false, needsSignup: false, ui: {} };
}
async function rekey(k) {
  await saveChain;
  keys = k;
  vault = { v: 3, email: vault.email, iter: ITER, check: await seal(k, CHECK, "check"), blob: null };
  state.auth = k.auth;
  return saveState();
}
async function unlock(pass) {
  const k = await deriveAll(vault.email, pass, vault.iter);
  if (!(await checkOk(k, vault.check))) return false;
  const s = await unseal(k, vault.blob, "blob");
  keys = k;
  state = { docs: s.docs || {}, session: s.session || null, auth: k.auth, pending: !!s.pending, needsSignup: !!s.needsSignup, ui: s.ui || {} };
  return true;
}
// data saved by the earlier version on this device: bring it across if the passphrase opens it
async function migrateOld(pass) {
  const old = readOld(); if (!old) return 0;
  try {
    const k = await deriveV2(pass, old.kdf.salt, old.kdf.iter);
    if (!(await checkOk(k, old.check))) return -1;
    const s = await unseal(k, old.blob, "blob"); let n = 0;
    for (const [id, v] of Object.entries(s.docs || {})) if (v && typeof v.t === "number" && (!state.docs[id] || state.docs[id].t < v.t)) { state.docs[id] = v; n++; }
    if (s.ui && s.ui.plan && !state.ui.plan) state.ui.plan = s.ui.plan;
    ls.del(OLDKEY);
    return n;
  } catch { return -1; }
}

// ---------- docs ----------
const get = id => state && state.docs[id] ? state.docs[id].data : undefined;
function put(id, data) {
  if (!state) return;
  state.docs[id] = { data, t: Date.now() };
  saveState();
  queuePush(id);
}

// ---------- account and sync (Supabase REST, no SDK) ----------
const cfg = window.TRACKER_CONFIG || {};
const SB = String(cfg.SUPABASE_URL || "").trim().replace(/\/+$/, "");
const AK = String(cfg.SUPABASE_ANON_KEY || "").trim();
const syncOn = () => !!AK && /^https:\/\/[a-z0-9-]+\.supabase\.co$/i.test(SB);
const sess = () => state && state.session;
const badLogin = e => /invalid login|invalid_credentials|invalid_grant/i.test(e.message);
const notConfirmed = e => /not confirmed/i.test(e.message);

function jwt(t) {
  try { const p = t.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"); return JSON.parse(td.decode(unb64(p + "=".repeat((4 - p.length % 4) % 4)))); } catch { return {}; }
}
async function api(path, opt = {}, auth = true) {
  const h = { apikey: AK, "Content-Type": "application/json", ...(opt.headers || {}) };
  if (auth) { const tok = await accessToken(); if (!tok) throw err("not signed in"); h.Authorization = "Bearer " + tok; }
  const r = await fetch(SB + path, { method: opt.method || "GET", headers: h, body: opt.body === undefined ? undefined : JSON.stringify(opt.body), cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" });
  const txt = await r.text(); let j = null; try { j = txt ? JSON.parse(txt) : null; } catch {}
  if (!r.ok) throw err((j && (j.error_description || j.msg || j.message || j.error)) || "HTTP " + r.status);
  return j;
}
const login = (email, secret) => api("/auth/v1/token?grant_type=password", { method: "POST", body: { email, password: secret } }, false);
function setSession(j) {
  const p = jwt(j.access_token || "");
  if (!j.access_token || !j.refresh_token || !p.sub) throw err("bad sign-in response");
  state.session = { access_token: j.access_token, refresh_token: j.refresh_token, expires_at: Date.now() + (+j.expires_in || 3600) * 1000, uid: p.sub };
  state.pending = false;
  saveState();
}
let refreshing = null;
async function accessToken() {
  if (!state) return null;
  const s = sess();
  if (s && Date.now() < s.expires_at - 60000) return s.access_token;
  if (!refreshing) refreshing = (async () => {
    if (s) { try { setSession(await api("/auth/v1/token?grant_type=refresh_token", { method: "POST", body: { refresh_token: s.refresh_token } }, false)); return; } catch {} }
    if (!state) return;
    state.session = null;
    if (state.needsSignup) {
      // the login was made while sync was off: register it with the sync server now
      try {
        const j = await api("/auth/v1/signup?redirect_to=" + encodeURIComponent(location.origin + location.pathname), { method: "POST", body: { email: vault.email, password: state.auth } }, false);
        state.needsSignup = false;
        if (j && j.access_token) { setSession(j); return; }
        state.pending = true; saveState();
        throw err("Account created. Open the confirmation link we emailed you, then tap Sync now.", "user");
      } catch (e) {
        if (e.user) throw e;
        if (/already|registered|exists/i.test(e.message)) state.needsSignup = false; else throw e;
      }
    }
    try { setSession(await login(vault.email, state.auth)); }
    catch (e) {
      saveState();
      if (badLogin(e)) throw err("passphrase changed", "relogin");
      if (notConfirmed(e)) throw err("Confirm your email first: open the link we sent you, then tap Sync now.", "user");
      throw e;
    }
  })().finally(() => { refreshing = null; });
  await refreshing;
  return sess() ? sess().access_token : null;
}

async function createAccount(email, pass) {
  const k = await deriveAll(email, pass);
  let j = null;
  if (syncOn()) {
    try { j = await api("/auth/v1/signup?redirect_to=" + encodeURIComponent(location.origin + location.pathname), { method: "POST", body: { email, password: k.auth } }, false); }
    catch (e) {
      if (/already|registered|exists/i.test(e.message)) throw err("This email already has an account. Tap “Already have an account? Sign in”.", "user");
      throw e;
    }
  }
  await newVault(email, k);
  if (j && j.access_token) setSession(j);
  else if (syncOn()) state.pending = true;
  else state.needsSignup = true;
}
async function signIn(email, pass) {
  const k = await deriveAll(email, pass);
  let j;
  try { j = await login(email, k.auth); }
  catch (e) {
    if (badLogin(e)) throw err("Wrong email or passphrase. New here? Tap “New here? Create an account”.", "badlogin");
    if (notConfirmed(e)) throw err("Confirm your email first: open the link we sent you, then sign in.", "user");
    throw e;
  }
  await newVault(email, k);
  setSession(j);
}

async function row(id, v) {
  const h = await hid(keys, id);
  return { user_id: sess().uid, doc_id: h, data: await seal(keys, { id, data: v.data, t: v.t }, h), updated_at: new Date(v.t).toISOString() };
}
const upsert = rows => api("/rest/v1/tracker_docs?on_conflict=user_id,doc_id", { method: "POST", headers: { Prefer: "resolution=merge-duplicates,return=minimal" }, body: rows });
const canSync = () => syncOn() && !!state && !!state.auth;

const dirty = new Set(); let pushT = null;
function queuePush(id) { if (!canSync() || state.pending) return; dirty.add(id); clearTimeout(pushT); pushT = setTimeout(pushDirty, 800); }
async function pushDirty() {
  if (!keys || !canSync() || !dirty.size) return;
  const ids = [...dirty]; dirty.clear();
  try {
    await accessToken();
    const rows = []; for (const id of ids) if (state.docs[id]) rows.push(await row(id, state.docs[id]));
    if (rows.length) await upsert(rows);
  } catch (e) { ids.forEach(i => dirty.add(i)); status("Saved on this device. Sync failed: " + (e.relogin ? "the passphrase was changed on another device" : e.message)); }
}

let syncing = false;
async function syncAll(depth = 0) {
  if (!keys || !canSync() || syncing) return;
  syncing = true;
  let again = false;
  try {
    const rows = await api("/rest/v1/tracker_docs?select=doc_id,data", {}) || [];
    let meta = rows.find(r => r.doc_id === "vault");
    if (meta && !(meta.data && boxOk(meta.data.check) && await checkOk(keys, meta.data.check))) {
      // the account's data is locked with another passphrase. If our sign-in secret still works,
      // that data is left over from an interrupted change and gets replaced; if not, ask for the new one.
      try { setSession(await login(vault.email, state.auth)); }
      catch (e) { throw badLogin(e) ? err("passphrase changed", "relogin") : e; }
      meta = null;
    }
    const remoteT = {}, junk = [];
    for (const r of rows) {
      if (r.doc_id === "vault") continue;
      try {
        if (!/^[0-9a-f]{64}$/.test(r.doc_id) || !boxOk(r.data)) throw 0;
        const d = await unseal(keys, r.data, r.doc_id);
        if (typeof d.id !== "string" || (await hid(keys, d.id)) !== r.doc_id) throw 0;
        remoteT[d.id] = d.t;
        const cur = state.docs[d.id];
        if (!cur || cur.t < d.t) state.docs[d.id] = { data: d.data, t: d.t };
      } catch { junk.push(r.doc_id); }
    }
    await saveState();
    const up = [];
    if (!meta) up.push({ user_id: sess().uid, doc_id: "vault", data: { v: 3, check: vault.check }, updated_at: new Date().toISOString() });
    for (const [id, v] of Object.entries(state.docs)) if (!(id in remoteT) || remoteT[id] < v.t) up.push(await row(id, v));
    if (up.length) await upsert(up);
    const hex = junk.filter(x => /^[0-9a-f]{64}$/.test(x));
    if (hex.length) await api("/rest/v1/tracker_docs?doc_id=in.(" + hex.join(",") + ")", { method: "DELETE", headers: { Prefer: "return=minimal" } });
    dirty.clear();
  } catch (e) {
    if (e.relogin && depth < 2) again = true;
    else status(e.user ? e.message : "Sync failed: " + e.message);
  } finally { syncing = false; }
  if (again && await relogin()) return syncAll(depth + 1);
}
let reloginOpen = false;
async function relogin() {
  if (reloginOpen || !state) return false;
  reloginOpen = true;
  try {
    let note = "Your passphrase was changed on another device. Enter the new passphrase to keep syncing.";
    for (;;) {
      const p = await askPass(note);
      if (p === null || !state) { status("Sync is paused until you enter the new passphrase."); return false; }
      const k = await deriveAll(vault.email, p);
      try {
        const j = await login(vault.email, k.auth);
        await rekey(k); setSession(j);
        status("Passphrase updated on this device.");
        return true;
      } catch (e) {
        if (badLogin(e)) { note = "That is not the current passphrase. Try again, or cancel."; continue; }
        status("Sync failed: " + e.message); return false;
      }
    }
  } finally { reloginOpen = false; }
}

// ---------- in-app passphrase prompt ----------
let askResolve = null;
function askPass(text) {
  if (askResolve) askResolve(null);
  $("askMsg").textContent = text; $("askInput").value = ""; $("ask").hidden = false; $("askInput").focus();
  return new Promise(res => { askResolve = res; });
}
function closeAsk(v) { const r = askResolve; askResolve = null; $("ask").hidden = true; $("askInput").value = ""; if (r) r(v); }
$("askForm").addEventListener("submit", e => { e.preventDefault(); closeAsk($("askInput").value); });
$("askCancel").addEventListener("click", () => closeAsk(null));

// ---------- plans ----------
let plans = [], plan = null;
const isObj = o => o && typeof o === "object" && !Array.isArray(o);
const MAX_PLAN = 512 * 1024;

function validate(p) {
  if (!isObj(p)) return ["The file is not a plan."];
  const errs = [];
  if (typeof p.id !== "string" || !/^[a-z0-9-]{2,40}$/.test(p.id)) errs.push('"id" must be 2 to 40 lowercase letters, digits or hyphens.');
  if (typeof p.title !== "string" || !p.title.trim() || p.title.length > 120) errs.push('"title" is missing or longer than 120 characters.');
  if (typeof p.start !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(p.start) || isNaN(parseDay(p.start))) errs.push('"start" must be a date like 2027-01-04.');
  if (!Array.isArray(p.weeks) || !p.weeks.length || p.weeks.length > 260 || !p.weeks.every(isObj)) errs.push('"weeks" must be a list of 1 to 260 weeks.');
  if (!isObj(p.days) || !Object.values(p.days).every(l => Array.isArray(l) && l.length <= 40 && l.every(isObj))) errs.push('"days" must map day names to lists of blocks.');
  if (p.fields !== undefined && !(isObj(p.fields) && Object.values(p.fields).every(v => typeof v === "string"))) errs.push('"fields" must map keys to labels.');
  if (p.phases !== undefined && !(Array.isArray(p.phases) && p.phases.every(v => typeof v === "string"))) errs.push('"phases" must be a list of names.');
  for (const k of ["tests", "results", "milestones"]) if (p[k] !== undefined && !(Array.isArray(p[k]) && p[k].length <= 500 && p[k].every(isObj))) errs.push(`"${k}" must be a list.`);
  return errs;
}

function refreshPlans() {
  const prev = plan && plan.id;
  const all = {};
  for (const [id, v] of Object.entries(state.docs)) if (id.startsWith("plan:") && v.data && !validate(v.data).length) all[id.slice(5)] = v.data;
  plans = Object.values(all).sort((a, b) => a.title.localeCompare(b.title));
  plan = plans.find(p => p.id === state.ui.plan) || plans[0] || null;
  const sel = $("planSel");
  sel.hidden = plans.length < 2;
  sel.innerHTML = plans.map(p => `<option value="${esc(p.id)}"${plan && p.id === plan.id ? " selected" : ""}>${esc(p.title)}</option>`).join("");
  if ((plan && plan.id) !== prev) resetDay();
}

// ---------- plan maths ----------
const pk = s => plan.id + ":" + s;
const nWeeks = () => plan.weeks.length;
const start = () => parseDay(plan.start);
const weekOf = d => Math.min(nWeeks(), Math.max(1, Math.floor((d - start()) / 864e5 / 7) + 1));
const wdoc = w => get(pk("w" + w)) || {};
const fieldKeys = () => Object.keys(plan.fields || {});

function blocksFor(w, dow) {
  const days = plan.days || {}, wk = plan.weeks[w - 1] || {};
  const list = days[DK[dow]] || (dow < 5 ? days.weekday : days.weekend) || days.all || [];
  return list.map(b => {
    let text = b.field ? (wk[b.field] ?? "") : (b.text ?? "");
    text = String(text).replace(/\{(\w+)\}/g, (_, k) => wk[k] ?? "");
    if (b.after && text) text += b.after;
    return { time: b.time || "", title: b.title || "", text, min: +b.min || 0 };
  });
}
function minsOf(w) {
  const d = wdoc(w).days || {}; let m = 0;
  for (const k in d) { const bl = blocksFor(w, dowOf(parseDay(k))); (d[k] || []).forEach((v, i) => { if (v && bl[i]) m += bl[i].min; }); }
  return m;
}
function streak() {
  const has = dt => (wdoc(weekOf(dt)).days || {})[keyOf(dt)]?.some(Boolean);
  let n = 0, d = new Date(today);
  if (!has(d)) d = addDays(d, -1);
  while (d >= start() && has(d)) { n++; d = addDays(d, -1); }
  return n;
}
const weekTitle = (wk, i) => wk.title || wk[fieldKeys()[0]] || "Week " + (i + 1);

// ---------- view state ----------
let selDay = today, openWeek = 0;
function resetDay() {
  today = todayNow();
  if (!plan) return;
  const s = start(), end = addDays(s, nWeeks() * 7 - 1);
  selDay = today < s ? s : (today > end ? end : today);
  openWeek = weekOf(selDay);
}

// ---------- render ----------
function header() {
  if (!plan) {
    $("wkline").textContent = "No plan yet"; $("title").textContent = "Add a plan";
    ["sToday", "sStreak"].forEach(i => $(i).textContent = "0"); $("sWeek").textContent = "0.0"; $("wkbar").style.width = "0";
    return;
  }
  const w = weekOf(selDay), wk = plan.weeks[w - 1], phase = (plan.phases || [])[wk.phase];
  const before = today < start();
  $("wkline").textContent = (before ? "Starts " + fmt(start()) + " · " : "") + "Week " + w + " of " + nWeeks() + (phase ? " · " + phase : "");
  $("title").textContent = keyOf(selDay) === keyOf(today) ? "Today" : (keyOf(selDay) === keyOf(addDays(today, 1)) ? "Tomorrow" : DN[dowOf(selDay)] + " " + fmt(selDay));
  const bl = blocksFor(w, dowOf(selDay)), ticks = (wdoc(w).days || {})[keyOf(selDay)] || [];
  $("sToday").textContent = ticks.reduce((a, v, i) => a + (v && bl[i] ? bl[i].min : 0), 0);
  const h = minsOf(w) / 60, target = +wk.hours || 0;
  $("sWeek").textContent = h.toFixed(1);
  $("sWeekL").textContent = target ? "h of " + target + " this week" : "h this week";
  $("wkbar").style.width = target ? Math.min(100, h / target * 100) + "%" : "0";
  $("sStreak").textContent = streak();
}

function renderToday() {
  if (!plan) { $("days").innerHTML = ""; $("blocks").innerHTML = '<p class="note">No plan yet. Open <b>Plans</b> to add one.</p>'; $("wknote").hidden = true; header(); return; }
  const w = weekOf(selDay), mon = addDays(start(), (w - 1) * 7), wd = wdoc(w).days || {};
  $("days").innerHTML = DN.map((n, i) => { const d = addDays(mon, i);
    return `<button type="button" data-d="${keyOf(d)}" class="${(wd[keyOf(d)] || []).some(Boolean) ? "has" : ""}" aria-current="${keyOf(d) === keyOf(selDay)}">${n}<br>${pad(d.getDate())}</button>`; }).join("");
  const bl = blocksFor(w, dowOf(selDay)), ticks = wd[keyOf(selDay)] || [];
  $("blocks").innerHTML = bl.length ? bl.map((b, i) => `<div class="blk"><button type="button" class="tick" data-b="${i}" aria-pressed="${!!ticks[i]}" aria-label="Done: ${esc(b.title)}">${ticks[i] ? "✓" : ""}</button><div><div class="t">${esc(b.time)}${b.min ? " · " + b.min + " min" : ""}</div><div class="w">${esc(b.title)}</div><div>${esc(b.text)}</div></div></div>`).join("")
    : '<p class="note">Nothing planned for this day.</p>';
  const note = plan.weeks[w - 1].note;
  $("wknote").hidden = !note; $("wknote").innerHTML = note ? "<b>This week:</b> " + esc(note) : "";
  header();
}

function renderPlan() {
  if (!plan) { $("plan").innerHTML = ""; return; }
  const nowW = weekOf(today < start() ? start() : today), fk = fieldKeys();
  let out = "", ph;
  plan.weeks.forEach((wk, i) => {
    const w = i + 1, d = wdoc(w), mon = addDays(start(), i * 7);
    if (plan.phases && wk.phase !== ph) { ph = wk.phase; if (plan.phases[ph]) out += `<div class="phase">${esc(plan.phases[ph])}</div>`; }
    out += `<button type="button" class="wkrow ${w === nowW ? "now" : ""} ${d.done ? "done" : ""}" data-w="${w}" aria-expanded="${openWeek === w}"><span class="n">${d.done ? "✓" : w}</span><span><span>${esc(weekTitle(wk, i))}</span><br><span class="s">${fmt(mon)} – ${fmt(addDays(mon, 6))}</span></span><span class="h">${(minsOf(w) / 60).toFixed(1)}${wk.hours ? "/" + esc(wk.hours) : ""} h</span></button>`;
    if (openWeek === w) {
      const rows = fk.filter(k => wk[k]).map(k => `<dt>${esc(plan.fields[k])}</dt><dd>${esc(wk[k])}</dd>`).join("");
      out += `<div class="detail"><dl>${rows}${wk.note ? `<dt>Note</dt><dd>${esc(wk.note)}</dd>` : ""}</dl>
        <div class="row"><button type="button" class="btn ${d.done ? "on" : ""}" data-done="${w}">${d.done ? "Week done ✓" : "Mark week done"}</button><button type="button" class="btn" data-go="${w}">Open this week</button></div>
        <textarea data-notes="${w}" placeholder="Your notes for week ${w}"></textarea></div>`;
    }
  });
  $("plan").innerHTML = out;
  const ta = document.querySelector("textarea[data-notes]"); if (ta) ta.value = wdoc(openWeek).notes || "";
}

function renderTests() {
  if (!plan) { $("tests").innerHTML = ""; return; }
  $("testsNote").hidden = !plan.testsNote; $("testsNote").textContent = plan.testsNote || "";
  const res = (plan.results || []).map(r => `<div class="test"><h3>${esc(r.name)}</h3><div class="res">${esc(r.text)}</div></div>`).join("");
  const rows = (plan.tests || []).map(t => {
    const v = get(pk("t:" + t.id)) || {}, wk = t.week ? ` <small>· week ${esc(t.week)}</small>` : "";
    if (t.kind === "points") {
      const p = v.p ?? "", o = v.o ?? "";
      return `<div class="test"><h3>${esc(t.name)}${wk}</h3><div class="grid4"><label>Points<input inputmode="decimal" data-t="${esc(t.id)}" data-k="p" value="${esc(p)}"></label><label>Out of<input inputmode="decimal" data-t="${esc(t.id)}" data-k="o" value="${esc(o)}"></label></div>
        <div class="res">${p !== "" && o !== "" && +o > 0 ? `<b>${Math.round(p / o * 100)} %</b>` : "No score yet"}</div></div>`;
    }
    const parts = Array.isArray(t.parts) ? t.parts : ["Score"], vals = parts.map((_, i) => v["p" + i] ?? "");
    const filled = vals.filter(x => x !== "").length, tot = vals.reduce((a, x) => a + (x === "" ? 0 : +x), 0);
    const pass = typeof t.pass === "number" ? t.pass : null, max = t.max ? " / " + t.max : "";
    return `<div class="test"><h3>${esc(t.name)}${wk}</h3><div class="grid4">${parts.map((l, i) => `<label>${esc(l)}<input inputmode="decimal" data-t="${esc(t.id)}" data-k="p${i}" value="${esc(vals[i])}"></label>`).join("")}</div>
      <div class="res">${filled ? `Total <b class="${pass === null ? "" : tot >= pass ? "pass" : "fail"}">${+tot.toFixed(2)}</b>${esc(max)}${filled < parts.length ? " · incomplete" : pass === null ? "" : tot >= pass ? " · passed" : " · not yet"}` : "No score yet"}</div></div>`;
  }).join("");
  $("tests").innerHTML = res + rows || '<p class="note">This plan has no tests.</p>';
}

function renderGoals() {
  if (!plan) { $("goals").innerHTML = ""; return; }
  const g = get(pk("goals")) || {};
  $("goals").innerHTML = (plan.milestones || []).map((m, i) => `<div class="ms"><button type="button" class="tick" data-g="${i}" aria-pressed="${!!g[i]}" aria-label="Done: ${esc(m.text)}">${g[i] ? "✓" : ""}</button><div>${Number.isInteger(m.week) ? `<div class="t">Week ${m.week} · from ${fmt(addDays(start(), (m.week - 1) * 7))}</div>` : ""}<div>${esc(m.text)}</div></div></div>`).join("") || '<p class="note">This plan has no milestones.</p>';
}

function renderPlans() {
  if (!state) return;
  $("planList").innerHTML = plans.map(p => `<div class="pl"><div><div class="w">${esc(p.title)}</div><div class="t">${p.weeks.length} weeks from ${fmt(parseDay(p.start))}/${parseDay(p.start).getFullYear()}</div></div><button type="button" class="btn danger" data-del="${esc(p.id)}">Remove</button></div>`).join("") || '<p class="hint">No plans yet.</p>';
  const s = $("sync");
  if (!syncOn()) s.innerHTML = '<p class="hint">Sync is off. Everything stays on this device. To use the same plans on your phone and laptop, add your Supabase keys to config.js (see README).</p>';
  else if (state.pending && !sess()) s.innerHTML = `<p class="hint">Account created for <b>${esc(vault.email)}</b>. Open the confirmation link we emailed you, then tap Sync now.</p><div class="row"><button type="button" class="btn primary" id="syncNow">Sync now</button></div>`;
  else s.innerHTML = `<p class="hint">Account: <b>${esc(vault.email)}</b>. Sign in with the same email and passphrase on your phone or laptop and your plans and ticks follow you. Everything is encrypted with your passphrase before it leaves this device.</p><div class="row"><button type="button" class="btn" id="syncNow">Sync now</button></div>`;
}

function tabsVisible() {
  document.querySelector('.tab[data-v="tests"]').hidden = !plan || !((plan.tests || []).length || (plan.results || []).length);
  document.querySelector('.tab[data-v="goals"]').hidden = !plan || !(plan.milestones || []).length;
}
function renderAll() { if (!state) return; tabsVisible(); renderToday(); renderPlan(); renderTests(); renderGoals(); renderPlans(); }

// ---------- events ----------
$("tabs").addEventListener("click", e => {
  const b = e.target.closest(".tab"); if (!b) return;
  document.querySelectorAll(".tab").forEach(t => t.setAttribute("aria-current", t === b ? "page" : "false"));
  ["today", "plan", "tests", "goals", "plans"].forEach(v => $("v-" + v).hidden = v !== b.dataset.v);
  window.scrollTo(0, 0);
});
const showTab = v => document.querySelector(`.tab[data-v="${v}"]`).click();

$("planSel").addEventListener("change", e => { state.ui.plan = e.target.value; saveState(); refreshPlans(); resetDay(); renderAll(); });
$("days").addEventListener("click", e => { const b = e.target.closest("button"); if (!b) return; selDay = parseDay(b.dataset.d); renderToday(); });
$("blocks").addEventListener("click", e => {
  const b = e.target.closest(".tick"); if (!b) return;
  const w = weekOf(selDay), d = clone(wdoc(w)); d.days = d.days || {};
  const arr = Array.from({ length: blocksFor(w, dowOf(selDay)).length }, (_, i) => !!(d.days[keyOf(selDay)] || [])[i]);
  arr[+b.dataset.b] = !arr[+b.dataset.b];
  d.days[keyOf(selDay)] = arr; put(pk("w" + w), d); renderToday(); renderPlan();
});
$("plan").addEventListener("click", e => {
  const dn = e.target.closest("[data-done]"), go = e.target.closest("[data-go]"), r = e.target.closest(".wkrow");
  if (dn) { const w = +dn.dataset.done, d = clone(wdoc(w)); d.done = !d.done; put(pk("w" + w), d); renderPlan(); return; }
  if (go) { selDay = addDays(start(), (+go.dataset.go - 1) * 7); showTab("today"); renderToday(); return; }
  if (r) { const w = +r.dataset.w; openWeek = openWeek === w ? 0 : w; renderPlan(); }
});
$("plan").addEventListener("change", e => { const t = e.target.closest("textarea[data-notes]"); if (!t) return; const w = +t.dataset.notes, d = clone(wdoc(w)); d.notes = t.value.slice(0, 5000); put(pk("w" + w), d); });
$("tests").addEventListener("change", e => {
  const i = e.target.closest("input[data-t]"); if (!i) return;
  const id = pk("t:" + i.dataset.t), d = clone(get(id)), v = i.value.trim().replace(",", ".");
  if (v === "") delete d[i.dataset.k]; else if (isNaN(+v)) { i.value = d[i.dataset.k] ?? ""; return; } else d[i.dataset.k] = +v;
  put(id, d); renderTests();
});
$("goals").addEventListener("click", e => { const b = e.target.closest(".tick"); if (!b) return; const g = clone(get(pk("goals"))); g[b.dataset.g] = !g[b.dataset.g]; put(pk("goals"), g); renderGoals(); });

// plans tab
let pendingDel = null;
$("planList").addEventListener("click", e => {
  const b = e.target.closest("[data-del]"); if (!b) return;
  if (pendingDel !== b.dataset.del) { pendingDel = b.dataset.del; b.textContent = "Tap again to remove"; return; }
  put("plan:" + pendingDel, null); pendingDel = null; refreshPlans(); resetDay(); renderAll();
});
function addPlanFromText(txt) {
  if (txt.length > MAX_PLAN) { msg("planMsg", "That file is too large for a plan.", "err"); return; }
  let p; try { p = JSON.parse(txt); } catch { msg("planMsg", "That is not valid JSON. Copy the whole block from Claude, from { to }.", "err"); return; }
  const errs = validate(p);
  if (errs.length) { msg("planMsg", errs.join(" "), "err"); return; }
  const existed = plans.some(x => x.id === p.id);
  put("plan:" + p.id, p); state.ui.plan = p.id; saveState(); refreshPlans(); resetDay(); renderAll();
  msg("planMsg", (existed ? "Updated " : "Added ") + "“" + p.title + "”. Your progress for this plan is kept.", "ok");
  $("planJson").value = "";
}
$("addPlan").addEventListener("click", () => addPlanFromText($("planJson").value));
$("planFile").addEventListener("change", async e => { const f = e.target.files[0]; e.target.value = ""; if (!f) return; if (f.size > MAX_PLAN) { msg("planMsg", "That file is too large for a plan.", "err"); return; } addPlanFromText(await f.text()); });
$("copyPrompt").addEventListener("click", async () => {
  try { await navigator.clipboard.writeText(PROMPT); msg("planMsg", "Copied. Paste it into Claude and describe the timetable you want.", "ok"); }
  catch { $("planJson").value = PROMPT; msg("planMsg", "Copy failed, so the prompt is in the box above: select and copy it."); }
});

// backup (encrypted)
$("exportBtn").addEventListener("click", async () => {
  const blob = await seal(keys, { docs: state.docs }, "blob");
  const file = new Blob([JSON.stringify({ app: "plan-tracker", v: 3, email: vault.email, iter: vault.iter, check: vault.check, blob })], { type: "application/json" });
  const a = document.createElement("a"); a.href = URL.createObjectURL(file); a.download = "plan-tracker-backup-" + keyOf(today) + ".json"; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  msg("backupMsg", "Backup downloaded. It is encrypted with your current passphrase.", "ok");
});
$("importFile").addEventListener("change", async e => {
  const f = e.target.files[0]; e.target.value = ""; if (!f) return;
  try {
    if (f.size > 20 * 1024 * 1024) throw 0;
    const b = JSON.parse(await f.text());
    if (b.app !== "plan-tracker" || b.v !== 3 || !emailOk(String(b.email)) || !iterOk(b.iter) || !boxOk(b.check) || !boxOk(b.blob)) throw 0;
    let k = keys;
    if (!(await checkOk(k, b.check))) {
      const pass = await askPass(`This backup was made with a different passphrase (account ${b.email}). Enter that passphrase.`);
      if (pass === null) return;
      k = await deriveAll(b.email, pass, b.iter);
      if (!(await checkOk(k, b.check))) { msg("backupMsg", "That passphrase does not open this backup.", "err"); return; }
    }
    const data = await unseal(k, b.blob, "blob");
    let n = 0;
    for (const [id, v] of Object.entries(data.docs || {})) if (v && typeof v.t === "number" && (!state.docs[id] || state.docs[id].t < v.t)) { state.docs[id] = v; queuePush(id); n++; }
    await saveState(); refreshPlans(); renderAll();
    msg("backupMsg", "Restored " + n + " item(s). Newer data on this device was kept.", "ok");
  } catch { msg("backupMsg", "That file is not a Plan Tracker backup, or it is damaged.", "err"); }
});

// sync button
$("sync").addEventListener("click", async e => {
  if (e.target.id !== "syncNow") return;
  status("Syncing…");
  await syncAll(); refreshPlans(); renderAll();
  if ($("status").textContent === "Syncing…") status("Synced.");
});

// security tab
$("cpForm").addEventListener("submit", async e => {
  e.preventDefault();
  const old = $("cpOld").value, nw = $("cpNew").value, nw2 = $("cpNew2").value;
  if (nw.length < MIN_PASS) { msg("cpMsg", `Use at least ${MIN_PASS} characters. A few unrelated words work well.`, "err"); return; }
  if (nw !== nw2) { msg("cpMsg", "The new passphrases do not match.", "err"); return; }
  msg("cpMsg", "Working…");
  try {
    const k = await deriveAll(vault.email, old, vault.iter);
    if (!(await checkOk(k, vault.check))) { msg("cpMsg", "The current passphrase is wrong.", "err"); return; }
    const k2 = await deriveAll(vault.email, nw);
    const synced = canSync() && !state.pending;
    if (synced) await api("/auth/v1/user", { method: "PUT", body: { password: k2.auth } });
    await rekey(k2);
    if (synced) {
      try { await api("/rest/v1/tracker_docs?user_id=eq." + encodeURIComponent(sess().uid), { method: "DELETE", headers: { Prefer: "return=minimal" } }); } catch {}
      try { await api("/auth/v1/logout?scope=others", { method: "POST" }); } catch {}
      await syncAll();
    }
    ["cpOld", "cpNew", "cpNew2"].forEach(i => $(i).value = "");
    msg("cpMsg", "Passphrase changed." + (synced ? " Your other devices will ask for the new one at their next sync." : ""), "ok");
  } catch (err2) { msg("cpMsg", "Could not change it: " + err2.message, "err"); }
});

let rmArm = 0;
async function removeDevice(btn) {
  const unsynced = !!state && !canSync();
  if (Date.now() - rmArm > 5000) {
    rmArm = Date.now();
    btn.textContent = unsynced ? "Not synced: tap again to delete the only copy" : "Tap again to remove from this device";
    return;
  }
  btn.disabled = true;
  if (state && canSync()) { try { await pushDirty(); await syncAll(); await api("/auth/v1/logout?scope=local", { method: "POST" }); } catch {} }
  [VKEY, OLDKEY, "tracker.docs.v1", "tracker.plan"].forEach(k => ls.del(k));
  keys = null; state = null; vault = null;
  location.replace(location.pathname);
}
$("wipeBtn").addEventListener("click", e => removeDevice(e.target));
$("lockWipe").addEventListener("click", e => removeDevice(e.target));

// ---------- prompt for Claude ----------
const PROMPT = `Make my timetable as a Plan Tracker JSON file. Reply with only the JSON in one code block.

Format:
{
  "id": "short-id-with-hyphens",
  "title": "Plan title",
  "subtitle": "optional one line",
  "start": "YYYY-MM-DD (a Monday; week 1 starts here, each week is 7 days)",
  "phases": ["optional phase names, week.phase is the index"],
  "fields": { "main": "Main task", "practice": "Practice" },
  "days": {
    "weekday": [ { "time": "0:00–0:45", "title": "Main task", "field": "main", "min": 45 },
                 { "time": "0:45–1:00", "title": "Revision", "text": "Fixed text, may use {main}", "min": 15 } ],
    "sat": [ … ], "sun": [ … ]
  },
  "weeks": [ { "phase": 0, "main": "What to do this week", "practice": "…", "hours": 6, "note": "optional" } ],
  "testsNote": "optional line shown above the tests",
  "results": [ { "name": "Earlier result", "text": "Score summary" } ],
  "tests": [ { "id": "t1", "name": "Mock test 1", "week": 5, "parts": ["Part A", "Part B"], "max": 50, "pass": 30 },
             { "id": "r1", "name": "Quiz 1", "week": 2, "kind": "points" } ],
  "milestones": [ { "week": 4, "text": "What should be done by then" } ]
}

Rules: "days" keys can be mon, tue, wed, thu, fri, sat, sun, weekday (Mon–Fri), weekend or all. Each block shows either the week's value for "field" or a fixed "text"; "min" is the minutes it counts when ticked. Every key used as "field" must be in "fields". "hours" is the weekly target. tests, results, milestones, phases and notes are optional.

My timetable: `;

// ---------- lock screen and auto-lock ----------
let fails = 0, waitUntil = 0, mode = syncOn() ? "signin" : "create";
const IDLE_MS = 10 * 60e3, AWAY_MS = 2 * 60e3;
let lastAct = Date.now(), hiddenAt = 0;

function showLock(text) {
  vault = readVault();
  const has = !!vault, create = !has && mode === "create";
  $("who").hidden = !has; $("who").textContent = has ? vault.email : "";
  $("emailWrap").hidden = has;
  $("userHidden").disabled = !has; $("userHidden").value = has ? vault.email : "";
  $("lockMsg").textContent = text || (has ? "Enter your passphrase to unlock."
    : create ? `Create your account. Use the same email and passphrase on your phone and laptop. The passphrase needs at least ${MIN_PASS} characters and nobody, including you, can recover it if you forget it.`
    : syncOn() ? "Sign in with your email and passphrase. Your plans and progress come with you to every device."
    : "Signing in on another device works once sync is connected (see README). Until then, your account stays on the device where you created it.");
  $("passL").textContent = create ? "New passphrase" : "Passphrase";
  $("pass").autocomplete = create ? "new-password" : "current-password";
  $("pass2Wrap").hidden = !create;
  $("lockGo").textContent = has ? "Unlock" : create ? "Create account" : "Sign in";
  $("modeWrap").hidden = has;
  $("modeBtn").textContent = create ? "Already have an account? Sign in" : "New here? Create an account";
  $("wipeWrap").hidden = !has;
  $("lockWipe").textContent = "Remove from this device"; $("lockWipe").disabled = false;
  $("pass").value = ""; $("pass2").value = ""; msg("lockErr", "");
  $("lockForm").hidden = false; $("lock").hidden = false; $("app").hidden = true;
  (has || $("email").value ? $("pass") : $("email")).focus();
}
$("modeBtn").addEventListener("click", () => { mode = mode === "create" ? "signin" : "create"; showLock(); });

function lock(text) {
  clearTimeout(pushT); dirty.clear(); closeAsk(null);
  keys = null; state = null; plan = null; plans = [];
  ["days", "blocks", "plan", "tests", "goals", "planList", "sync", "planSel"].forEach(i => $(i).innerHTML = "");
  ["planJson", "cpOld", "cpNew", "cpNew2"].forEach(i => $(i).value = "");
  ["planMsg", "backupMsg", "cpMsg", "wipeMsg"].forEach(i => msg(i, ""));
  status("");
  showLock(text);
}
$("lockNow").addEventListener("click", () => lock("Locked."));

async function openApp(note) {
  lastAct = Date.now();
  $("lock").hidden = true; $("lockForm").hidden = true; $("app").hidden = false;
  refreshPlans(); resetDay(); renderAll(); showTab(plan ? "today" : "plans");
  if (note) status(note);
  if (canSync() && !state.pending) { await syncAll(); refreshPlans(); renderAll(); }
}

$("lockForm").addEventListener("submit", async e => {
  e.preventDefault();
  const p = $("pass").value;
  if (Date.now() < waitUntil) { msg("lockErr", "Wait a few seconds and try again.", "err"); return; }
  const slow = () => { fails++; waitUntil = Date.now() + Math.min(30000, 1000 * 2 ** Math.min(fails, 5)); };
  $("lockGo").disabled = true;
  try {
    let note = "";
    if (vault) {
      msg("lockErr", "Opening…");
      if (!(await unlock(p))) { slow(); msg("lockErr", "Wrong passphrase.", "err"); return; }
    } else {
      const email = normEmail($("email").value);
      if (!emailOk(email)) { msg("lockErr", "Enter a valid email address.", "err"); return; }
      if (mode !== "create" && !syncOn()) { msg("lockErr", "Sign-in isn't available yet: sync isn't connected. Use the device where you created your account.", "err"); return; }
      if (mode === "create") {
        if (p.length < MIN_PASS) { msg("lockErr", `Use at least ${MIN_PASS} characters. A few unrelated words work well.`, "err"); return; }
        if (p !== $("pass2").value) { msg("lockErr", "The two passphrases do not match.", "err"); return; }
        msg("lockErr", "Creating your account…");
        await createAccount(email, p);
        if (state.pending) note = "Account created. Open the confirmation link we emailed you, then tap Plans → Sync now.";
      } else {
        msg("lockErr", "Signing in…");
        await signIn(email, p);
      }
      const n = await migrateOld(p);
      if (n > 0) note = (note ? note + " " : "") + `Brought across ${n} item(s) saved earlier on this device.`;
      await saveState();
    }
    fails = 0; $("pass").value = ""; $("pass2").value = "";
    await openApp(note);
  } catch (e2) {
    if (e2.badlogin) slow();
    if (!vault || !readVault()) { keys = null; state = null; vault = null; }
    msg("lockErr", e2.user || e2.badlogin ? e2.message : "Could not open: " + e2.message, "err");
  } finally { $("lockGo").disabled = false; }
});

["pointerdown", "keydown", "touchstart", "wheel"].forEach(ev => addEventListener(ev, () => { lastAct = Date.now(); }, { passive: true, capture: true }));
setInterval(() => { if (keys && Date.now() - lastAct > IDLE_MS) lock("Locked after 10 minutes without use."); }, 15000);
document.addEventListener("visibilitychange", async () => {
  if (document.visibilityState === "hidden") { hiddenAt = Date.now(); document.body.classList.add("veil"); pushDirty(); return; }
  document.body.classList.remove("veil");
  if (keys && hiddenAt && Date.now() - hiddenAt > AWAY_MS) { hiddenAt = 0; lock("Locked while you were away."); return; }
  hiddenAt = 0;
  if (keys) { lastAct = Date.now(); resetDay(); if (canSync()) await syncAll(); refreshPlans(); renderAll(); }
});
addEventListener("pageshow", e => { if (e.persisted && keys) lock("Locked."); });

// ---------- start ----------
(() => {
  const q = new URLSearchParams(location.search), h = new URLSearchParams(location.hash.slice(1));
  const errText = q.get("error_description") || h.get("error_description");
  const confirmed = h.get("type") === "signup" || q.has("code");
  if (location.search || location.hash) history.replaceState(null, "", location.pathname);
  showLock(errText ? "That link did not work: " + errText.slice(0, 200) + "."
    : confirmed ? (readVault() ? "Email confirmed. Unlock to start syncing." : "Email confirmed. Sign in with your email and passphrase.") : "");
})();
})();
