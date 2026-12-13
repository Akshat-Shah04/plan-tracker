/* Plan Tracker: turns any timetable (plan JSON) into a daily tracker.
   Everything is encrypted on the device with a key derived from your passphrase
   (PBKDF2-SHA-256, 600,000 rounds, then AES-256-GCM). The key lives only in memory
   while the app is unlocked. Optional Supabase sync stores only ciphertext under
   hashed ids. No third-party scripts are loaded. */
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
const b64url = buf => b64(buf).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const rand = n => crypto.getRandomValues(new Uint8Array(n));
const ITER = 600000, MAX_ITER = 5000000, MIN_PASS = 12, CHECK = "plan-tracker-vault";

async function deriveKeys(pass, saltB64, iter) {
  const base = await crypto.subtle.importKey("raw", te.encode(pass.normalize("NFKC")), "PBKDF2", false, ["deriveBits"]);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: unb64(saltB64), iterations: iter }, base, 512));
  const aes = await crypto.subtle.importKey("raw", bits.slice(0, 32), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  const mac = await crypto.subtle.importKey("raw", bits.slice(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  bits.fill(0);
  return { aes, mac };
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
function kdfOk(kdf) {
  try { return kdf && Number.isInteger(kdf.iter) && kdf.iter >= ITER && kdf.iter <= MAX_ITER && unb64(kdf.salt).length === 16; } catch { return false; }
}
const boxOk = b => b && typeof b.iv === "string" && typeof b.ct === "string";

// ---------- vault (encrypted local store) ----------
const VKEY = "tracker.vault.v2";
let keys = null;     // CryptoKeys, memory only, cleared on lock
let vault = null;    // { v, kdf:{salt,iter}, check, blob } as stored
let state = null;    // decrypted { docs, session, pkce, ui }, memory only

function readVault() {
  try { const v = JSON.parse(ls.get(VKEY)); return v && v.v === 2 && kdfOk(v.kdf) && boxOk(v.check) && boxOk(v.blob) ? v : null; } catch { return null; }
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
async function createVault(pass) {
  const kdf = { salt: b64(rand(16)), iter: ITER };
  const k = await deriveKeys(pass, kdf.salt, kdf.iter);
  vault = { v: 2, kdf, check: await seal(k, CHECK, "check"), blob: null };
  keys = k;
  state = { docs: {}, session: null, pkce: null, ui: {} };
  try { const old = JSON.parse(ls.get("tracker.docs.v1") || "null"); if (old && typeof old === "object") state.docs = old; } catch {}
  await saveState();
  ls.del("tracker.docs.v1"); ls.del("tracker.plan");
}
async function unlock(pass) {
  const k = await deriveKeys(pass, vault.kdf.salt, vault.kdf.iter);
  if (!(await checkOk(k, vault.check))) return false;
  const s = await unseal(k, vault.blob, "blob");
  keys = k;
  state = { docs: s.docs || {}, session: s.session || null, pkce: s.pkce || null, ui: s.ui || {} };
  return true;
}

// ---------- docs ----------
const get = id => state && state.docs[id] ? state.docs[id].data : undefined;
function put(id, data) {
  if (!state) return;
  state.docs[id] = { data, t: Date.now() };
  saveState();
  queuePush(id);
}

// ---------- sync (Supabase REST, no SDK) ----------
const cfg = window.TRACKER_CONFIG || {};
const SB = String(cfg.SUPABASE_URL || "").trim().replace(/\/+$/, "");
const AK = String(cfg.SUPABASE_ANON_KEY || "").trim();
const syncOn = () => !!AK && /^https:\/\/[a-z0-9-]+\.supabase\.co$/i.test(SB);
const sess = () => state && state.session;

function jwt(t) {
  try { const p = t.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"); return JSON.parse(td.decode(unb64(p + "=".repeat((4 - p.length % 4) % 4)))); } catch { return {}; }
}
async function api(path, opt = {}, auth = true) {
  const h = { apikey: AK, "Content-Type": "application/json", ...(opt.headers || {}) };
  if (auth) { const tok = await accessToken(); if (!tok) throw new Error("not signed in"); h.Authorization = "Bearer " + tok; }
  const r = await fetch(SB + path, { method: opt.method || "GET", headers: h, body: opt.body === undefined ? undefined : JSON.stringify(opt.body), cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" });
  const txt = await r.text(); let j = null; try { j = txt ? JSON.parse(txt) : null; } catch {}
  if (!r.ok) throw new Error((j && (j.error_description || j.msg || j.message || j.error)) || "HTTP " + r.status);
  return j;
}
function setSession(j) {
  const p = jwt(j.access_token || "");
  if (!j.access_token || !j.refresh_token || !p.sub) throw new Error("bad sign-in response");
  state.session = { access_token: j.access_token, refresh_token: j.refresh_token, expires_at: Date.now() + (+j.expires_in || 3600) * 1000, email: (j.user && j.user.email) || p.email || "", uid: p.sub };
  saveState();
}
let refreshing = null;
async function accessToken() {
  const s = sess(); if (!s) return null;
  if (Date.now() < s.expires_at - 60000) return s.access_token;
  if (!refreshing) refreshing = (async () => {
    try { const j = await api("/auth/v1/token?grant_type=refresh_token", { method: "POST", body: { refresh_token: s.refresh_token } }, false); if (state) setSession(j); }
    catch (e) { if (state) { state.session = null; saveState(); } status("Signed out of sync: " + e.message); }
    finally { refreshing = null; }
  })();
  await refreshing;
  return sess() ? sess().access_token : null;
}

async function sendLink(email) {
  const verifier = b64url(rand(48));
  const challenge = b64url(await crypto.subtle.digest("SHA-256", te.encode(verifier)));
  state.pkce = { verifier, t: Date.now() };
  await saveState();
  await api("/auth/v1/otp?redirect_to=" + encodeURIComponent(location.origin + location.pathname), { method: "POST", body: { email, create_user: true, code_challenge: challenge, code_challenge_method: "s256" } }, false);
}
async function finishSignIn(code) {
  if (!state.pkce || Date.now() - state.pkce.t > 3600e3) { status("This sign-in link was not requested in this browser, or it is older than an hour. Ask for a new link here."); return; }
  status("Signing in…");
  try {
    const j = await api("/auth/v1/token?grant_type=pkce", { method: "POST", body: { auth_code: code, code_verifier: state.pkce.verifier } }, false);
    state.pkce = null; setSession(j);
    await syncAll(); status("Signed in. Sync is on.");
  } catch (e) { state.pkce = null; saveState(); status("Sign-in failed: " + e.message); }
  refreshPlans(); renderAll();
}
async function signOut(everywhere) {
  const s = sess(); if (!s) return;
  try { await api("/auth/v1/logout" + (everywhere ? "?scope=global" : ""), { method: "POST" }); } catch {}
  if (state) { state.session = null; await saveState(); }
}

async function row(id, v) {
  const h = await hid(keys, id);
  return { user_id: sess().uid, doc_id: h, data: await seal(keys, { id, data: v.data, t: v.t }, h), updated_at: new Date(v.t).toISOString() };
}
const upsert = rows => api("/rest/v1/tracker_docs?on_conflict=user_id,doc_id", { method: "POST", headers: { Prefer: "resolution=merge-duplicates,return=minimal" }, body: rows });

const dirty = new Set(); let pushT = null;
function queuePush(id) { if (!syncOn() || !sess()) return; dirty.add(id); clearTimeout(pushT); pushT = setTimeout(pushDirty, 800); }
async function pushDirty() {
  if (!keys || !sess() || !dirty.size) return;
  const ids = [...dirty]; dirty.clear();
  try { const rows = []; for (const id of ids) if (state.docs[id]) rows.push(await row(id, state.docs[id])); if (rows.length) await upsert(rows); }
  catch (e) { ids.forEach(i => dirty.add(i)); status("Saved on this device. Sync failed: " + e.message); }
}

let syncing = false;
async function syncAll() {
  if (!syncOn() || !sess() || !keys || syncing) return;
  syncing = true;
  try {
    const rows = await api("/rest/v1/tracker_docs?select=doc_id,data", {}) || [];
    const meta = rows.find(r => r.doc_id === "vault");
    if (meta && (!meta.data || !kdfOk(meta.data.kdf) || !boxOk(meta.data.check))) throw new Error("synced data is damaged");
    if (meta && meta.data.kdf.salt !== vault.kdf.salt) {
      syncing = false;
      if (await adoptRemote(meta.data)) return syncAll();
      return;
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
    const now = new Date().toISOString();
    if (!meta) up.push({ user_id: sess().uid, doc_id: "vault", data: { kdf: vault.kdf, check: vault.check }, updated_at: now });
    for (const [id, v] of Object.entries(state.docs)) if (!(id in remoteT) || remoteT[id] < v.t) up.push(await row(id, v));
    if (up.length) await upsert(up);
    // rows that cannot be opened with this passphrase are left over from an old passphrase: remove them
    const hex = junk.filter(x => /^[0-9a-f]{64}$/.test(x));
    if (meta && hex.length) await api("/rest/v1/tracker_docs?doc_id=in.(" + hex.join(",") + ")", { method: "DELETE", headers: { Prefer: "return=minimal" } });
    dirty.clear();
  } catch (e) { status("Sync failed: " + e.message); }
  finally { syncing = false; }
}
async function adoptRemote(meta) {
  let note = "Your synced data uses a different passphrase. Enter that passphrase to join it. What is on this device will be merged in.";
  for (;;) {
    const pass = await askPass(note);
    if (pass === null) { await signOut(false); status("Sync not joined. Signed out on this device."); renderPlans(); return false; }
    const k2 = await deriveKeys(pass, meta.kdf.salt, meta.kdf.iter);
    if (await checkOk(k2, meta.check)) {
      await saveChain;
      keys = k2; vault = { v: 2, kdf: meta.kdf, check: meta.check, blob: null };
      await saveState();
      status("Joined your synced data. From now on use that passphrase on this device too.");
      return true;
    }
    note = "That passphrase did not open your synced data. Try again, or cancel.";
  }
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
  if (!syncOn()) s.innerHTML = '<p class="hint">Sync is off. Everything stays on this device. To sync phone and laptop, add your Supabase keys to config.js (see README).</p>';
  else if (sess()) s.innerHTML = `<p class="hint">Signed in as <b>${esc(sess().email)}</b>. Your data is encrypted before it is sent, so the server only stores scrambled text.</p><div class="row"><button type="button" class="btn" id="syncNow">Sync now</button><button type="button" class="btn" id="signOut">Sign out</button><button type="button" class="btn danger" id="signOutAll">Sign out on all devices</button></div>`;
  else s.innerHTML = '<p class="hint">Sign in with your email to sync. You get a one-time link. Open it in this same browser on this device.</p><input type="email" id="email" placeholder="you@example.com" autocomplete="email"><div class="row"><button type="button" class="btn primary" id="signIn">Email me a sign-in link</button></div>';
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
  const file = new Blob([JSON.stringify({ app: "plan-tracker", v: 2, kdf: vault.kdf, check: vault.check, blob })], { type: "application/json" });
  const a = document.createElement("a"); a.href = URL.createObjectURL(file); a.download = "plan-tracker-backup-" + keyOf(today) + ".json"; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  msg("backupMsg", "Backup downloaded. It is encrypted with your current passphrase.", "ok");
});
$("importFile").addEventListener("change", async e => {
  const f = e.target.files[0]; e.target.value = ""; if (!f) return;
  try {
    if (f.size > 20 * 1024 * 1024) throw new Error("too large");
    const b = JSON.parse(await f.text());
    if (b.app !== "plan-tracker" || b.v !== 2 || !kdfOk(b.kdf) || !boxOk(b.check) || !boxOk(b.blob)) throw new Error("not a backup");
    let k = keys;
    if (b.kdf.salt !== vault.kdf.salt || !(await checkOk(k, b.check))) {
      const pass = await askPass("This backup was made with a different passphrase. Enter that passphrase.");
      if (pass === null) return;
      k = await deriveKeys(pass, b.kdf.salt, b.kdf.iter);
      if (!(await checkOk(k, b.check))) { msg("backupMsg", "That passphrase does not open this backup.", "err"); return; }
    }
    const data = await unseal(k, b.blob, "blob");
    let n = 0;
    for (const [id, v] of Object.entries(data.docs || {})) if (v && typeof v.t === "number" && (!state.docs[id] || state.docs[id].t < v.t)) { state.docs[id] = v; queuePush(id); n++; }
    await saveState(); refreshPlans(); resetDay(); renderAll();
    msg("backupMsg", "Restored " + n + " item(s). Newer data on this device was kept.", "ok");
  } catch { msg("backupMsg", "That file is not a Plan Tracker backup, or it is damaged.", "err"); }
});

// sync buttons
$("sync").addEventListener("click", async e => {
  const id = e.target.id;
  if (id === "signIn") {
    const email = $("email").value.trim(); if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) { status("Enter a valid email."); return; }
    try { await sendLink(email); status("Check your email and open the link in this browser on this device."); }
    catch (err) { status("Could not send the link: " + err.message); }
  }
  if (id === "signOut" || id === "signOutAll") { await signOut(id === "signOutAll"); renderPlans(); status(id === "signOutAll" ? "Signed out on all devices." : "Signed out. Everything stays on this device."); }
  if (id === "syncNow") { status("Syncing…"); await syncAll(); refreshPlans(); renderAll(); if (!$("status").textContent.startsWith("Sync failed")) status("Synced."); }
});

// security tab
$("cpForm").addEventListener("submit", async e => {
  e.preventDefault();
  const old = $("cpOld").value, nw = $("cpNew").value, nw2 = $("cpNew2").value;
  if (nw.length < MIN_PASS) { msg("cpMsg", `Use at least ${MIN_PASS} characters. A few unrelated words work well.`, "err"); return; }
  if (nw !== nw2) { msg("cpMsg", "The new passphrases do not match.", "err"); return; }
  msg("cpMsg", "Working…");
  try {
    const k = await deriveKeys(old, vault.kdf.salt, vault.kdf.iter);
    if (!(await checkOk(k, vault.check))) { msg("cpMsg", "The current passphrase is wrong.", "err"); return; }
    await saveChain;
    const kdf = { salt: b64(rand(16)), iter: ITER }, k2 = await deriveKeys(nw, kdf.salt, kdf.iter);
    const check = await seal(k2, CHECK, "check");
    const synced = syncOn() && sess();
    if (synced) await api("/rest/v1/tracker_docs?user_id=eq." + encodeURIComponent(sess().uid), { method: "DELETE", headers: { Prefer: "return=minimal" } });
    keys = k2; vault = { v: 2, kdf, check, blob: null };
    await saveState();
    if (synced) await syncAll();
    ["cpOld", "cpNew", "cpNew2"].forEach(i => $(i).value = "");
    msg("cpMsg", "Passphrase changed." + (synced ? " Your other devices will ask for the new one at their next sync." : ""), "ok");
  } catch (err) { msg("cpMsg", "Could not change it: " + err.message, "err"); }
});
let wipeArm = 0;
function wipe(btn, out) {
  if (Date.now() - wipeArm > 5000) { wipeArm = Date.now(); btn.textContent = "Tap again to wipe everything on this device"; return; }
  ls.del(VKEY); ls.del("tracker.docs.v1"); ls.del("tracker.plan");
  keys = null; state = null; vault = null;
  location.replace(location.pathname);
}
$("wipeBtn").addEventListener("click", e => wipe(e.target));
$("lockWipe").addEventListener("click", e => wipe(e.target));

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
let pendingCode = null, fails = 0, waitUntil = 0;
const IDLE_MS = 10 * 60e3, AWAY_MS = 2 * 60e3;
let lastAct = Date.now(), hiddenAt = 0;

function showLock(text) {
  vault = readVault();
  const creating = !vault;
  $("lockMsg").textContent = text || (creating
    ? `Choose a passphrase of at least ${MIN_PASS} characters. It encrypts everything on this device. Nobody, including you, can recover it if you forget it.`
    : "Enter your passphrase to unlock.");
  $("passL").textContent = creating ? "New passphrase" : "Passphrase";
  $("pass").autocomplete = creating ? "new-password" : "current-password";
  $("pass2Wrap").hidden = !creating;
  $("lockGo").textContent = creating ? "Create and open" : "Unlock";
  $("wipeWrap").hidden = creating;
  $("pass").value = ""; $("pass2").value = ""; msg("lockErr", "");
  $("lockForm").hidden = false; $("lock").hidden = false; $("app").hidden = true;
  $("pass").focus();
}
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

$("lockForm").addEventListener("submit", async e => {
  e.preventDefault();
  const p = $("pass").value;
  if (Date.now() < waitUntil) { msg("lockErr", "Wait a few seconds and try again.", "err"); return; }
  $("lockGo").disabled = true; msg("lockErr", "Opening…");
  try {
    if (!vault) {
      if (p.length < MIN_PASS) { msg("lockErr", `Use at least ${MIN_PASS} characters. A few unrelated words work well.`, "err"); return; }
      if (p !== $("pass2").value) { msg("lockErr", "The two passphrases do not match.", "err"); return; }
      await createVault(p);
    } else if (!(await unlock(p))) {
      fails++; waitUntil = Date.now() + Math.min(30000, 1000 * 2 ** Math.min(fails, 5));
      msg("lockErr", "Wrong passphrase.", "err"); return;
    }
    fails = 0; $("pass").value = ""; $("pass2").value = "";
    lastAct = Date.now();
    $("lock").hidden = true; $("lockForm").hidden = true; $("app").hidden = false;
    refreshPlans(); resetDay(); renderAll(); showTab(plan ? "today" : "plans");
    if (pendingCode && syncOn()) { const c = pendingCode; pendingCode = null; await finishSignIn(c); }
    else if (sess()) { await syncAll(); refreshPlans(); renderAll(); }
  } catch { msg("lockErr", "Could not open the saved data on this device.", "err"); }
  finally { $("lockGo").disabled = false; }
});

["pointerdown", "keydown", "touchstart", "wheel"].forEach(ev => addEventListener(ev, () => { lastAct = Date.now(); }, { passive: true, capture: true }));
setInterval(() => { if (keys && Date.now() - lastAct > IDLE_MS) lock("Locked after 10 minutes without use."); }, 15000);
document.addEventListener("visibilitychange", async () => {
  if (document.visibilityState === "hidden") { hiddenAt = Date.now(); document.body.classList.add("veil"); pushDirty(); return; }
  document.body.classList.remove("veil");
  if (keys && hiddenAt && Date.now() - hiddenAt > AWAY_MS) { hiddenAt = 0; lock("Locked while you were away."); return; }
  hiddenAt = 0;
  if (keys) { lastAct = Date.now(); resetDay(); if (sess()) await syncAll(); refreshPlans(); renderAll(); }
});
addEventListener("pageshow", e => { if (e.persisted && keys) lock("Locked."); });

// ---------- start ----------
(() => {
  const q = new URLSearchParams(location.search), h = new URLSearchParams(location.hash.slice(1));
  const code = q.get("code"), err = q.get("error_description") || h.get("error_description");
  if (code || err || location.hash) history.replaceState(null, "", location.pathname);
  if (code && /^[A-Za-z0-9._~-]{8,512}$/.test(code)) pendingCode = code;
  showLock(err ? "Sign-in did not work: " + err.slice(0, 200) + ". Unlock, then ask for a new link." : (pendingCode ? "Unlock to finish signing in." : ""));
})();
})();
