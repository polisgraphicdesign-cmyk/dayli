// Dayli backend: serves the app and sends push notifications.
// - Every morning at 8:00 (phone's time zone): a summary of today.
// - Each reminder: a notification when it's due, even with Dayli closed.
import { DurableObject } from "cloudflare:workers";

const enc = new TextEncoder();
const b64u = buf => {
  let s = "";
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const fromB64u = str => {
  let s = str.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s), out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });

// Only send to real push services.
const PUSH_HOSTS = /^https:\/\/([a-z0-9-]+\.)*(push\.apple\.com|fcm\.googleapis\.com|push\.services\.mozilla\.com|notify\.windows\.com)(\/|$)/i;

async function hkdf(salt, ikm, info, len) {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, key, len * 8));
}

// RFC 8291 (aes128gcm) payload encryption.
export async function encryptPayload(sub, text) {
  const uaPub = fromB64u(sub.keys.p256dh), auth = fromB64u(sub.keys.auth);
  const eph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPub = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", uaPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, eph.privateKey, 256));
  const ikm = await hkdf(auth, shared, concat(enc.encode("WebPush: info\0"), uaPub, asPub), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, enc.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, ikm, enc.encode("Content-Encoding: nonce\0"), 12);
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, concat(enc.encode(text), new Uint8Array([2]))));
  return concat(salt, new Uint8Array([0, 0, 16, 0]), new Uint8Array([65]), asPub, ct);
}

export async function vapidHeader(endpoint, vapid) {
  const priv = await crypto.subtle.importKey("jwk", vapid.jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const head = b64u(enc.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const claims = b64u(enc.encode(JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: "https://dayli.polisgraphicdesign.workers.dev" })));
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, priv, enc.encode(head + "." + claims));
  return `vapid t=${head}.${claims}.${b64u(sig)}, k=${vapid.pub}`;
}

export async function makeVapid() {
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  return { jwk: await crypto.subtle.exportKey("jwk", kp.privateKey), pub: b64u(await crypto.subtle.exportKey("raw", kp.publicKey)) };
}

function localParts(tz, ms = Date.now()) {
  let f;
  try { f = new Intl.DateTimeFormat("en-CA", { timeZone: tz, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23" }); }
  catch (e) { return localParts("UTC", ms); }
  const p = Object.fromEntries(f.formatToParts(new Date(ms)).map(x => [x.type, x.value]));
  const date = `${p.year}-${p.month}-${p.day}`;
  return { date, hh: +p.hour, iso: `${date}T${p.hour}:${p.minute}` };
}

const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const shortDate = due => `${+due.slice(8, 10)} ${MON[+due.slice(5, 7) - 1]}`;

// Morning summary: the full list of today, overdue and open to-dos, one per line.
// Birthdays falling on a local date (29 Feb is remembered on 28 Feb in other years).
export function birthdaysOn(dev, date) {
  const y = +date.slice(0, 4), m = +date.slice(5, 7) - 1, d = +date.slice(8, 10);
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  return (dev.bdays || []).filter(b => b.m === m && (b.d === d || (!leap && m === 1 && d === 28 && b.d === 29)));
}

export function morning(dev) {
  const L = localParts(dev.tz);
  const open = dev.items.filter(i => !i.done);
  const byDue = (a, b) => a.due.localeCompare(b.due);
  const today = open.filter(i => i.due && i.due.slice(0, 10) === L.date).sort(byDue);
  const overdue = open.filter(i => i.due && i.due.slice(0, 10) < L.date).sort(byDue);
  const todos = open.filter(i => !i.due);
  const later = open.filter(i => i.due && i.due.slice(0, 10) > L.date).sort(byDue);
  const sections = [];
  const bd = dev.bday !== false ? birthdaysOn(dev, L.date) : [];
  if (bd.length) sections.push(["🎂 Birthdays", bd.map(b => `• ${b.name}`)]);
  if (today.length) sections.push(["Today", today.map(i => `• ${i.due.length > 10 ? i.due.slice(11, 16) + " " : ""}${i.text}`)]);
  if (overdue.length) sections.push(["Overdue", overdue.map(i => `• ${i.text} (${shortDate(i.due)})`)]);
  if (todos.length) sections.push(["To do", todos.map(i => `• ${i.text}`)]);
  if (later.length) sections.push(["Coming up", later.map(i => `• ${i.text} (${shortDate(i.due)}${i.due.length > 10 ? " " + i.due.slice(11, 16) : ""})`)]);
  // Web push payloads are limited to about 4 KB, so very long lists end with "+N more".
  const lines = [];
  let bytes = 0, left = 0;
  for (const [head, rows] of sections) {
    const add = [head, ...rows];
    for (let k = 0; k < add.length; k++) {
      const b = enc.encode(add[k] + "\n").length;
      if (bytes + b > 3000) { left += rows.length - Math.max(0, k - 1); break; }
      lines.push(add[k]); bytes += b;
    }
  }
  if (left) lines.push(`+${left} more in Dayli`);
  const body = lines.length ? lines.join("\n") : "Nothing due today. Enjoy your day.";
  const total = today.length + overdue.length + todos.length + later.length;
  return { title: total ? `☀️ Good morning · ${today.length} today, ${total} in all` : "☀️ Good morning", body, tag: "dayli-morning" };
}

// Evening heads-up: tomorrow's birthdays and dated Daylis. Nothing tomorrow: no push.
export function evening(dev) {
  const T = localParts(dev.tz, Date.now() + 24 * 3600e3).date;
  const byDue = (a, b) => a.due.localeCompare(b.due);
  const list = dev.items.filter(i => !i.done && i.due && i.due.slice(0, 10) === T).sort(byDue);
  const bd = dev.bday !== false ? birthdaysOn(dev, T) : [];
  if (!list.length && !bd.length) return null;
  const lines = [];
  if (bd.length) lines.push("🎂 Birthdays", ...bd.map(b => `• ${b.name}`));
  if (list.length) lines.push("Daylis", ...list.map(i => `• ${i.due.length > 10 ? i.due.slice(11, 16) + " " : ""}${i.text}`));
  let body = "", n = 0;
  for (const l of lines) { if (enc.encode(body + l + "\n").length > 3000) { n++; continue; } body += l + "\n"; }
  if (n) body += `+${n} more in Dayli`;
  const parts = [];
  if (list.length) parts.push(`${list.length} Dayli${list.length > 1 ? "s" : ""}`);
  if (bd.length) parts.push(`${bd.length} birthday${bd.length > 1 ? "s" : ""}`);
  return { title: `🌙 Tomorrow · ${parts.join(", ")}`, body: body.trim(), tag: "dayli-evening" };
}

async function idOf(endpoint) {
  const h = await crypto.subtle.digest("SHA-256", enc.encode(endpoint));
  return [...new Uint8Array(h)].map(b => b.toString(16).padStart(2, "0")).join("").slice(0, 32);
}

export class Store extends DurableObject {
  async vapid() {
    let v = await this.ctx.storage.get("vapid");
    if (!v) { v = await makeVapid(); await this.ctx.storage.put("vapid", v); }
    return v;
  }
  async publicKey() { return (await this.vapid()).pub; }

  async save(rec) {
    const k = "dev:" + await idOf(rec.sub.endpoint);
    const old = (await this.ctx.storage.get(k)) || {};
    const isNew = !old.sub;
    const dev = { ...old, ...rec, sent: old.sent || [], lastMorning: old.lastMorning || "", lastEvening: old.lastEvening || "" };
    if (isNew) {
      // Don't fire for reminders that were already due before notifications were turned on.
      const now = localParts(dev.tz).iso;
      dev.sent = dev.items.filter(i => i.kind === "rem" && i.due && i.due <= now).map(i => i.id + "|" + i.due);
    }
    await this.ctx.storage.put(k, dev);
    return true;
  }
  // Cloud backup: the whole app data, stored under a hash of the phone's private backup code.
  async backupSave(hash, data) { const savedAt = Date.now(); await this.ctx.storage.put("bk:" + hash, { data, savedAt }); return savedAt; }
  // Newest backup that has content: for a phone that lost its backup code. Only reachable with the owner's RECOVERY_KEY secret.
  async recoverLatest() {
    const all = await this.ctx.storage.list({ prefix: "bk:" });
    let best = null;
    for (const [, v] of all) {
      const d = v && v.data || {};
      if (((d.items || []).length + (d.bdays || []).length) > 0 && (!best || v.savedAt > best.savedAt)) best = v;
    }
    return best;
  }
  async backupGet(hash) { return (await this.ctx.storage.get("bk:" + hash)) || null; }

  async remove(endpoint) { await this.ctx.storage.delete("dev:" + await idOf(endpoint)); return true; }

  async send(dev, msg) {
    const v = await this.vapid();
    const res = await fetch(dev.sub.endpoint, {
      method: "POST",
      headers: { "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", TTL: "43200", Urgency: "high", Authorization: await vapidHeader(dev.sub.endpoint, v) },
      body: await encryptPayload(dev.sub, JSON.stringify(msg))
    });
    return res.status;
  }

  async test(endpoint) {
    const dev = await this.ctx.storage.get("dev:" + await idOf(endpoint));
    if (!dev) return 404;
    return this.send(dev, morning(dev));
  }

  async tick() {
    const devs = await this.ctx.storage.list({ prefix: "dev:" });
    for (const [k, dev] of devs) {
      try {
        const L = localParts(dev.tz);
        const msgs = [];
        let changed = false;
        if (L.hh === (dev.hour ?? 8) && dev.lastMorning !== L.date) {
          if (dev.morning !== false) msgs.push(morning(dev));
          const bd = dev.bday !== false ? birthdaysOn(dev, L.date) : [];
          if (bd.length) msgs.push({ title: bd.length === 1 ? `🎂 ${bd[0].name}'s birthday today` : `🎂 ${bd.length} birthdays today`, body: bd.length === 1 ? "Birthday · Don't forget to wish them a happy birthday." : bd.map(b => `• ${b.name}`).join("\n"), tag: "dayli-bday" });
          dev.lastMorning = L.date; changed = true;
        }
        if (L.hh === 21 && dev.lastEvening !== L.date) {
          if (dev.evening !== false) { const ev = evening(dev); if (ev) msgs.push(ev); }
          dev.lastEvening = L.date; changed = true;
        }
        const recent = localParts(dev.tz, Date.now() - 6 * 3600e3).iso;
        for (const it of dev.items) {
          const at = it.due && it.due.length === 10 ? it.due + "T09:00" : it.due;
          if (it.kind !== "rem" || it.done || !at || at > L.iso) continue;
          const key = it.id + "|" + it.due;
          if (dev.sent.includes(key)) continue;
          dev.sent.push(key);
          changed = true;
          if (it.alert && at >= recent && dev.remind !== false) msgs.push({ title: "🔔 " + (TAGNAME[it.tag] || "Dayli") + (it.due.length > 10 ? " · " + it.due.slice(11, 16) : ""), body: it.text, tag: it.id });
        }
        if (!msgs.length) { if (changed) await this.ctx.storage.put(k, dev); continue; }
        dev.sent = dev.sent.slice(-300);
        let gone = false;
        for (const m of msgs) {
          const st = await this.send(dev, m);
          if (st === 404 || st === 410) { gone = true; break; }
        }
        if (gone) await this.ctx.storage.delete(k); else await this.ctx.storage.put(k, dev);
      } catch (e) { console.log("tick error", e); }
    }
  }
}

const TAGNAME = { reminder: "Reminder", note: "Note", payment: "Payment", appointment: "Appointment", call: "Call", shopping: "Shopping" };

function clean(b) {
  const s = b && b.sub;
  if (!s || typeof s.endpoint !== "string" || !PUSH_HOSTS.test(s.endpoint) || s.endpoint.length > 1000) return null;
  const out = { sub: { endpoint: s.endpoint } };
  if (s.keys && typeof s.keys.p256dh === "string" && typeof s.keys.auth === "string") out.sub.keys = { p256dh: s.keys.p256dh.slice(0, 200), auth: s.keys.auth.slice(0, 100) };
  out.tz = typeof b.tz === "string" ? b.tz.slice(0, 60) : "UTC";
  out.morning = b.morning !== false;
  out.evening = b.evening !== false;
  out.bday = b.bday !== false;
  out.bdays = (Array.isArray(b.bdays) ? b.bdays : []).slice(0, 1000).map(x => ({
    name: String(x && x.name || "").slice(0, 60),
    d: Math.max(1, Math.min(31, parseInt(x && x.d) || 1)),
    m: Math.max(0, Math.min(11, parseInt(x && x.m) || 0))
  })).filter(x => x.name);
  out.remind = b.remind !== false;
  out.hour = Number.isInteger(b.hour) && b.hour >= 0 && b.hour < 24 ? b.hour : 8;
  out.items = (Array.isArray(b.items) ? b.items : []).slice(0, 500).map(i => ({
    id: String(i.id || "").slice(0, 40),
    kind: i.kind === "todo" ? "todo" : "rem",
    text: String(i.text || "").slice(0, 200),
    due: typeof i.due === "string" && /^\d{4}-\d\d-\d\d(T\d\d:\d\d)?/.test(i.due) ? i.due.slice(0, 16) : "",
    done: !!i.done,
    alert: !!i.alert,
    tag: ["reminder", "note", "payment", "appointment", "call", "shopping"].includes(i.tag) ? i.tag : ""
  }));
  return out;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(req);
    const store = env.STORE.get(env.STORE.idFromName("main"));
    try {
      if (url.pathname === "/api/key") return json({ key: await store.publicKey() });
      if (req.method !== "POST") return json({ error: "Use POST" }, 405);
      if ((+req.headers.get("content-length") || 0) > 1000000) return json({ error: "Too big" }, 413);
      const raw = await req.json();
      if (url.pathname === "/api/recover") {
        const key = String(raw && raw.key || "");
        if (!env.RECOVERY_KEY || env.RECOVERY_KEY.length < 12) return json({ error: "Recovery is not set up" }, 403);
        if (key.length !== env.RECOVERY_KEY.length || key !== env.RECOVERY_KEY) return json({ error: "Wrong key" }, 403);
        const bk = await store.recoverLatest();
        return bk ? json({ ok: true, ...bk }) : json({ error: "Nothing to recover" }, 404);
      }
      if (url.pathname === "/api/backup" || url.pathname === "/api/restore") {
        const code = String(raw && raw.code || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
        if (!/^[A-Z2-9]{16}$/.test(code)) return json({ error: "Bad code" }, 400);
        const hash = await idOf("backup:" + code);
        if (url.pathname === "/api/restore") {
          const bk = await store.backupGet(hash);
          return bk ? json({ ok: true, ...bk }) : json({ error: "No backup for this code" }, 404);
        }
        const d = raw.data || {};
        const data = { items: Array.isArray(d.items) ? d.items.slice(0, 2000) : [], arch: Array.isArray(d.arch) ? d.arch.slice(-500) : [], name: String(d.name || "").slice(0, 40), bdays: Array.isArray(d.bdays) ? d.bdays.slice(0, 1000) : [] };
        if (JSON.stringify(data).length > 900000) return json({ error: "Too big" }, 413);
        return json({ ok: true, savedAt: await store.backupSave(hash, data) });
      }
      const b = clean(raw);
      if (!b) return json({ error: "Bad subscription" }, 400);
      if (url.pathname === "/api/sync") {
        if (!b.sub.keys) return json({ error: "Missing keys" }, 400);
        return json({ ok: await store.save(b) });
      }
      if (url.pathname === "/api/unsync") return json({ ok: await store.remove(b.sub.endpoint) });
      if (url.pathname === "/api/test") { const st = await store.test(b.sub.endpoint); return json({ ok: st >= 200 && st < 300, status: st }); }
      return json({ error: "Not found" }, 404);
    } catch (e) {
      return json({ error: String(e && e.message || e) }, 500);
    }
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(env.STORE.get(env.STORE.idFromName("main")).tick());
  }
};
