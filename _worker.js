/* Americano Padel: server kecil untuk Cloudflare Pages ("advanced mode").
 * - Menyimpan sesi mabar di database D1 (binding bernama DB).
 * - Admin login dengan PIN (secret ADMIN_PIN). Pemain hanya bisa MELIHAT lewat link.
 * File ini berdiri sendiri (tanpa import) supaya bisa di-upload lewat drag-and-drop. */

const SCHEMA = [
  "CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, data TEXT NOT NULL, rev INTEGER NOT NULL DEFAULT 1, share TEXT UNIQUE, updated_at INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0)",
  "CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)",
  "CREATE TABLE IF NOT EXISTS throttle (ip TEXT PRIMARY KEY, n INTEGER NOT NULL, ts INTEGER NOT NULL)"
];
const TOKEN_TTL = 30 * 24 * 3600 * 1000;   // login admin bertahan 30 hari per perangkat
const MAX_JSON = 1500000;                  // batas D1 per baris 2 MB, sisakan ruang
const WINDOW = 15 * 60 * 1000, MAX_FAILS = 8;
const enc = new TextEncoder();
let ready = false, secretCache = null;

const HDR = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff" };
const J = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: HDR });
const RAW = (s, status = 200) => new Response(s, { status, headers: HDR });
const E = (status, msg) => J({ error: msg }, status);

function b64u(u8) { let s = ""; u8.forEach(b => (s += String.fromCharCode(b))); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
function unb64u(str) { str = str.replace(/-/g, "+").replace(/_/g, "/"); while (str.length % 4) str += "="; return Uint8Array.from(atob(str), c => c.charCodeAt(0)); }
async function sha256(s) { return new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s))); }
function same(a, b) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; }
const hex = u8 => [...u8].map(b => b.toString(16).padStart(2, "0")).join("");
function rnd(n) { const a = new Uint8Array(n); crypto.getRandomValues(a); return a; }
function newShare() { const A = "abcdefghijkmnpqrstuvwxyz23456789"; let s = ""; for (const b of rnd(12)) s += A[b % A.length]; return s; }

async function ensure(env) {
  if (ready) return;
  await env.DB.batch(SCHEMA.map(q => env.DB.prepare(q)));
  ready = true;
}
async function getSecret(env) {
  if (secretCache) return secretCache;
  await env.DB.prepare("INSERT OR IGNORE INTO meta(k,v) VALUES('secret', ?)").bind(hex(rnd(32))).run();
  secretCache = (await env.DB.prepare("SELECT v FROM meta WHERE k='secret'").first()).v;
  return secretCache;
}
async function hmac(secret, msg) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(msg)));
}
/* Mengganti ADMIN_PIN otomatis membatalkan semua token lama. */
async function pinTag(env, secret) { return hex(await sha256(secret + ":" + env.ADMIN_PIN)).slice(0, 16); }
async function makeToken(env) {
  const secret = await getSecret(env);
  const p = b64u(enc.encode(JSON.stringify({ exp: Date.now() + TOKEN_TTL, pv: await pinTag(env, secret) })));
  return p + "." + b64u(await hmac(secret, p));
}
async function isAdmin(env, req) {
  const m = /^Bearer ([A-Za-z0-9_\-.]+)$/.exec(req.headers.get("authorization") || "");
  if (!m) return false;
  const [p, s] = m[1].split(".");
  if (!p || !s) return false;
  try {
    const secret = await getSecret(env);
    if (!same(await hmac(secret, p), unb64u(s))) return false;
    const o = JSON.parse(new TextDecoder().decode(unb64u(p)));
    return o.exp > Date.now() && o.pv === (await pinTag(env, secret));
  } catch (e) { return false; }
}

async function login(env, req) {
  const ip = req.headers.get("cf-connecting-ip") || "unknown", now = Date.now();
  const row = await env.DB.prepare("SELECT n, ts FROM throttle WHERE ip=?").bind(ip).first();
  if (row && now - row.ts < WINDOW && row.n >= MAX_FAILS) return E(429, "Terlalu banyak percobaan. Coba lagi beberapa menit lagi.");
  let body; try { body = await req.json(); } catch (e) { return E(400, "Permintaan tidak valid"); }
  const ok = same(await sha256(String((body && body.pin) || "")), await sha256(String(env.ADMIN_PIN)));
  if (!ok) {
    const fresh = !row || now - row.ts >= WINDOW;
    await env.DB.prepare("INSERT INTO throttle(ip,n,ts) VALUES(?,1,?) ON CONFLICT(ip) DO UPDATE SET n=?, ts=?")
      .bind(ip, now, fresh ? 1 : row.n + 1, fresh ? now : row.ts).run();
    return E(401, "PIN salah");
  }
  if (row) await env.DB.prepare("DELETE FROM throttle WHERE ip=?").bind(ip).run();
  return J({ ok: true, token: await makeToken(env) });
}

async function list(env) {
  await env.DB.prepare("DELETE FROM sessions WHERE deleted=1 AND updated_at<?").bind(Date.now() - 30 * 864e5).run();
  const rows = (await env.DB.prepare("SELECT id,data,rev,share,updated_at FROM sessions WHERE deleted=0 ORDER BY updated_at DESC LIMIT 300").all()).results;
  const del = (await env.DB.prepare("SELECT id FROM sessions WHERE deleted=1 ORDER BY updated_at DESC LIMIT 500").all()).results.map(r => r.id);
  // data sudah berupa JSON valid yang kita simpan sendiri: disambung langsung supaya hemat CPU
  return RAW('{"sessions":[' + rows.map(r => '{"id":' + JSON.stringify(r.id) + ',"rev":' + r.rev + ',"share":' + JSON.stringify(r.share) + ',"updatedAt":' + r.updated_at + ',"data":' + r.data + "}").join(",") + '],"deleted":' + JSON.stringify(del) + "}");
}

const conflict = r => RAW('{"error":"conflict","rev":' + r.rev + ',"share":' + JSON.stringify(r.share) + ',"data":' + r.data + "}", 409);

async function put(env, req, id) {
  const text = await req.text();
  if (text.length > MAX_JSON + 2000) return E(413, "Data sesi terlalu besar");
  let body; try { body = JSON.parse(text); } catch (e) { return E(400, "JSON tidak valid"); }
  const d = body && body.data, base = Number.isInteger(body && body.baseRev) ? body.baseRev : 0;
  if (!d || typeof d !== "object" || d.id !== id || !Array.isArray(d.P) || !Array.isArray(d.W)) return E(400, "Data sesi tidak valid");
  const json = JSON.stringify(d);
  if (json.length > MAX_JSON) return E(413, "Data sesi terlalu besar");
  const now = Date.now();
  const row = await env.DB.prepare("SELECT rev, deleted, data, share FROM sessions WHERE id=?").bind(id).first();
  if (!row) {
    const share = newShare();
    try {
      await env.DB.prepare("INSERT INTO sessions(id,data,rev,share,updated_at,deleted) VALUES(?,?,1,?,?,0)").bind(id, json, share, now).run();
      return J({ ok: true, rev: 1, share });
    } catch (e) {
      const r = await env.DB.prepare("SELECT rev, data, share FROM sessions WHERE id=?").bind(id).first();
      if (r) return conflict(r);
      throw e;
    }
  }
  if (row.deleted) return E(410, "Sesi sudah dihapus dari perangkat lain");
  if (row.rev !== base) return conflict(row);
  const r = await env.DB.prepare("UPDATE sessions SET data=?, rev=rev+1, updated_at=? WHERE id=? AND rev=? AND deleted=0").bind(json, now, id, base).run();
  if (!r.meta || r.meta.changes !== 1) {
    const cur = await env.DB.prepare("SELECT rev, data, share FROM sessions WHERE id=?").bind(id).first();
    return cur ? conflict(cur) : E(410, "Sesi sudah dihapus");
  }
  return J({ ok: true, rev: base + 1, share: row.share });
}

async function del(env, id) {
  // soft delete: data tetap ada 30 hari, dan perangkat lain tahu sesi ini sengaja dihapus
  await env.DB.prepare("UPDATE sessions SET deleted=1, rev=rev+1, updated_at=? WHERE id=?").bind(Date.now(), id).run();
  return J({ ok: true });
}

async function reshare(env, id) {
  const share = newShare();
  const r = await env.DB.prepare("UPDATE sessions SET share=? WHERE id=? AND deleted=0").bind(share, id).run();
  if (!r.meta || r.meta.changes !== 1) return E(404, "Sesi belum tersimpan di server");
  return J({ ok: true, share });
}

async function view(env, share, url) {
  if (!/^[a-z0-9]{8,40}$/.test(share)) return E(404, "Link tidak valid");
  const rev = parseInt(url.searchParams.get("rev") || "0", 10) || 0;
  const row = await env.DB.prepare("SELECT rev, updated_at, CASE WHEN rev=? THEN NULL ELSE data END AS data FROM sessions WHERE share=? AND deleted=0").bind(rev, share).first();
  if (!row) return E(404, "Link tidak valid atau sudah dinonaktifkan");
  if (row.data === null) return J({ unchanged: true, rev: row.rev });
  return RAW('{"rev":' + row.rev + ',"updatedAt":' + row.updated_at + ',"data":' + row.data + "}");
}

async function api(req, env, url) {
  const path = url.pathname.replace(/^\/api\/?/, "").split("/").filter(Boolean), m = req.method, a = path[0];
  if (a === "health" && m === "GET") {
    if (!env.DB) return J({ ok: false, reason: "Database D1 belum dihubungkan (Settings > Bindings, variable name: DB)" });
    if (!env.ADMIN_PIN || String(env.ADMIN_PIN).length < 4) return J({ ok: false, reason: "ADMIN_PIN belum diatur (minimal 4 karakter)" });
    try { await ensure(env); } catch (e) { return J({ ok: false, reason: "Database tidak bisa diakses" }); }
    return J({ ok: true, v: 1 });
  }
  if (!env.DB || !env.ADMIN_PIN) return E(503, "Server belum dikonfigurasi");
  await ensure(env);
  if (a === "login" && m === "POST") return login(env, req);
  if (a === "view" && m === "GET" && path[1]) return view(env, path[1], url);
  if (!(await isAdmin(env, req))) return E(401, "Perlu login admin");
  if (a === "me" && m === "GET") return J({ ok: true });
  if (a === "sessions" && m === "GET") return list(env);
  if (a === "session" && path[1]) {
    const id = path[1];
    if (!/^[A-Za-z0-9_-]{4,64}$/.test(id)) return E(400, "ID tidak valid");
    if (m === "PUT") return put(env, req, id);
    if (m === "DELETE") return del(env, id);
    if (m === "POST" && path[2] === "share") return reshare(env, id);
  }
  return E(404, "Tidak ditemukan");
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) return env.ASSETS ? env.ASSETS.fetch(request) : new Response("Not found", { status: 404 });
    try { return await api(request, env, url); }
    catch (e) { console.error(e && e.message); return E(500, "Kesalahan server"); }
  }
};
