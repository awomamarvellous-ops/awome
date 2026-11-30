// AWOMÉ backend for Cloudflare Pages (advanced mode). Needs: D1 binding "DB" and variable ADMIN_PASSWORD.
const CATS = ["Sneakers","Loafers","Casual Shoes","Formal Shoes","Sandals & Slides","Bags","Accessories"];
const COLS = ["campus","city","corporate","outside","everywhere"];
const PAY = ["Unpaid","Awaiting verification","Verified","Refunded"];
const STATUS = ["Pending confirmation","Awaiting payment","Processing","Dispatched","Delivered","Cancelled"];
const EXP_CATS = ["Travel","Packaging","Stock / Materials","Ads","Delivery cost","Other"];
const SET_KEYS = ["phone","email","insta","showSamples","img_hero","img_campaign","img_sneakers","img_loafers","img_casual-shoes","img_formal-shoes","img_sandals-slides","img_bags","img_accessories"];
const SCHEMA = [
  "CREATE TABLE IF NOT EXISTS products(id TEXT PRIMARY KEY, data TEXT NOT NULL, pos INTEGER DEFAULT 0, published INTEGER DEFAULT 0, updated INTEGER)",
  "CREATE TABLE IF NOT EXISTS images(id TEXT PRIMARY KEY, type TEXT, b64 TEXT, ts INTEGER)",
  "CREATE TABLE IF NOT EXISTS orders(ref TEXT PRIMARY KEY, ts INTEGER, ip TEXT, name TEXT, phone TEXT, address TEXT, items TEXT, subtotal INTEGER, delivery INTEGER DEFAULT 0, pay TEXT DEFAULT 'Unpaid', status TEXT DEFAULT 'Pending confirmation', notes TEXT DEFAULT '')",
  "CREATE TABLE IF NOT EXISTS expenses(id INTEGER PRIMARY KEY AUTOINCREMENT, day TEXT, cat TEXT, amount INTEGER, note TEXT)",
  "CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, day TEXT, vid TEXT, type TEXT, src TEXT, label TEXT)",
  "CREATE TABLE IF NOT EXISTS subs(email TEXT PRIMARY KEY, name TEXT, ts INTEGER, consent INTEGER DEFAULT 1, unsub INTEGER DEFAULT 0)",
  "CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT)",
  "CREATE TABLE IF NOT EXISTS auth(k TEXT PRIMARY KEY, v TEXT)",
  "CREATE TABLE IF NOT EXISTS attempts(ip TEXT, ts INTEGER)",
  "CREATE INDEX IF NOT EXISTS ev_ts ON events(ts, type)"
];
const J = (d, s = 200, h = {}) => new Response(JSON.stringify(d), {status:s, headers:{"content-type":"application/json","cache-control":"no-store", ...h}});
const now = () => Date.now();
const dayOf = t => new Date(t + 3600000).toISOString().slice(0,10); // Nigeria time (UTC+1)
const str = (v, n) => String(v == null ? "" : v).trim().slice(0, n);
const num = v => Math.max(0, Math.round(+v || 0));
const rand = n => [...crypto.getRandomValues(new Uint8Array(n))].map(b => b.toString(16).padStart(2,"0")).join("").slice(0, n);
const slug = s => String(s).toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g,"").replace(/[^a-z0-9]+/g,"-").replace(/^-+|-+$/g,"").slice(0,40);
let ready = false;
async function init(env){ if(ready) return; await env.DB.batch(SCHEMA.map(s => env.DB.prepare(s))); ready = true; }

/* ---------- auth ---------- */
const enc = new TextEncoder();
async function hmac(key, msg){
  const k = await crypto.subtle.importKey("raw", enc.encode(key), {name:"HMAC", hash:"SHA-256"}, false, ["sign"]);
  return [...new Uint8Array(await crypto.subtle.sign("HMAC", k, enc.encode(msg)))].map(b => b.toString(16).padStart(2,"0")).join("");
}
const safeEq = (a,b) => { if(a.length !== b.length) return false; let r = 0; for(let i=0;i<a.length;i++) r |= a.charCodeAt(i)^b.charCodeAt(i); return r === 0; };
const pwOf = env => { if(env.ADMIN_PASSWORD) return env.ADMIN_PASSWORD; const k = Object.keys(env).find(x => x.toUpperCase().replace(/[^A-Z]/g,"") === "ADMINPASSWORD"); return k ? env[k] : ""; };
const SETUP_CODE_DEFAULT = "AW-NCYE-V4CQ-6VNY";
const authGet = (env, k) => env.DB.prepare("SELECT v FROM auth WHERE k=?").bind(k).first("v");
const authSet = (env, k, v) => env.DB.prepare("INSERT INTO auth(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(k, v).run();
async function hasPassword(env){ return !!pwOf(env) || !!(await authGet(env, "hash")); }
async function secretOf(env){ return env.SESSION_SECRET || pwOf(env) || ("db."+(await authGet(env,"salt"))+(await authGet(env,"hash"))); }
async function checkPw(env, given){
  const e = pwOf(env);
  if(e) return safeEq(await hmac("pw", given), await hmac("pw", e));
  const salt = await authGet(env, "salt"), hash = await authGet(env, "hash");
  return !!hash && safeEq(await hmac(salt, given), hash);
}
async function setPw(env, pw){ const salt = rand(16); await authSet(env, "salt", salt); await authSet(env, "hash", await hmac(salt, pw)); }
async function mkToken(env){ const exp = now() + 30*86400000; return exp+"."+await hmac(await secretOf(env), "admin."+exp); }
async function okToken(env, req){
  const t = (req.headers.get("authorization")||"").replace(/^Bearer /,""), [exp,sig] = t.split(".");
  if(!exp || !sig || +exp < now()) return false;
  return safeEq(sig, await hmac(await secretOf(env), "admin."+exp));
}
async function throttle(env, ip){
  await env.DB.prepare("DELETE FROM attempts WHERE ts<?").bind(now()-900000).run();
  return (await env.DB.prepare("SELECT COUNT(*) c FROM attempts WHERE ip=?").bind(ip).first("c")) >= 8;
}
const fail = (env, ip) => env.DB.prepare("INSERT INTO attempts(ip,ts) VALUES(?,?)").bind(ip, now()).run();
async function login(req, env){
  if(!(await hasPassword(env))) return J({error:"Admin is not set up yet.", needsSetup:true}, 409);
  const ip = req.headers.get("cf-connecting-ip") || "x", b = await req.json().catch(() => ({}));
  if(await throttle(env, ip)) return J({error:"Too many attempts. Try again in 15 minutes."}, 429);
  if(!(await checkPw(env, String(b.password||"")))){ await fail(env, ip); return J({error:"Wrong password"}, 401); }
  await env.DB.prepare("DELETE FROM attempts WHERE ip=?").bind(ip).run();
  return J({token: await mkToken(env)});
}
async function setup(req, env){
  if(await hasPassword(env)) return J({error:"Admin is already set up."}, 409);
  const ip = req.headers.get("cf-connecting-ip") || "x", b = await req.json().catch(() => ({}));
  if(await throttle(env, ip)) return J({error:"Too many attempts. Try again in 15 minutes."}, 429);
  if(!safeEq(await hmac("c", String(b.code||"")), await hmac("c", env.SETUP_CODE || SETUP_CODE_DEFAULT))){ await fail(env, ip); return J({error:"Wrong setup code"}, 401); }
  const pw = String(b.password||"");
  if(pw.length < 10) return J({error:"Use at least 10 characters"}, 400);
  await setPw(env, pw);
  return J({token: await mkToken(env)});
}

/* ---------- public ---------- */
const pubProduct = p => { const {cost, ...r} = p; return r; };
async function bootstrap(env){
  const [pr, st] = await Promise.all([
    env.DB.prepare("SELECT data FROM products WHERE published=1 ORDER BY pos, rowid").all(),
    env.DB.prepare("SELECT k,v FROM settings").all()]);
  const site = {}; st.results.forEach(r => site[r.k] = r.v);
  return J({products: pr.results.map(r => pubProduct(JSON.parse(r.data))), site}, 200, {"cache-control":"public, max-age=15"});
}
const TYPES = ["visit","view_item","add_to_cart","send_order"];
async function track(req, env){
  const b = await req.json().catch(() => null);
  if(!b || !TYPES.includes(b.type)) return J({ok:false}, 400);
  const vid = str(b.vid,40).replace(/[^\w-]/g,""); if(!vid) return J({ok:false}, 400);
  const src = str(b.src,30).toLowerCase().replace(/[^a-z0-9._-]/g,"");
  await env.DB.prepare("INSERT INTO events(ts,day,vid,type,src,label) VALUES(?,?,?,?,?,?)").bind(now(), dayOf(now()), vid, b.type, src, str(b.label,80)).run();
  return J({ok:true});
}
async function order(req, env){
  const ip = req.headers.get("cf-connecting-ip") || "x", b = await req.json().catch(() => null);
  if(!b) return J({error:"Bad request"}, 400);
  const name = str(b.name,80), phone = String(b.phone||"").replace(/[^\d+]/g,"").slice(0,20), addr = str(b.address,200);
  if(name.length < 2 || phone.replace(/\D/g,"").length < 10) return J({error:"Name and phone are required"}, 400);
  const items = (Array.isArray(b.items) ? b.items : []).slice(0,30);
  if(!items.length) return J({error:"No items"}, 400);
  const recent = await env.DB.prepare("SELECT COUNT(*) c FROM orders WHERE ip=? AND ts>?").bind(ip, now()-3600000).first("c");
  if(recent >= 15) return J({error:"Too many orders. Please try later."}, 429);
  const all = await env.DB.prepare("SELECT id,data FROM products").all(), map = {};
  all.results.forEach(r => { try{ map[r.id] = JSON.parse(r.data); }catch(e){} });
  let sub = 0;
  const clean = items.map(i => {
    const q = Math.max(1, Math.min(20, Math.round(+i.qty || 1))), p = map[String(i.id)];
    const price = p ? ((p.salePrice > 0 && p.salePrice < p.price) ? p.salePrice : p.price) : num(i.price);
    sub += price*q;
    return {id:str(i.id,60), name:str(i.name || (p && p.name), 80), price, qty:q, size:str(i.size,10), color:str(i.color,30), sample:!p};
  });
  let ref = /^AW-\d{6}-[A-Z0-9]{4}$/.test(String(b.ref||"")) ? b.ref : "AW-"+dayOf(now()).slice(2).replace(/-/g,"")+"-"+rand(4).toUpperCase();
  const r = await env.DB.prepare("INSERT OR IGNORE INTO orders(ref,ts,ip,name,phone,address,items,subtotal) VALUES(?,?,?,?,?,?,?,?)").bind(ref, now(), ip, name, phone, addr, JSON.stringify(clean), sub).run();
  return J({ok:true, ref, duplicate: r.meta.changes === 0});
}
async function subscribe(req, env){
  const b = await req.json().catch(() => null), email = str(b && b.email,120).toLowerCase();
  if(!b || b.consent !== true || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return J({error:"Valid email and consent required"}, 400);
  await env.DB.prepare("INSERT INTO subs(email,name,ts,consent,unsub) VALUES(?,?,?,1,0) ON CONFLICT(email) DO UPDATE SET name=excluded.name, ts=excluded.ts, consent=1, unsub=0").bind(email, str(b.name,80), now()).run();
  return J({ok:true});
}
async function img(env, id, req){
  if(!/^[0-9a-f]{12}$/.test(id)) return J({error:"Not found"}, 404);
  const cache = typeof caches !== "undefined" ? caches.default : null;
  if(cache){ const hit = await cache.match(req); if(hit) return hit; }
  const r = await env.DB.prepare("SELECT type,b64 FROM images WHERE id=?").bind(id).first();
  if(!r) return J({error:"Not found"}, 404);
  const bin = atob(r.b64), u = new Uint8Array(bin.length); for(let i=0;i<bin.length;i++) u[i] = bin.charCodeAt(i);
  const res = new Response(u, {headers:{"content-type":r.type, "cache-control":"public, max-age=31536000, immutable", "x-content-type-options":"nosniff"}});
  if(cache) await cache.put(req, res.clone());
  return res;
}

/* ---------- admin ---------- */
function cleanProduct(b, id){
  const arr = (v,n,m) => (Array.isArray(v) ? v : []).map(x => str(x,n)).filter(Boolean).slice(0,m);
  return {id, sku:str(b.sku,30), name:str(b.name,80), cat:CATS.includes(b.cat) ? b.cat : CATS[0],
    collections:arr(b.collections,20,5).filter(c => COLS.includes(c)), price:num(b.price), salePrice:num(b.salePrice), cost:num(b.cost),
    desc:str(b.desc,600), colors:arr(b.colors,30,12), sizes:arr(b.sizes,10,20), images:arr(b.images,12,3).filter(x => /^[0-9a-f]{12}$/.test(x)),
    stock:b.stock !== false, published:b.published === true, isNew:!!b.isNew, best:!!b.best};
}
async function admin(req, env, url, path){
  const m = req.method, db = env.DB, q = (s, ...a) => db.prepare(s).bind(...a);
  const body = async () => (await req.json().catch(() => null)) || {};
  if(path === "products" && m === "GET"){
    const r = await db.prepare("SELECT data,pos FROM products ORDER BY pos, rowid").all();
    return J({products:r.results.map(x => ({...JSON.parse(x.data), pos:x.pos}))});
  }
  if(path === "products" && m === "POST"){
    const b = await body(), name = str(b.name,80);
    if(!name || !(+b.price > 0)) return J({error:"A name and a price are required"}, 400);
    let id = str(b.id,60).replace(/[^a-z0-9-]/g,"");
    const isNew = !id; if(isNew) id = (slug(name) || "product")+"-"+rand(3);
    const p = cleanProduct(b, id);
    const pos = isNew ? ((await db.prepare("SELECT COALESCE(MAX(pos),0)+1 n FROM products").first("n")) || 1) : 0;
    await q("INSERT INTO products(id,data,pos,published,updated) VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data, published=excluded.published, updated=excluded.updated", id, JSON.stringify(p), pos, p.published ? 1 : 0, now()).run();
    return J({ok:true, product:p});
  }
  if(path.startsWith("products/") && m === "DELETE"){ await q("DELETE FROM products WHERE id=?", path.slice(9)).run(); return J({ok:true}); }
  if(path === "products/move" && m === "POST"){
    const b = await body(), r = (await db.prepare("SELECT id FROM products ORDER BY pos, rowid").all()).results.map(x => x.id);
    const i = r.indexOf(b.id), j = i + (b.dir < 0 ? -1 : 1);
    if(i < 0 || j < 0 || j >= r.length) return J({ok:true});
    [r[i], r[j]] = [r[j], r[i]];
    await db.batch(r.map((id, k) => q("UPDATE products SET pos=? WHERE id=?", k+1, id)));
    return J({ok:true});
  }
  if(path === "image" && m === "POST"){
    const ct = (req.headers.get("content-type")||"").split(";")[0];
    if(!/^image\/(webp|jpeg|png)$/.test(ct)) return J({error:"Only WebP, JPEG or PNG images"}, 400);
    const buf = new Uint8Array(await req.arrayBuffer());
    if(buf.length > 800000) return J({error:"Image is too large (max 800 KB after compression)"}, 413);
    let s = ""; for(let i=0;i<buf.length;i+=0x8000) s += String.fromCharCode.apply(null, buf.subarray(i, i+0x8000));
    const id = rand(12);
    await q("INSERT INTO images(id,type,b64,ts) VALUES(?,?,?,?)", id, ct, btoa(s), now()).run();
    return J({ok:true, id});
  }
  if(path === "orders" && m === "GET"){
    const r = await db.prepare("SELECT ref,ts,name,phone,address,items,subtotal,delivery,pay,status,notes FROM orders ORDER BY ts DESC LIMIT 200").all();
    return J({orders:r.results.map(o => ({...o, items:JSON.parse(o.items||"[]")}))});
  }
  if(path.startsWith("orders/") && m === "PATCH"){
    const ref = path.slice(7), b = await body(), sets = [], vals = [];
    if(PAY.includes(b.pay)){ sets.push("pay=?"); vals.push(b.pay); }
    if(STATUS.includes(b.status)){ sets.push("status=?"); vals.push(b.status); }
    if(b.delivery != null){ sets.push("delivery=?"); vals.push(num(b.delivery)); }
    if(b.notes != null){ sets.push("notes=?"); vals.push(str(b.notes,500)); }
    if(!sets.length) return J({error:"Nothing to update"}, 400);
    await q("UPDATE orders SET "+sets.join(",")+" WHERE ref=?", ...vals, ref).run();
    return J({ok:true});
  }
  if(path.startsWith("orders/") && m === "DELETE"){ await q("DELETE FROM orders WHERE ref=?", path.slice(7)).run(); return J({ok:true}); }
  if(path === "expenses" && m === "GET"){ return J({expenses:(await db.prepare("SELECT id,day,cat,amount,note FROM expenses ORDER BY day DESC, id DESC LIMIT 300").all()).results}); }
  if(path === "expenses" && m === "POST"){
    const b = await body(); if(!(+b.amount > 0)) return J({error:"Amount required"}, 400);
    await q("INSERT INTO expenses(day,cat,amount,note) VALUES(?,?,?,?)", /^\d{4}-\d{2}-\d{2}$/.test(b.day) ? b.day : dayOf(now()), EXP_CATS.includes(b.cat) ? b.cat : "Other", num(b.amount), str(b.note,120)).run();
    return J({ok:true});
  }
  if(path.startsWith("expenses/") && m === "DELETE"){ await q("DELETE FROM expenses WHERE id=?", +path.slice(9)).run(); return J({ok:true}); }
  if(path === "settings" && m === "GET"){ const r = await db.prepare("SELECT k,v FROM settings").all(), o = {}; r.results.forEach(x => o[x.k] = x.v); return J({settings:o}); }
  if(path === "settings" && m === "POST"){
    const b = await body(), st = [];
    for(const k of SET_KEYS) if(k in b){
      const v = str(b[k], 120);
      st.push(v ? q("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", k, v) : q("DELETE FROM settings WHERE k=?", k));
    }
    if(st.length) await db.batch(st);
    return J({ok:true});
  }
  if(path === "contacts" && m === "GET"){
    const s = await db.prepare("SELECT email,name,ts,consent,unsub FROM subs ORDER BY ts DESC LIMIT 500").all();
    const o = await db.prepare("SELECT name,phone,MAX(ts) ts,COUNT(*) n FROM orders GROUP BY phone ORDER BY ts DESC LIMIT 500").all();
    return J({subs:s.results, buyers:o.results});
  }
  if(path === "contacts/unsub" && m === "POST"){ const b = await body(); await q("UPDATE subs SET unsub=? WHERE email=?", b.unsub ? 1 : 0, str(b.email,120).toLowerCase()).run(); return J({ok:true}); }
  if(path === "password" && m === "POST"){
    const b = await body();
    if(pwOf(env)) return J({error:"Your password is set in Cloudflare settings. Change it there."}, 400);
    if(!(await checkPw(env, String(b.current||"")))) return J({error:"Current password is wrong"}, 401);
    const np = String(b.next||""); if(np.length < 10) return J({error:"Use at least 10 characters"}, 400);
    await setPw(env, np); return J({ok:true, token: await mkToken(env)});
  }
  if(path === "summary" && m === "GET") return summary(env, Math.max(1, Math.min(365, +url.searchParams.get("days") || 30)));
  return J({error:"Not found"}, 404);
}
async function summary(env, days){
  const db = env.DB, since = now() - days*86400000, one = async (s, ...a) => await db.prepare(s).bind(...a).first("c");
  const [visitors, viewers, adders, senders, visits] = await Promise.all([
    one("SELECT COUNT(DISTINCT vid) c FROM events WHERE ts>=?", since),
    one("SELECT COUNT(DISTINCT vid) c FROM events WHERE type='view_item' AND ts>=?", since),
    one("SELECT COUNT(DISTINCT vid) c FROM events WHERE type='add_to_cart' AND ts>=?", since),
    one("SELECT COUNT(DISTINCT vid) c FROM events WHERE type='send_order' AND ts>=?", since),
    one("SELECT COUNT(*) c FROM events WHERE type='visit' AND ts>=?", since)]);
  const all = async (s, ...a) => (await db.prepare(s).bind(...a).all()).results;
  const [sources, topViewed, topAdded, daily, sends, ordersR, exps, prods, waiting] = await Promise.all([
    all("SELECT COALESCE(NULLIF(src,''),'direct') s, COUNT(DISTINCT vid) c FROM events WHERE type='visit' AND ts>=? GROUP BY s ORDER BY c DESC LIMIT 10", since),
    all("SELECT label, COUNT(*) c FROM events WHERE type='view_item' AND ts>=? GROUP BY label ORDER BY c DESC LIMIT 8", since),
    all("SELECT label, COUNT(*) c FROM events WHERE type='add_to_cart' AND ts>=? GROUP BY label ORDER BY c DESC LIMIT 8", since),
    all("SELECT day, COUNT(DISTINCT vid) v FROM events WHERE ts>=? GROUP BY day ORDER BY day", since),
    all("SELECT day, COUNT(DISTINCT vid) s FROM events WHERE type='send_order' AND ts>=? GROUP BY day", since),
    all("SELECT items,subtotal,delivery,pay,status FROM orders WHERE ts>=?", since),
    all("SELECT cat, SUM(amount) a FROM expenses WHERE day>=? GROUP BY cat", dayOf(since)),
    all("SELECT id,data FROM products"),
    one("SELECT COUNT(*) c FROM orders WHERE status='Pending confirmation' OR pay='Awaiting verification'")]);
  const cost = {}; prods.forEach(r => { try{ const p = JSON.parse(r.data); cost[r.id] = +p.cost || 0; }catch(e){} });
  let revenue = 0, delivery = 0, cogs = 0, missing = 0, sent = ordersR.length, verified = 0;
  ordersR.forEach(o => {
    if(o.pay !== "Verified" || o.status === "Cancelled") return;
    verified++; revenue += o.subtotal; delivery += o.delivery || 0;
    JSON.parse(o.items || "[]").forEach(i => { const c = cost[i.id]; if(c > 0) cogs += c*i.qty; else missing++; });
  });
  const expenses = exps.reduce((s, e) => s + e.a, 0);
  return J({days, visitors, visits, viewers, adders, senders, conversion: visitors ? senders/visitors : 0, sources, topViewed, topAdded, daily, sends,
    finance:{orders:sent, verified, revenue, delivery, cogs, expenses, estProfit: revenue - cogs - expenses, missingCosts: missing, expensesByCat: exps}, waiting});
}

export default {
  async fetch(req, env){
    const url = new URL(req.url), p = url.pathname;
    if(!p.startsWith("/api/")) return env.ASSETS.fetch(req);
    if(p === "/api/health") return J({worker:true, database:!!env.DB, assets:!!env.ASSETS, adminPasswordFound:!!pwOf(env), adminSetUpInDatabase:await (async()=>{ try{ await init(env); return !!(await authGet(env,"hash")); }catch(e){ return false; } })(), settingNamesSeen:Object.keys(env)});
    try{
      await init(env);
      const m = req.method;
      if(p === "/api/bootstrap" && m === "GET") return await bootstrap(env);
      if(p === "/api/track" && m === "POST") return await track(req, env);
      if(p === "/api/order" && m === "POST") return await order(req, env);
      if(p === "/api/subscribe" && m === "POST") return await subscribe(req, env);
      if(p.startsWith("/api/img/") && m === "GET") return await img(env, p.slice(9), req);
      if(p === "/api/login" && m === "POST") return await login(req, env);
      if(p === "/api/setup-status" && m === "GET") return J({needsSetup: !(await hasPassword(env))});
      if(p === "/api/setup" && m === "POST") return await setup(req, env);
      if(p.startsWith("/api/admin/")){
        if(!(await hasPassword(env))) return J({error:"Admin is not set up yet. Open /admin to set a password."}, 503);
        if(!(await okToken(env, req))) return J({error:"Unauthorized"}, 401);
        return await admin(req, env, url, p.slice(11));
      }
      return J({error:"Not found"}, 404);
    }catch(e){ return J({error:"Server error"}, 500); }
  }
};
