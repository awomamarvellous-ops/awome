// AWOMÉ backend (Cloudflare Worker + D1). Needs only the D1 binding "DB" and the static-assets binding "ASSETS".
const GROUPS = {
  "Footwear":["Sneakers","Loafers","Casual Shoes","Formal Shoes","Sandals & Slides","Boots"],
  "Bags":["Tote Bags","Crossbody Bags","Backpacks","Bags"],
  "Accessories":["Belts","Watches","Wallets & Cardholders","Sunglasses","Caps & Hats","Accessories"]};
const CATS = Object.values(GROUPS).flat();
const COLS = ["campus","city","corporate","outside","everywhere"];
const GENDERS = ["men","women","unisex"];
const PAY = ["Unpaid","Awaiting verification","Verified","Refunded"];
const STATUS = ["Pending confirmation","Awaiting payment","Processing","Dispatched","Delivered","Cancelled"];
const EXP_CATS = ["Travel","Packaging","Stock / Materials","Ads","Delivery cost","Other"];
const SETUP_CODE_DEFAULT = "AW-NCYE-V4CQ-6VNY";
const ITER = 20000, SESSION_MS = 24*3600000;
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
  "CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT UNIQUE, role TEXT, hash TEXT, totp TEXT, totp_on INTEGER DEFAULT 0, totp_last INTEGER DEFAULT 0, disabled INTEGER DEFAULT 0, fails INTEGER DEFAULT 0, locked_until INTEGER DEFAULT 0, created INTEGER, last INTEGER)",
  "CREATE TABLE IF NOT EXISTS sessions(h TEXT PRIMARY KEY, uid TEXT, exp INTEGER, ip TEXT, ua TEXT, ts INTEGER)",
  "CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, who TEXT, action TEXT, detail TEXT)",
  "CREATE INDEX IF NOT EXISTS ev_ts ON events(ts, type)"
];
const SEC = {"x-content-type-options":"nosniff","referrer-policy":"strict-origin-when-cross-origin","x-frame-options":"DENY"};
const J = (d, s = 200, h = {}) => new Response(JSON.stringify(d), {status:s, headers:{"content-type":"application/json","cache-control":"no-store", ...SEC, ...h}});
const now = () => Date.now();
const dayOf = t => new Date(t + 3600000).toISOString().slice(0,10);
const str = (v, n) => String(v == null ? "" : v).trim().slice(0, n);
const num = v => Math.max(0, Math.round(+v || 0));
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2,"0")).join("");
const rand = n => hex(crypto.getRandomValues(new Uint8Array(Math.ceil(n/2)))).slice(0, n);
const slug = s => String(s).toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g,"").replace(/[^a-z0-9]+/g,"-").replace(/^-+|-+$/g,"").slice(0,40);
const ipOf = req => req.headers.get("cf-connecting-ip") || "x";
let ready = false;
async function init(env){
  if(ready) return;
  await env.DB.batch(SCHEMA.map(s => env.DB.prepare(s)));
  for(const a of ["ALTER TABLE orders ADD COLUMN channel TEXT","ALTER TABLE subs ADD COLUMN phone TEXT"]){ try{ await env.DB.prepare(a).run(); }catch(e){} }
  ready = true;
}

/* ---------- crypto / auth ---------- */
const enc = new TextEncoder();
async function hmac(key, msg){
  const k = await crypto.subtle.importKey("raw", enc.encode(key), {name:"HMAC", hash:"SHA-256"}, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", k, enc.encode(msg)));
}
const safeEq = (a,b) => { a = String(a); b = String(b); if(a.length !== b.length) return false; let r = 0; for(let i=0;i<a.length;i++) r |= a.charCodeAt(i)^b.charCodeAt(i); return r === 0; };
async function pbkdf2(pw, salt, iter){
  const k = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({name:"PBKDF2", hash:"SHA-256", salt:enc.encode(salt), iterations:iter}, k, 256));
}
async function hashPw(pw){ const salt = rand(16); return "p1$"+ITER+"$"+salt+"$"+await pbkdf2(pw, salt, ITER); }
async function verifyPw(pw, stored){
  const [t,a,b,c] = String(stored||"").split("$");
  if(t === "p1") return safeEq(await pbkdf2(pw, b, +a), c);
  if(t === "h1") return safeEq(await hmac(a, pw), b);
  return false;
}
const sha = async s => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const strongPw = pw => String(pw).length >= 12 && new Set(String(pw)).size >= 5;
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function b32enc(bytes){ let bits = 0, val = 0, out = ""; for(const b of bytes){ val = (val<<8)|b; bits += 8; while(bits >= 5){ out += B32[(val>>>(bits-5))&31]; bits -= 5; } val &= (1<<bits)-1; } if(bits) out += B32[(val<<(5-bits))&31]; return out; }
function b32dec(s){ let bits = 0, val = 0; const out = []; for(const c of String(s).toUpperCase().replace(/=+$/,"")){ const i = B32.indexOf(c); if(i < 0) continue; val = (val<<5)|i; bits += 5; if(bits >= 8){ out.push((val>>>(bits-8))&255); bits -= 8; val &= (1<<bits)-1; } } return new Uint8Array(out); }
async function totpAt(secret, step){
  const k = await crypto.subtle.importKey("raw", b32dec(secret), {name:"HMAC", hash:"SHA-1"}, false, ["sign"]);
  const msg = new Uint8Array(8); let s = step; for(let i=7;i>=0;i--){ msg[i] = s & 255; s = Math.floor(s/256); }
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", k, msg)), o = h[19] & 15;
  return String((((h[o]&127)<<24)|(h[o+1]<<16)|(h[o+2]<<8)|h[o+3]) % 1000000).padStart(6,"0");
}
async function totpOk(env, u, code){
  if(!u.totp || !/^\d{6}$/.test(String(code).trim())) return false;
  const cur = Math.floor(now()/30000);
  for(const d of [-1,0,1]){
    if(cur+d <= (u.totp_last||0)) continue;
    if(safeEq(await totpAt(u.totp, cur+d), String(code).trim())){ await env.DB.prepare("UPDATE users SET totp_last=? WHERE id=?").bind(cur+d, u.id).run(); return true; }
  }
  return false;
}
const audit = (env, who, action, detail) => env.DB.prepare("INSERT INTO audit(ts,who,action,detail) VALUES(?,?,?,?)").bind(now(), str(who,40), str(action,40), str(detail,200)).run().catch(() => {});
const authGet = (env, k) => env.DB.prepare("SELECT v FROM auth WHERE k=?").bind(k).first("v");
const authSet = (env, k, v) => env.DB.prepare("INSERT INTO auth(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(k, v).run();
async function throttle(env, ip){
  await env.DB.prepare("DELETE FROM attempts WHERE ts<?").bind(now()-900000).run();
  return (await env.DB.prepare("SELECT COUNT(*) c FROM attempts WHERE ip=?").bind(ip).first("c")) >= 8;
}
const failIp = (env, ip) => env.DB.prepare("INSERT INTO attempts(ip,ts) VALUES(?,?)").bind(ip, now()).run();
async function needsSetup(env){
  const c = await env.DB.prepare("SELECT COUNT(*) c FROM users").first("c");
  return c === 0 && !(await authGet(env, "hash"));
}
async function newSession(env, u, req){
  const sid = rand(48);
  await env.DB.prepare("DELETE FROM sessions WHERE exp<?").bind(now()).run();
  await env.DB.prepare("INSERT INTO sessions(h,uid,exp,ip,ua,ts) VALUES(?,?,?,?,?,?)").bind(await sha(sid), u.id, now()+SESSION_MS, ipOf(req), str(req.headers.get("user-agent"),120), now()).run();
  return sid;
}
async function authUser(env, req){
  const t = (req.headers.get("authorization")||"").replace(/^Bearer /,"");
  if(t.length < 40) return null;
  const r = await env.DB.prepare("SELECT s.exp, u.id, u.username, u.role, u.disabled, u.totp_on FROM sessions s JOIN users u ON u.id=s.uid WHERE s.h=?").bind(await sha(t)).first();
  return (!r || r.exp < now() || r.disabled) ? null : {...r, token:t};
}
async function login(req, env){
  const ip = ipOf(req), b = await req.json().catch(() => ({}));
  if(await needsSetup(env)) return J({error:"Admin is not set up yet.", needsSetup:true}, 409);
  if(await throttle(env, ip)) return J({error:"Too many attempts. Try again in 15 minutes."}, 429);
  const uname = str(b.username || "owner", 40).toLowerCase(), pw = String(b.password||"");
  let u = await env.DB.prepare("SELECT * FROM users WHERE username=?").bind(uname).first(), legacy = false;
  if(!u && uname === "owner" && (await env.DB.prepare("SELECT COUNT(*) c FROM users").first("c")) === 0){
    const h = await authGet(env, "hash"), s = await authGet(env, "salt");
    if(h){ u = {id:"u_owner", username:"owner", role:"owner", hash:"h1$"+s+"$"+h, totp_on:0, disabled:0, fails:0, locked_until:0}; legacy = true; }
  }
  const generic = () => J({error:"Wrong username or password"}, 401);
  if(!u || u.disabled){ await pbkdf2(pw, "dummy", ITER); await failIp(env, ip); return generic(); }
  if(u.locked_until > now()) return J({error:"This account is locked for a few minutes after too many wrong tries."}, 429);
  const bad = async () => { const f = (u.fails||0)+1; if(!legacy) await env.DB.prepare("UPDATE users SET fails=?, locked_until=? WHERE id=?").bind(f >= 5 ? 0 : f, f >= 5 ? now()+900000 : 0, u.id).run(); await failIp(env, ip); await audit(env, uname, "login-failed", ip); };
  if(!(await verifyPw(pw, u.hash))){ await bad(); return generic(); }
  if(u.totp_on){
    if(!b.code) return J({error:"Enter the 6-digit code from your authenticator app.", need2fa:true}, 401);
    if(!(await totpOk(env, u, b.code))){ await bad(); return J({error:"Wrong code", need2fa:true}, 401); }
  }
  const nh = await hashPw(pw);
  if(legacy) await env.DB.prepare("INSERT INTO users(id,username,role,hash,created,last) VALUES(?,?,?,?,?,?)").bind(u.id, "owner", "owner", nh, now(), now()).run();
  else await env.DB.prepare("UPDATE users SET hash=CASE WHEN hash LIKE 'p1$%' THEN hash ELSE ? END, fails=0, locked_until=0, last=? WHERE id=?").bind(nh, now(), u.id).run();
  await env.DB.prepare("DELETE FROM attempts WHERE ip=?").bind(ip).run();
  await audit(env, uname, "login", ip);
  return J({token: await newSession(env, u, req), user:{username:u.username, role:u.role}});
}
async function setup(req, env){
  if(!(await needsSetup(env))) return J({error:"Admin is already set up."}, 409);
  const ip = ipOf(req), b = await req.json().catch(() => ({}));
  if(await throttle(env, ip)) return J({error:"Too many attempts. Try again in 15 minutes."}, 429);
  if(!safeEq(await hmac("c", String(b.code||"")), await hmac("c", env.SETUP_CODE || SETUP_CODE_DEFAULT))){ await failIp(env, ip); return J({error:"Wrong setup code"}, 401); }
  if(!strongPw(b.password)) return J({error:"Use at least 12 characters, not all the same."}, 400);
  const u = {id:"u_owner", username:"owner", role:"owner"};
  await env.DB.prepare("INSERT INTO users(id,username,role,hash,created,last) VALUES(?,?,?,?,?,?)").bind(u.id, "owner", "owner", await hashPw(b.password), now(), now()).run();
  await audit(env, "owner", "setup", ip);
  return J({token: await newSession(env, u, req), user:{username:"owner", role:"owner"}});
}

/* ---------- notifications (Telegram) ---------- */
const tgApi = env => env.TG_API || "https://api.telegram.org";
async function tgCall(env, token, method, body){
  const r = await fetch(tgApi(env)+"/bot"+token+"/"+method, {method:"POST", headers:{"content-type":"application/json"}, body:JSON.stringify(body||{})});
  const d = await r.json().catch(() => ({})); return {ok:!!(r.ok && d.ok), d};
}
async function notifyOwner(env, text){
  try{ const t = await authGet(env, "tg_token"), c = await authGet(env, "tg_chat"); if(t && c) await tgCall(env, t, "sendMessage", {chat_id:c, text, disable_web_page_preview:true}); }catch(e){}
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
async function order(req, env, ctx, origin){
  const ip = ipOf(req), b = await req.json().catch(() => null);
  if(!b) return J({error:"Bad request"}, 400);
  const name = str(b.name,80) || "WhatsApp customer", pd = String(b.phone||"").replace(/[^\d+]/g,"").slice(0,20), phone = pd.replace(/\D/g,"").length >= 10 ? pd : "", addr = str(b.address,200);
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
  const ref = /^AW-\d{6}-[A-Z0-9]{4}$/.test(String(b.ref||"")) ? b.ref : "AW-"+dayOf(now()).slice(2).replace(/-/g,"")+"-"+rand(4).toUpperCase();
  const channel = b.channel === "buynow" ? "buynow" : "bag";
  const r = await env.DB.prepare("INSERT OR IGNORE INTO orders(ref,ts,ip,name,phone,address,items,subtotal,channel) VALUES(?,?,?,?,?,?,?,?,?)").bind(ref, now(), ip, name, phone, addr, JSON.stringify(clean), sub, channel).run();
  const dup = r.meta.changes === 0;
  if(!dup){
    const lines = clean.map(i => "• "+i.name+(i.size||i.color?" ("+[i.size?"Size "+i.size:"",i.color].filter(Boolean).join(", ")+")":"")+" x"+i.qty+" = ₦"+(i.price*i.qty).toLocaleString()).join("\n");
    const msg = "🛍 NEW ORDER "+ref+(channel==="buynow"?" (Buy now)":"")+"\n"+name+(phone?" · "+phone:"")+"\n\n"+lines+"\n\nSubtotal: ₦"+sub.toLocaleString()+(addr?"\nLocation: "+addr:"")+"\n\n⏳ Needs your approval: confirm availability, delivery and payment.\nOpen: "+origin+"/admin"+(phone?"\nWhatsApp: https://wa.me/"+phone.replace(/\D/g,""):"");
    ctx.waitUntil(notifyOwner(env, msg));
  }
  return J({ok:true, ref, duplicate:dup});
}
async function subscribe(req, env){
  const b = await req.json().catch(() => null), email = str(b && b.email,120).toLowerCase();
  if(!b || b.consent !== true || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return J({error:"Valid email and consent required"}, 400);
  const ph = String(b.phone||"").replace(/[^\d+]/g,"").slice(0,20);
  await env.DB.prepare("INSERT INTO subs(email,name,ts,consent,unsub,phone) VALUES(?,?,?,1,0,?) ON CONFLICT(email) DO UPDATE SET name=excluded.name, ts=excluded.ts, consent=1, unsub=0, phone=excluded.phone").bind(email, str(b.name,80), now(), ph).run();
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
  const ids = v => arr(v,12,3).filter(x => /^[0-9a-f]{12}$/.test(x));
  const colors = arr(b.colors,30,12), ci = {};
  if(b.colorImages && typeof b.colorImages === "object") for(const c of colors){ const l = ids(b.colorImages[c]); if(l.length) ci[c] = l; }
  return {id, sku:str(b.sku,30), name:str(b.name,80), cat:CATS.includes(b.cat) ? b.cat : CATS[0], gender:GENDERS.includes(b.gender) ? b.gender : "unisex",
    collections:arr(b.collections,20,5).filter(c => COLS.includes(c)), price:num(b.price), salePrice:num(b.salePrice), cost:num(b.cost),
    desc:str(b.desc,600), colors, colorImages:ci, sizes:arr(b.sizes,10,20), images:ids(b.images),
    stock:b.stock !== false, published:b.published === true, isNew:!!b.isNew, best:!!b.best};
}
const STAFF_OK = ["products:GET","products:POST","products/move:POST","image:POST","orders:GET","me:GET","password:POST","logout:POST","logout-all:POST","2fa/start:POST","2fa/enable:POST","2fa/disable:POST"];
const allowed = (role, path, m) => role === "owner" || STAFF_OK.includes(path+":"+m) || (path.startsWith("orders/") && m === "PATCH");
async function admin(req, env, url, path, me){
  const m = req.method, db = env.DB, q = (s, ...a) => db.prepare(s).bind(...a);
  const body = async () => (await req.json().catch(() => null)) || {};
  const owner = me.role === "owner";
  if(path === "me" && m === "GET") return J({username:me.username, role:me.role, totp:!!me.totp_on});
  if(path === "logout" && m === "POST"){ await q("DELETE FROM sessions WHERE h=?", await sha(me.token)).run(); await audit(env, me.username, "logout", ""); return J({ok:true}); }
  if(path === "logout-all" && m === "POST"){ await q("DELETE FROM sessions WHERE uid=?", me.id).run(); await audit(env, me.username, "logout-all", ""); return J({ok:true}); }
  if(path === "password" && m === "POST"){
    const b = await body(), u = await q("SELECT * FROM users WHERE id=?", me.id).first();
    if(!(await verifyPw(String(b.current||""), u.hash))) return J({error:"Current password is wrong"}, 401);
    if(!strongPw(b.next)) return J({error:"Use at least 12 characters, not all the same."}, 400);
    await q("UPDATE users SET hash=? WHERE id=?", await hashPw(b.next), me.id).run();
    await q("DELETE FROM sessions WHERE uid=? AND h<>?", me.id, await sha(me.token)).run();
    await audit(env, me.username, "password-changed", ""); return J({ok:true});
  }
  if(path === "2fa/start" && m === "POST"){
    const secret = b32enc(crypto.getRandomValues(new Uint8Array(20)));
    await q("UPDATE users SET totp=?, totp_on=0, totp_last=0 WHERE id=?", secret, me.id).run();
    return J({secret, uri:"otpauth://totp/AWOME:"+encodeURIComponent(me.username)+"?secret="+secret+"&issuer=AWOME"});
  }
  if(path === "2fa/enable" && m === "POST"){
    const b = await body(), u = await q("SELECT * FROM users WHERE id=?", me.id).first();
    if(!(await totpOk(env, u, b.code))) return J({error:"That code is not right. Check the time on your phone and try again."}, 400);
    await q("UPDATE users SET totp_on=1 WHERE id=?", me.id).run(); await audit(env, me.username, "2fa-on", ""); return J({ok:true});
  }
  if(path === "2fa/disable" && m === "POST"){
    const b = await body(), u = await q("SELECT * FROM users WHERE id=?", me.id).first();
    if(!(await verifyPw(String(b.password||""), u.hash)) || !(await totpOk(env, u, b.code))) return J({error:"Password or code is wrong"}, 401);
    await q("UPDATE users SET totp=NULL, totp_on=0 WHERE id=?", me.id).run(); await audit(env, me.username, "2fa-off", ""); return J({ok:true});
  }
  if(path === "products" && m === "GET"){
    const r = await db.prepare("SELECT data,pos FROM products ORDER BY pos, rowid").all();
    return J({products:r.results.map(x => { const p = {...JSON.parse(x.data), pos:x.pos}; if(!owner) delete p.cost; return p; })});
  }
  if(path === "products" && m === "POST"){
    const b = await body(), name = str(b.name,80);
    if(!name || !(+b.price > 0)) return J({error:"A name and a price are required"}, 400);
    let id = str(b.id,60).replace(/[^a-z0-9-]/g,"");
    const isNew = !id; if(isNew) id = (slug(name) || "product")+"-"+rand(3);
    const p = cleanProduct(b, id);
    if(!owner){ const old = await q("SELECT data FROM products WHERE id=?", id).first("data"); p.cost = old ? (+JSON.parse(old).cost || 0) : 0; }
    const pos = isNew ? ((await db.prepare("SELECT COALESCE(MAX(pos),0)+1 n FROM products").first("n")) || 1) : 0;
    await q("INSERT INTO products(id,data,pos,published,updated) VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data, published=excluded.published, updated=excluded.updated", id, JSON.stringify(p), pos, p.published ? 1 : 0, now()).run();
    await audit(env, me.username, isNew ? "product-created" : "product-edited", p.name);
    return J({ok:true, product:owner ? p : pubProduct(p)});
  }
  if(path.startsWith("products/") && m === "DELETE"){ await q("DELETE FROM products WHERE id=?", path.slice(9)).run(); await audit(env, me.username, "product-deleted", path.slice(9)); return J({ok:true}); }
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
    const r = await db.prepare("SELECT ref,ts,name,phone,address,items,subtotal,delivery,pay,status,notes,channel FROM orders ORDER BY ts DESC LIMIT 200").all();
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
    await audit(env, me.username, "order-updated", ref+" "+[b.pay,b.status].filter(Boolean).join(" / "));
    return J({ok:true});
  }
  if(path.startsWith("orders/") && m === "DELETE"){ await q("DELETE FROM orders WHERE ref=?", path.slice(7)).run(); await audit(env, me.username, "order-deleted", path.slice(7)); return J({ok:true}); }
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
    for(const k of Object.keys(b)) if(["phone","email","insta","showSamples"].includes(k) || /^img_[a-z0-9-]{2,40}$/.test(k)){
      const v = str(b[k], 120);
      st.push(v ? q("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", k, v) : q("DELETE FROM settings WHERE k=?", k));
    }
    if(st.length){ await db.batch(st); await audit(env, me.username, "settings-changed", Object.keys(b).join(",").slice(0,100)); }
    return J({ok:true});
  }
  if(path === "contacts" && m === "GET"){
    const s = await db.prepare("SELECT email,name,phone,ts,consent,unsub FROM subs ORDER BY ts DESC LIMIT 500").all();
    const o = await db.prepare("SELECT name,phone,MAX(ts) ts,COUNT(*) n FROM orders WHERE phone<>'' GROUP BY phone ORDER BY ts DESC LIMIT 500").all();
    return J({subs:s.results, buyers:o.results});
  }
  if(path === "contacts/unsub" && m === "POST"){ const b = await body(); await q("UPDATE subs SET unsub=? WHERE email=?", b.unsub ? 1 : 0, str(b.email,120).toLowerCase()).run(); return J({ok:true}); }
  if(path === "summary" && m === "GET") return summary(env, Math.max(1, Math.min(365, +url.searchParams.get("days") || 30)));
  if(path === "users" && m === "GET"){ return J({users:(await db.prepare("SELECT id,username,role,totp_on,disabled,created,last FROM users ORDER BY created").all()).results}); }
  if(path === "users" && m === "POST"){
    const b = await body(), uname = str(b.username,30).toLowerCase().replace(/[^a-z0-9._-]/g,"");
    if(uname.length < 3) return J({error:"Username needs at least 3 letters or numbers"}, 400);
    if(!strongPw(b.password)) return J({error:"Use at least 12 characters, not all the same."}, 400);
    if(await q("SELECT 1 x FROM users WHERE username=?", uname).first()) return J({error:"That username is taken"}, 409);
    await q("INSERT INTO users(id,username,role,hash,created) VALUES(?,?,?,?,?)", "u_"+rand(8), uname, "staff", await hashPw(b.password), now()).run();
    await audit(env, me.username, "staff-added", uname); return J({ok:true});
  }
  if(path.startsWith("users/") && m === "PATCH"){
    const id = path.slice(6), b = await body(), u = await q("SELECT * FROM users WHERE id=?", id).first();
    if(!u) return J({error:"Not found"}, 404);
    if(id === me.id && b.disabled) return J({error:"You cannot disable yourself"}, 400);
    if(b.password != null){ if(!strongPw(b.password)) return J({error:"Use at least 12 characters, not all the same."}, 400); await q("UPDATE users SET hash=?, fails=0, locked_until=0 WHERE id=?", await hashPw(b.password), id).run(); await q("DELETE FROM sessions WHERE uid=?", id).run(); }
    if(b.disabled != null){ await q("UPDATE users SET disabled=? WHERE id=?", b.disabled ? 1 : 0, id).run(); if(b.disabled) await q("DELETE FROM sessions WHERE uid=?", id).run(); }
    if(b.reset2fa){ await q("UPDATE users SET totp=NULL, totp_on=0 WHERE id=?", id).run(); }
    await audit(env, me.username, "staff-updated", u.username); return J({ok:true});
  }
  if(path.startsWith("users/") && m === "DELETE"){
    const id = path.slice(6); if(id === me.id) return J({error:"You cannot delete yourself"}, 400);
    const u = await q("SELECT username FROM users WHERE id=?", id).first(); await q("DELETE FROM sessions WHERE uid=?", id).run(); await q("DELETE FROM users WHERE id=?", id).run();
    await audit(env, me.username, "staff-removed", u && u.username); return J({ok:true});
  }
  if(path === "audit" && m === "GET"){ return J({audit:(await db.prepare("SELECT ts,who,action,detail FROM audit ORDER BY id DESC LIMIT 150").all()).results}); }
  if(path === "sessions" && m === "GET"){ return J({sessions:(await db.prepare("SELECT s.ts,s.ip,s.ua,u.username FROM sessions s JOIN users u ON u.id=s.uid WHERE s.exp>? ORDER BY s.ts DESC LIMIT 50").bind(now()).all()).results}); }
  if(path === "notify" && m === "GET"){ const t = await authGet(env,"tg_token"), c = await authGet(env,"tg_chat"); return J({configured:!!(t && c), hasToken:!!t, chat:c ? "…"+String(c).slice(-4) : ""}); }
  if(path === "notify" && m === "POST"){
    const b = await body(), token = str(b.token,80);
    if(!/^\d+:[\w-]{20,}$/.test(token)) return J({error:"That does not look like a bot token. It looks like 123456:ABC-xyz…"}, 400);
    let chat = str(b.chat,30);
    if(!chat){ const r = await tgCall(env, token, "getUpdates", {limit:20}); const msgs = (r.d.result||[]).map(x => x.message || x.my_chat_member); const last = msgs.filter(x => x && x.chat && x.chat.type === "private").pop(); if(!r.ok) return J({error:"Telegram did not accept that token."}, 400); if(!last) return J({error:"Open your bot in Telegram, send it the word hi, then tap this again."}, 400); chat = String(last.chat.id); }
    const t = await tgCall(env, token, "sendMessage", {chat_id:chat, text:"✅ AWOMÉ order alerts are on. You will get a message here every time an order is placed."});
    if(!t.ok) return J({error:"Could not send a test message: "+(t.d.description||"check the token and chat")}, 400);
    await authSet(env, "tg_token", token); await authSet(env, "tg_chat", chat); await audit(env, me.username, "alerts-on", "telegram");
    return J({ok:true});
  }
  if(path === "notify/off" && m === "POST"){ await q("DELETE FROM auth WHERE k IN ('tg_token','tg_chat')").run(); await audit(env, me.username, "alerts-off", ""); return J({ok:true}); }
  if(path === "notify/test" && m === "POST"){ const t = await authGet(env,"tg_token"), c = await authGet(env,"tg_chat"); if(!t || !c) return J({error:"Alerts are not set up yet"}, 400); const r = await tgCall(env, t, "sendMessage", {chat_id:c, text:"🔔 Test alert from AWOMÉ Admin."}); return r.ok ? J({ok:true}) : J({error:"Telegram could not deliver the message"}, 400); }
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
  const cost = {}; prods.forEach(r => { try{ cost[r.id] = +JSON.parse(r.data).cost || 0; }catch(e){} });
  let revenue = 0, delivery = 0, cogs = 0, missing = 0, verified = 0;
  ordersR.forEach(o => {
    if(o.pay !== "Verified" || o.status === "Cancelled") return;
    verified++; revenue += o.subtotal; delivery += o.delivery || 0;
    JSON.parse(o.items || "[]").forEach(i => { const c = cost[i.id]; if(c > 0) cogs += c*i.qty; else missing++; });
  });
  const expenses = exps.reduce((s, e) => s + e.a, 0);
  return J({days, visitors, visits, viewers, adders, senders, conversion: visitors ? senders/visitors : 0, sources, topViewed, topAdded, daily, sends,
    finance:{orders:ordersR.length, verified, revenue, delivery, cogs, expenses, estProfit: revenue - cogs - expenses, missingCosts: missing, expensesByCat: exps}, waiting});
}

export default {
  async fetch(req, env, ctx){
    const url = new URL(req.url), p = url.pathname;
    if(!p.startsWith("/api/")) return env.ASSETS.fetch(req);
    try{
      await init(env);
      const m = req.method;
      if(p === "/api/health") return J({worker:true, database:!!env.DB, assets:!!env.ASSETS, setupNeeded: await needsSetup(env)});
      if(p === "/api/bootstrap" && m === "GET") return await bootstrap(env);
      if(p === "/api/track" && m === "POST") return await track(req, env);
      if(p === "/api/order" && m === "POST") return await order(req, env, ctx || {waitUntil(){}}, url.origin);
      if(p === "/api/subscribe" && m === "POST") return await subscribe(req, env);
      if(p.startsWith("/api/img/") && m === "GET") return await img(env, p.slice(9), req);
      if(p === "/api/login" && m === "POST") return await login(req, env);
      if(p === "/api/setup-status" && m === "GET") return J({needsSetup: await needsSetup(env)});
      if(p === "/api/setup" && m === "POST") return await setup(req, env);
      if(p.startsWith("/api/admin/")){
        const me = await authUser(env, req);
        if(!me) return J({error:"Unauthorized"}, 401);
        const path = p.slice(11);
        if(!allowed(me.role, path, m)) return J({error:"Your account is not allowed to do that."}, 403);
        return await admin(req, env, url, path, me);
      }
      return J({error:"Not found"}, 404);
    }catch(e){ return J({error:"Server error"}, 500); }
  }
};
