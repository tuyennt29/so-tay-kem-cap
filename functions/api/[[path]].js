// API cho Sổ tay kèm cặp — Cloudflare Pages Functions + D1 (binding: DB)
// Biến môi trường cần có: TEAM_PASSWORD (mật khẩu chung cho lần đăng nhập đầu).
// SESSION_SECRET là tuỳ chọn; nếu không đặt, máy chủ tự sinh và lưu trong D1.
const USERS = ['TT', 'TD'];
const te = new TextEncoder();
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' } });
const b64u = buf => { const a = new Uint8Array(buf); let s = ''; for (const x of a) s += String.fromCharCode(x); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const ub64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0));
const eq = (a, b) => { if (typeof a !== 'string' || typeof b !== 'string') return false; let d = a.length ^ b.length; for (let i = 0; i < Math.max(a.length, b.length); i++) d |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0); return d === 0; };
const PATH_RE = /^[A-Za-z0-9_\-.~:@+]+(\/[A-Za-z0-9_\-.~:@+]+)*$/;

let ready = false;
async function setup(DB) {
  if (ready) return;
  await DB.batch([
    DB.prepare('CREATE TABLE IF NOT EXISTS docs (path TEXT PRIMARY KEY, data TEXT NOT NULL, updated INTEGER NOT NULL)'),
    DB.prepare('CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, hash TEXT, salt TEXT, updated INTEGER NOT NULL)'),
    DB.prepare('CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)'),
    DB.prepare("INSERT OR IGNORE INTO meta (k, v) VALUES ('rev', '0')"),
  ]);
  ready = true;
}
let secretCache = null;
async function secret(env) {
  if (env.SESSION_SECRET) return env.SESSION_SECRET;
  if (secretCache) return secretCache;
  await env.DB.prepare('INSERT OR IGNORE INTO meta (k, v) VALUES (?, ?)').bind('secret', b64u(crypto.getRandomValues(new Uint8Array(32)))).run();
  const r = await env.DB.prepare('SELECT v FROM meta WHERE k = ?').bind('secret').first();
  return (secretCache = r.v);
}
async function hmac(key, msg) {
  const k = await crypto.subtle.importKey('raw', te.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64u(await crypto.subtle.sign('HMAC', k, te.encode(msg)));
}
async function pbkdf2(pw, salt) {
  const k = await crypto.subtle.importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveBits']);
  return b64u(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: te.encode(salt), iterations: 100000, hash: 'SHA-256' }, k, 256));
}
async function sign(env, u, pv) {
  const body = b64u(te.encode(JSON.stringify({ u, pv, exp: Date.now() + 30 * 864e5 })));
  return body + '.' + await hmac(await secret(env), body);
}
async function auth(req, env) {
  const h = req.headers.get('authorization') || '';
  const [b, s] = (h.startsWith('Bearer ') ? h.slice(7) : '').split('.');
  if (!b || !s || !eq(s, await hmac(await secret(env), b))) return null;
  let o; try { o = JSON.parse(new TextDecoder().decode(ub64u(b))); } catch (e) { return null; }
  if (!USERS.includes(o.u) || !(o.exp > Date.now())) return null;
  const row = await env.DB.prepare('SELECT updated FROM users WHERE id = ?').bind(o.u).first();
  return (row ? row.updated : 0) === o.pv ? o.u : null;
}
async function getFail(DB, u) { const r = await DB.prepare('SELECT v FROM meta WHERE k = ?').bind('fail:' + u).first(); try { return r ? JSON.parse(r.v) : { n: 0, until: 0 }; } catch (e) { return { n: 0, until: 0 }; } }
const setFail = (DB, u, f) => DB.prepare('INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v').bind('fail:' + u, JSON.stringify(f)).run();

async function login(req, env) {
  let b; try { b = await req.json(); } catch (e) { b = {}; }
  const u = b.u, p = b.p;
  if (!USERS.includes(u) || typeof p !== 'string' || !p) return J({ error: 'Thông tin đăng nhập không hợp lệ' }, 400);
  const f = await getFail(env.DB, u);
  if (f.until > Date.now()) return J({ error: 'Sai mật khẩu quá nhiều lần. Thử lại sau ' + Math.ceil((f.until - Date.now()) / 60000) + ' phút.' }, 429);
  const row = await env.DB.prepare('SELECT hash, salt, updated FROM users WHERE id = ?').bind(u).first();
  let ok = false, must = false;
  if (row && row.hash) ok = eq(await pbkdf2(p, row.salt), row.hash);
  else {
    if (!env.TEAM_PASSWORD) return J({ error: 'Máy chủ chưa cấu hình mật khẩu chung (TEAM_PASSWORD)' }, 500);
    ok = eq(p, env.TEAM_PASSWORD); must = true;
  }
  if (!ok) {
    const n = f.n + 1;
    await setFail(env.DB, u, n >= 5 ? { n: 0, until: Date.now() + 5 * 60000 } : { n, until: 0 });
    return J({ error: 'Sai mật khẩu' }, 401);
  }
  if (f.n || f.until) await setFail(env.DB, u, { n: 0, until: 0 });
  return J({ token: await sign(env, u, row ? row.updated : 0), who: u, mustChange: must });
}
async function changePw(req, env, u) {
  let b; try { b = await req.json(); } catch (e) { b = {}; }
  const np = b.new, op = b.old;
  if (typeof np !== 'string' || np.length < 8) return J({ error: 'Mật khẩu mới cần ít nhất 8 ký tự' }, 400);
  if (env.TEAM_PASSWORD && np === env.TEAM_PASSWORD) return J({ error: 'Không dùng lại mật khẩu chung' }, 400);
  const row = await env.DB.prepare('SELECT hash, salt FROM users WHERE id = ?').bind(u).first();
  if (row && row.hash && !(typeof op === 'string' && eq(await pbkdf2(op, row.salt), row.hash))) return J({ error: 'Mật khẩu hiện tại không đúng' }, 400);
  const salt = b64u(crypto.getRandomValues(new Uint8Array(16))), now = Date.now();
  await env.DB.prepare('INSERT INTO users (id, hash, salt, updated) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET hash = excluded.hash, salt = excluded.salt, updated = excluded.updated').bind(u, await pbkdf2(np, salt), salt, now).run();
  return J({ token: await sign(env, u, now), who: u });
}
const bump = DB => DB.prepare("UPDATE meta SET v = CAST(CAST(v AS INTEGER) + 1 AS TEXT) WHERE k = 'rev'");
function validPath(p) { if (typeof p !== 'string' || !PATH_RE.test(p) || p.length > 1000) return false; const n = p.split('/').length; return n % 2 === 0 && n <= 16; }

export async function onRequest({ request: req, env, params }) {
  try {
    if (!env.DB) return J({ error: 'Chưa gắn cơ sở dữ liệu D1 (biến DB)' }, 500);
    await setup(env.DB);
    const seg = [].concat(params.path || []).join('/'), m = req.method, url = new URL(req.url);
    if (seg === 'login' && m === 'POST') return login(req, env);
    const u = await auth(req, env);
    if (!u) return J({ error: 'Chưa đăng nhập' }, 401);
    if (seg === 'me' && m === 'GET') return J({ who: u });
    if (seg === 'password' && m === 'POST') return changePw(req, env, u);
    if (seg === 'docs' && m === 'GET') {
      const r = await env.DB.prepare("SELECT v FROM meta WHERE k = 'rev'").first(), v = r ? r.v : '0';
      if (url.searchParams.get('v') === v) return J({ v, same: true });
      const { results } = await env.DB.prepare('SELECT path, data FROM docs').all();
      const docs = {}; for (const x of results) { try { docs[x.path] = JSON.parse(x.data); } catch (e) {} }
      return J({ v, docs });
    }
    if (seg === 'doc' && m === 'PUT') {
      let b; try { b = await req.json(); } catch (e) { b = {}; }
      if (!validPath(b.path) || !b.data || typeof b.data !== 'object' || Array.isArray(b.data)) return J({ error: 'Dữ liệu không hợp lệ' }, 400);
      // Dấu "cập nhật mới": chỉ máy chủ ghi người và thời điểm; lần lưu thường giữ nguyên dấu cũ
      const cur = await env.DB.prepare('SELECT data FROM docs WHERE path = ?').bind(b.path).first();
      let old = null; try { old = cur ? JSON.parse(cur.data).ntf || null : null; } catch (e) {}
      if (b.data.ntf && b.data.ntf.e === 1) b.data.ntf = { by: u, at: new Date().toISOString() };
      else if (old) b.data.ntf = old; else delete b.data.ntf;
      const s = JSON.stringify(b.data);
      if (s.length > 262144) return J({ error: 'Dữ liệu quá lớn' }, 400);
      await env.DB.batch([env.DB.prepare('INSERT INTO docs (path, data, updated) VALUES (?, ?, ?) ON CONFLICT(path) DO UPDATE SET data = excluded.data, updated = excluded.updated').bind(b.path, s, Date.now()), bump(env.DB)]);
      return J({ ok: true });
    }
    if (seg === 'doc' && m === 'DELETE') {
      const p = url.searchParams.get('path');
      if (!validPath(p)) return J({ error: 'Đường dẫn không hợp lệ' }, 400);
      await env.DB.batch([env.DB.prepare('DELETE FROM docs WHERE path = ?').bind(p), bump(env.DB)]);
      return J({ ok: true });
    }
    return J({ error: 'Không tìm thấy' }, 404);
  } catch (e) {
    return J({ error: 'Lỗi máy chủ' }, 500);
  }
}
