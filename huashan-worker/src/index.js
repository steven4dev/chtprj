// 華山弱電戰情室：只有指定的 LINE 帳號登入後才看得到內容。
// 內容 content.enc.json 用 Worker 的公鑰封存（ECDH P-256 + AES-GCM），只有存在 Cloudflare 的私鑰 CONTENT_PRIV 解得開；
// repo 公開也沒關係，沒有私鑰就看不到內容。沒登入的人只會看到登入畫面。
import ENC from '../content.enc.json';

const LINE_AUTH = 'https://access.line.me/oauth2/v2.1/authorize';
const LINE_TOKEN = 'https://api.line.me/oauth2/v2.1/token';
const LINE_VERIFY = 'https://api.line.me/oauth2/v2.1/verify';
const SESSION_DAYS = 30, STATE_MIN = 10, CB = '/auth/line/callback';

const enc = new TextEncoder();
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
const rand = (n = 24) => b64u(crypto.getRandomValues(new Uint8Array(n)));
const hmacKey = (secret) => crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
async function sign(secret, obj) { const body = b64u(enc.encode(JSON.stringify(obj))); const sig = await crypto.subtle.sign('HMAC', await hmacKey(secret), enc.encode(body)); return body + '.' + b64u(sig); }
async function unsign(secret, tok) {
  if (!secret || typeof tok !== 'string' || tok.length > 2000) return null; const [body, sig] = tok.split('.'); if (!body || !sig) return null;
  try { if (!(await crypto.subtle.verify('HMAC', await hmacKey(secret), unb64u(sig), enc.encode(body)))) return null; const o = JSON.parse(new TextDecoder().decode(unb64u(body))); return o && o.e > Date.now() ? o : null; } catch (e) { return null; }
}
const cookie = (req, name) => { const m = (req.headers.get('Cookie') || '').match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)')); return m ? m[1] : ''; };
let PAGE_CACHE = null;
async function getPage(env) {
  if (PAGE_CACHE) return PAGE_CACHE;
  if (!ENC || !ENC.c || !env.CONTENT_PRIV) return null;
  const jwk = JSON.parse(env.CONTENT_PRIV);
  const priv = await crypto.subtle.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const epk = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: ENC.epk.x, y: ENC.epk.y, ext: true }, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: epk }, priv, 256);
  const hk = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: unb64u(ENC.s), info: enc.encode('huashan-content-v1') }, hk, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(ENC.i) }, key, unb64u(ENC.c));
  PAGE_CACHE = new TextDecoder().decode(pt);
  return PAGE_CACHE;
}
const allowed = (env) => String(env.ALLOWED_LINE_USER_ID || '').trim();
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const SEC = { 'Cache-Control': 'private, no-store', 'X-Robots-Tag': 'noindex, nofollow', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff' };
const html = (body, status = 200, extra = {}) => new Response(body, { status, headers: { 'Content-Type': 'text/html; charset=utf-8', ...SEC, ...extra } });
const redirect = (loc, cookies = []) => { const h = new Headers({ Location: loc, ...SEC }); for (const c of cookies) h.append('Set-Cookie', c); return new Response(null, { status: 302, headers: h }); };

function shell(title, inner) {
  return `<!DOCTYPE html><html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>${esc(title)}</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;color:#e2e8f0;font-family:system-ui,-apple-system,"Noto Sans TC",sans-serif}
.c{background:#1e293b;padding:28px 24px;border-radius:14px;width:min(340px,88vw);box-shadow:0 10px 30px #0006;text-align:center}
h1{font-size:19px;margin:0 0 14px}p{color:#cbd5e1;line-height:1.6;font-size:15px}
a.b{display:block;margin-top:16px;padding:13px;border-radius:9px;background:#06c755;color:#fff;font-size:16px;font-weight:600;text-decoration:none}
code{display:block;margin:12px 0;padding:10px;background:#0f172a;border-radius:8px;font-size:14px;word-break:break-all;user-select:all;color:#fff}</style></head>
<body><div class="c">${inner}</div></body></html>`;
}
const loginPage = (msg = '') => html(shell('戰情室', `<h1>🔒 戰情室</h1>${msg ? `<p>${esc(msg)}</p>` : '<p>請用 LINE 登入</p>'}<a class="b" href="/auth/line/start">用 LINE 登入</a>`), msg ? 403 : 200);

async function start(req, env, url) {
  const s = rand(16), nv = rand(16), cv = rand(32);
  const ch = b64u(await crypto.subtle.digest('SHA-256', enc.encode(cv)));
  const st = await sign(env.SESSION_KEY, { s, nv, cv, e: Date.now() + STATE_MIN * 60e3 });
  const q = new URLSearchParams({ response_type: 'code', client_id: env.LINE_CHANNEL_ID, redirect_uri: url.origin + CB, state: st, scope: 'openid', nonce: nv, code_challenge: ch, code_challenge_method: 'S256' });
  return redirect(LINE_AUTH + '?' + q, [`hsst=${st}; Path=/auth; Max-Age=${STATE_MIN * 60}; HttpOnly; Secure; SameSite=Lax`]);
}

async function callback(req, env, url) {
  const clearSt = 'hsst=; Path=/auth; Max-Age=0; HttpOnly; Secure; SameSite=Lax';
  const qs = url.searchParams.get('state') || '', ck = cookie(req, 'hsst'), st = await unsign(env.SESSION_KEY, qs);
  if (!st || (ck && ck !== qs)) return loginPage('登入逾時，請再登入一次');
  if (url.searchParams.get('error')) return loginPage('已取消 LINE 登入');
  const code = url.searchParams.get('code'); if (!code) return loginPage('LINE 登入沒有完成，請再試一次');
  let sub;
  try {
    const tr = await fetch(LINE_TOKEN, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: url.origin + CB, client_id: env.LINE_CHANNEL_ID, client_secret: env.LINE_CHANNEL_SECRET, code_verifier: st.cv }) });
    const tj = await tr.json(); if (!tr.ok || !tj.id_token) { console.log('token fail', tr.status, tj.error); return loginPage('LINE 登入沒有完成，請再試一次'); }
    const vr = await fetch(LINE_VERIFY, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ id_token: tj.id_token, client_id: env.LINE_CHANNEL_ID, nonce: st.nv }) });
    const vj = await vr.json(); if (!vr.ok || !vj.sub) { console.log('verify fail', vr.status, vj.error); return loginPage('LINE 登入沒有完成，請再試一次'); }
    sub = String(vj.sub);
  } catch (e) { console.log('callback error', e && e.message); return loginPage('LINE 登入沒有完成，請再試一次'); }
  const who = allowed(env);
  // 第一次設定：還沒指定帳號時，只告訴登入的人他自己的代號，不給任何內容
  if (!who) return html(shell('設定', `<h1>還差最後一步</h1><p>你的 LINE 代號是：</p><code>${esc(sub)}</code><p>把它貼到 GitHub chtprj 的 secret「ALLOWED_LINE_USER_ID」，再跑一次部署，之後就只有這個帳號能看。</p>`), 200, { 'Set-Cookie': clearSt });
  if (sub !== who) { console.log('denied login'); return loginPage('這個 LINE 帳號沒有權限'); }
  const t = await sign(env.SESSION_KEY, { u: sub, e: Date.now() + SESSION_DAYS * 864e5 });
  return redirect('/', [clearSt, `hss=${t}; Path=/; Max-Age=${SESSION_DAYS * 86400}; HttpOnly; Secure; SameSite=Lax`]);
}

// 進度雲端同步：只有登入的本人能讀寫；一個帳號只有一份快照，存在 Durable Object（Vault）
const MAX_STATE = 1024 * 1024;
async function stateApi(req, env, isOwner) {
  const J = (o, st = 200) => new Response(JSON.stringify(o), { status: st, headers: { 'Content-Type': 'application/json; charset=utf-8', ...SEC } });
  if (!isOwner) return J({ error: 'auth' }, 401);
  const o = req.headers.get('Origin'); if (o && o !== new URL(req.url).origin) return J({ error: 'origin' }, 403);
  if (!env.VAULT) return J({ error: 'no_store' }, 503);
  const stub = env.VAULT.get(env.VAULT.idFromName('owner:' + allowed(env)));
  if (req.method === 'GET') return stub.fetch('https://vault/state');
  if (req.method !== 'PUT') return J({ error: 'method' }, 405);
  const raw = await req.text(); if (raw.length > MAX_STATE) return J({ error: 'too_big' }, 413);
  let b; try { b = JSON.parse(raw); } catch (e) { return J({ error: 'bad_json' }, 400); }
  if (!b || typeof b.state !== 'object' || !Number.isInteger(b.base)) return J({ error: 'bad_body' }, 400);
  return stub.fetch('https://vault/state', { method: 'PUT', body: JSON.stringify({ state: b.state, base: b.base, t: Number(b.t) || Date.now() }) });
}


// 施工日誌：網頁填寫 → 由伺服器寫進 Notion「施工日誌」資料庫（只有登入的本人能送）
const NOTION_V = '2022-06-28';
const SEL = { wam: ['晴', '陰', '雨', '颱風', '其他'], wpm: ['晴', '陰', '雨', '颱風', '其他'], tech: ['有', '無'], brief: ['有', '無'], newbie: ['有', '無', '無新進勞工'], ppe: ['有', '無'] };
const TXT = { items: '一 施工項目及數量', mat: '二 材料使用', crew: '三 人員及機具', safety: '五 其他職安衛及行政事項', test: '六 施工取樣試驗', notify: '七 通知協力廠商事項', note: '八 重要事項記錄' };
const NUM = { elapsed: '累計工期(天)', remain: '剩餘工期(天)', ext: '展延天數', plan: '預定進度%', act: '實際進度%' };
const SELNAME = { wam: '天氣上午', wpm: '天氣下午', tech: '四 技術士', brief: '勤前教育(含危害告知)', newbie: '新進勞工勞保及教育訓練', ppe: '個人防護具檢查' };
const rt = (v) => { const out = []; const t = String(v || '').slice(0, 6000); for (let i = 0; i < t.length; i += 1900) out.push({ type: 'text', text: { content: t.slice(i, i + 1900) } }); return out; };
async function notion(env, path, body, method = 'POST') {
  const r = await fetch('https://api.notion.com/v1/' + path, { method, headers: { Authorization: 'Bearer ' + env.NOTION_TOKEN, 'Notion-Version': NOTION_V, 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
  let j = null; try { j = await r.json(); } catch (e) {}
  return { ok: r.ok, status: r.status, j };
}
async function logApi(req, env, isOwner) {
  const J = (o, st = 200) => new Response(JSON.stringify(o), { status: st, headers: { 'Content-Type': 'application/json; charset=utf-8', ...SEC } });
  if (!isOwner) return J({ error: 'auth' }, 401);
  const o = req.headers.get('Origin'); if (o && o !== new URL(req.url).origin) return J({ error: 'origin' }, 403);
  if (!env.NOTION_TOKEN || !env.NOTION_DB_ID) return J({ error: 'no_notion' }, 503);
  if (req.method === 'GET') {
    const one = new URL(req.url).searchParams.get('id');
    if (one !== null) {
      const id = String(one).replace(/-/g, '');
      if (!/^[0-9a-f]{32}$/i.test(id)) return J({ error: 'bad_id' }, 400);
      const g = await notion(env, 'pages/' + id, undefined, 'GET');
      if (!g.ok) return J({ error: 'notion', status: g.status, code: g.j && g.j.code }, 502);
      const par = String((g.j.parent && g.j.parent.database_id) || '').replace(/-/g, '');
      if (par !== String(env.NOTION_DB_ID).replace(/-/g, '')) return J({ error: 'not_ours' }, 403);
      const P = g.j.properties || {}, f = {};
      for (const [n, v] of Object.entries(P)) {
        if (v.type === 'title' || v.type === 'rich_text') f[n] = (v[v.type] || []).map((t) => t.plain_text || '').join('');
        else if (v.type === 'select') f[n] = v.select ? v.select.name : '';
        else if (v.type === 'number') f[n] = v.number;
        else if (v.type === 'date') f[n] = v.date ? v.date.start : '';
      }
      return J({ id: g.j.id, url: g.j.url, archived: !!(g.j.archived || g.j.in_trash), edited: g.j.last_edited_time, f });
    }
    const r = await notion(env, `databases/${env.NOTION_DB_ID}/query`, { page_size: 7, sorts: [{ property: '日期', direction: 'descending' }] });
    if (!r.ok) return J({ error: 'notion', status: r.status, code: r.j && r.j.code }, 502);
    const txt = (p) => (p && p.rich_text ? p.rich_text.map((t) => t.plain_text || '').join('') : '').slice(0, 80);
    const sel = (p) => (p && p.select ? p.select.name : '');
    return J({ items: (r.j.results || []).map((x) => { const P = x.properties || {}; return { id: x.id, d: P['日期'] && P['日期'].date ? P['日期'].date.start : '', wam: sel(P['天氣上午']), wpm: sel(P['天氣下午']), items: txt(P['一 施工項目及數量']), note: txt(P['八 重要事項記錄']), url: x.url }; }) });
  }
  if (req.method === 'PATCH') {
    // 撤銷（移到 Notion 垃圾桶）或復原：只動「施工日誌」資料庫裡、由戰情室送出的那一筆
    let b; try { b = await req.json(); } catch (e) { return J({ error: 'bad_json' }, 400); }
    const id = String((b && b.id) || '').replace(/-/g, '');
    if (!/^[0-9a-f]{32}$/i.test(id)) return J({ error: 'bad_id' }, 400);
    const g = await notion(env, 'pages/' + id, undefined, 'GET');
    if (!g.ok) return J({ error: 'notion', status: g.status, code: g.j && g.j.code }, 502);
    const par = String((g.j.parent && g.j.parent.database_id) || '').replace(/-/g, '');
    const via = g.j.properties && g.j.properties['填報'] && g.j.properties['填報'].select ? g.j.properties['填報'].select.name : '';
    if (par !== String(env.NOTION_DB_ID).replace(/-/g, '') || via !== '戰情室') return J({ error: 'not_ours' }, 403);
    const r = await notion(env, 'pages/' + id, { archived: !b.restore }, 'PATCH');
    if (!r.ok) return J({ error: 'notion', status: r.status, code: r.j && r.j.code }, 502);
    return J({ ok: true, archived: !b.restore });
  }
  if (req.method !== 'POST') return J({ error: 'method' }, 405);
  const raw = await req.text(); if (raw.length > 64 * 1024) return J({ error: 'too_big' }, 413);
  let b; try { b = JSON.parse(raw); } catch (e) { return J({ error: 'bad_json' }, 400); }
  if (!b || !/^\d{4}-\d\d-\d\d$/.test(b.date || '')) return J({ error: 'bad_date' }, 400);
  const props = { '標題': { title: rt(`${b.date} 施工日誌`) }, '日期': { date: { start: b.date } }, '填報': { select: { name: '戰情室' } } };
  for (const [k, n] of Object.entries(SELNAME)) if (SEL[k].includes(b[k])) props[n] = { select: { name: b[k] } };
  for (const [k, n] of Object.entries(TXT)) if (typeof b[k] === 'string' && b[k].trim()) props[n] = { rich_text: rt(b[k].trim()) };
  for (const [k, n] of Object.entries(NUM)) { const v = Number(b[k]); if (b[k] !== '' && b[k] != null && Number.isFinite(v)) props[n] = { number: v }; }
  const r = await notion(env, 'pages', { parent: { database_id: env.NOTION_DB_ID }, properties: props });
  if (!r.ok) return J({ error: 'notion', status: r.status, code: r.j && r.j.code, msg: r.j && r.j.message }, 502);
  return J({ ok: true, url: r.j.url });
}

export class Vault {
  constructor(ctx) { this.ctx = ctx; }
  async fetch(req) {
    const cur = (await this.ctx.storage.get('snap')) || null, rev = cur ? cur.rev : 0;
    if (req.method === 'GET') return Response.json(cur ? { state: cur.state, rev, t: cur.t } : { state: null, rev: 0, t: 0 }, { headers: { 'Cache-Control': 'no-store' } });
    const b = await req.json();
    if (b.base !== rev) return Response.json({ state: cur && cur.state, rev, t: cur ? cur.t : 0 }, { status: 409, headers: { 'Cache-Control': 'no-store' } });
    const snap = { state: b.state, rev: rev + 1, t: b.t, updated: Date.now() };
    await this.ctx.storage.put('snap', snap);
    return Response.json({ ok: true, rev: snap.rev }, { headers: { 'Cache-Control': 'no-store' } });
  }
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url), p = url.pathname;
    if (!env.SESSION_KEY || !env.LINE_CHANNEL_ID || !env.LINE_CHANNEL_SECRET) return html(shell('戰情室', '<h1>戰情室</h1><p>伺服器還沒設定完成</p>'), 503);
    if (p === '/auth/line/start') return start(req, env, url);
    if (p === CB) return callback(req, env, url);
    if (p === '/logout') return redirect('/', ['hss=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax']);
    if (p === '/health') return new Response(JSON.stringify({ ok: true, line: true, owner: !!allowed(env), content: !!(ENC && ENC.c), key: !!env.CONTENT_PRIV, notion: !!(env.NOTION_TOKEN && env.NOTION_DB_ID) }), { headers: { 'Content-Type': 'application/json', ...SEC } });
    const s = await unsign(env.SESSION_KEY, cookie(req, 'hss'));
    const isOwner = !!(s && allowed(env) && s.u === allowed(env));
    if (p === '/api/state') return stateApi(req, env, isOwner);
    if (p === '/api/log') return logApi(req, env, isOwner);
    if (p !== '/' && p !== '/index.html') return redirect('/');
    if (isOwner) {
      let page = null;
      try { page = await getPage(env); } catch (e) { console.log('decrypt error', e && e.message); }
      return page ? html(page) : html(shell('戰情室', '<h1>戰情室</h1><p>內容還沒準備好，請稍後再試</p>'), 503);
    }
    return loginPage();
  },
};
