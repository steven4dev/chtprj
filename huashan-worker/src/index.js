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
// 是否從本站送出：頁面設了 no-referrer，部分瀏覽器送出的 Origin 會是 "null"，所以以 Sec-Fetch-Site 為準
const sameSite = (req) => { const o = req.headers.get('Origin'), sfs = req.headers.get('Sec-Fetch-Site'); if (sfs && sfs !== 'same-origin') return false; return !o || o === 'null' ? true : o === new URL(req.url).origin; };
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
.m{margin:0 0 6px;padding:10px 12px;border-radius:9px;background:#7f1d1d;color:#fecaca;font-weight:600}
a.b{display:block;margin-top:16px;padding:13px;border-radius:9px;background:#06c755;color:#fff;font-size:16px;font-weight:600;text-decoration:none}
.pr{margin-top:22px;padding-top:18px;border-top:1px solid #334155}.pr .s{font-size:13.5px;color:#94a3b8;margin:0 0 10px}
.pr input{box-sizing:border-box;width:100%;height:48px;border:1px solid #475569;border-radius:9px;background:#0f172a;color:#fff;font-size:22px;letter-spacing:.25em;text-align:center}
.pr button{width:100%;margin-top:10px;min-height:46px;border:0;border-radius:9px;background:#2563eb;color:#fff;font-size:16px;font-weight:600;cursor:pointer}
code{display:block;margin:12px 0;padding:10px;background:#0f172a;border-radius:8px;font-size:14px;word-break:break-all;user-select:all;color:#fff}</style></head>
<body><div class="c">${inner}</div></body></html>`;
}
const PAIR_FORM = `<div class="pr"><p class="s">這台電腦不能用 LINE？<br>在已登入的手機打開戰情室，右上角三條線選單按「電腦配對碼」，把 8 碼輸入這裡。</p>
<form method="post" action="/auth/pair" autocomplete="off"><input name="code" inputmode="numeric" pattern="[0-9 ]*" maxlength="9" placeholder="8 碼配對碼" aria-label="8 碼配對碼" required><button type="submit">用配對碼登入</button></form></div>`;
const loginPage = (msg = '', status) => html(shell('戰情室', `<h1>🔒 戰情室</h1>${msg ? `<p class="m" role="alert">${esc(msg)}</p>` : '<p>請用 LINE 登入</p>'}<a class="b" href="/auth/line/start">用 LINE 登入</a>${PAIR_FORM}`), status || (msg ? 403 : 200));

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

// 電腦配對碼：已登入的手機產生 8 碼（10 分鐘、用一次就失效），不能用 LINE 的電腦輸入後拿到同一個帳號的登入狀態
// 碼只存雜湊；連錯 5 次鎖 15 分鐘並作廢目前的碼。計數放在 Durable Object，所有請求看到同一份。
const PAIR_MIN = 10, PAIR_TRIES = 5, PAIR_LOCK_MIN = 15;
const sha = async (t) => b64u(await crypto.subtle.digest('SHA-256', enc.encode(t)));
const pairStub = (env) => env.VAULT.get(env.VAULT.idFromName('pair:' + allowed(env)));
async function pairNew(req, env, isOwner) {
  const J = (o, st = 200) => new Response(JSON.stringify(o), { status: st, headers: { 'Content-Type': 'application/json; charset=utf-8', ...SEC } });
  if (!isOwner) return J({ error: 'auth' }, 401);
  if (!sameSite(req)) return J({ error: 'origin' }, 403);
  if (req.method !== 'POST') return J({ error: 'method' }, 405);
  if (!env.VAULT) return J({ error: 'no_store' }, 503);
  const n = crypto.getRandomValues(new Uint32Array(2)); const code = String((n[0] % 10000) * 10000 + (n[1] % 10000)).padStart(8, '0');
  const exp = Date.now() + PAIR_MIN * 60e3;
  const r = await pairStub(env).fetch('https://vault/pair/new', { method: 'POST', body: JSON.stringify({ h: await sha(env.SESSION_KEY + ':' + code), exp }) });
  const j = await r.json();
  if (!r.ok) return J(j, r.status);
  return J({ code, exp });
}
async function pairRedeem(req, env, url) {
  if (req.method !== 'POST') return redirect('/');
  // 頁面設了 no-referrer，瀏覽器送表單時 Origin 會是 "null"；改用 Sec-Fetch-Site 判斷是不是從本站送出
  const o = req.headers.get('Origin'), sfs = req.headers.get('Sec-Fetch-Site');
  if ((sfs && sfs !== 'same-origin') || (o && o !== 'null' && o !== url.origin)) return loginPage('來源不符，請從戰情室網址重新開啟');
  if (!env.VAULT || !allowed(env)) return loginPage('伺服器還沒設定完成', 503);
  let code = '';
  try { const f = await req.formData(); code = String(f.get('code') || '').replace(/\D/g, ''); } catch (e) {}
  if (!/^\d{8}$/.test(code)) return loginPage('配對碼是 8 位數字，請再輸入一次', 400);
  const r = await pairStub(env).fetch('https://vault/pair/redeem', { method: 'POST', body: JSON.stringify({ h: await sha(env.SESSION_KEY + ':' + code) }) });
  const j = await r.json().catch(() => ({}));
  if (j.ok) {
    const t = await sign(env.SESSION_KEY, { u: allowed(env), e: Date.now() + SESSION_DAYS * 864e5, d: 'pair' });
    return redirect('/', [`hss=${t}; Path=/; Max-Age=${SESSION_DAYS * 86400}; HttpOnly; Secure; SameSite=Lax`]);
  }
  if (j.error === 'locked') return loginPage(`錯太多次，配對碼已作廢。請 ${Math.max(1, Math.ceil((j.until - Date.now()) / 60e3))} 分鐘後在手機重新產生一組。`, 429);
  return loginPage(`配對碼不對或已過期${Number.isInteger(j.left) && j.left > 0 ? `，還能再試 ${j.left} 次` : ''}。可以在手機重新產生一組。`, 403);
}
// 每次回傳戰情室頁面時，加上「電腦配對碼」與「登出這台裝置」（不改封存的內容）
const PAIR_UI = `<style>#pair-dlg{border:0;border-radius:16px;padding:0;width:min(360px,92vw);background:var(--surface,#fff);color:var(--text,#111);box-shadow:0 20px 60px rgba(0,0,0,.35)}#pair-dlg::backdrop{background:rgba(0,0,0,.45)}
#pair-dlg .pb{padding:22px 20px 18px;text-align:center}#pair-dlg h3{margin:0 0 6px;font-size:18px}#pair-dlg p{margin:6px 0;font-size:14px;line-height:1.6;color:var(--text-2,#555)}
#pair-code{margin:14px 0 6px;font:700 34px/1.2 ui-monospace,SFMono-Regular,Consolas,monospace;letter-spacing:.12em;color:var(--text,#111)}
#pair-dlg .pf{display:flex;gap:8px;padding:0 20px 18px}#pair-dlg .pf button{flex:1;min-height:44px;border-radius:10px;border:1px solid var(--border-strong,#ccc);background:var(--surface,#fff);color:var(--text,#111);font-weight:600;font-size:15px;font-family:inherit;cursor:pointer}
#pair-dlg .pf .pri{background:var(--primary,#1d4ed8);border-color:var(--primary,#1d4ed8);color:var(--on-primary,#fff)}</style>
<dialog id="pair-dlg" aria-labelledby="pair-t"><div class="pb"><h3 id="pair-t">電腦配對碼</h3><p>在不能用 LINE 的電腦打開戰情室，在登入頁下方輸入：</p><div id="pair-code" aria-live="polite">—</div><p id="pair-m"></p></div>
<div class="pf"><button type="button" id="pair-again">重新產生</button><button type="button" class="pri" id="pair-x">完成</button></div></dialog>
<script>(()=>{const d=document.getElementById('pair-dlg'),c=document.getElementById('pair-code'),m=document.getElementById('pair-m');let t=null;
async function gen(){clearInterval(t);c.textContent='…';m.textContent='';try{const r=await fetch('/api/pair',{method:'POST',credentials:'same-origin',cache:'no-store'});const j=await r.json();
if(!r.ok||!j.code){c.textContent='—';m.textContent=j.error==='locked'?'剛剛錯太多次，請過 '+Math.max(1,Math.ceil((j.until-Date.now())/6e4))+' 分鐘再試。':j.error==='auth'?'登入已過期，請重新整理再登入。':'產生失敗，請稍後再試。';return;}
c.textContent=j.code.slice(0,4)+' '+j.code.slice(4);const tick=()=>{const s=Math.max(0,Math.round((j.exp-Date.now())/1e3));m.textContent=s?'這組碼 '+Math.floor(s/60)+' 分 '+String(s%60).padStart(2,'0')+' 秒內有效，用一次就失效。':'已過期，請按「重新產生」。';if(!s){clearInterval(t);c.textContent='—';}};tick();t=setInterval(tick,1000);}catch(e){c.textContent='—';m.textContent='目前連不上伺服器。';}}
function open(){if(d.showModal)d.showModal();else d.setAttribute('open','');gen();}
document.getElementById('pair-again').onclick=gen;document.getElementById('pair-x').onclick=()=>{clearInterval(t);c.textContent='—';d.close?d.close():d.removeAttribute('open');};
d.addEventListener('close',()=>{clearInterval(t);c.textContent='—';});
function add(){const pop=document.querySelector('#menu .menu-pop');const mk=(txt,fn)=>{const b=document.createElement('button');b.type='button';b.setAttribute('role','menuitem');b.textContent=txt;b.addEventListener('click',e=>{e.stopPropagation();const mn=document.getElementById('menu');if(mn)mn.open=false;fn();});return b;};
const a=mk('電腦配對碼（不能用 LINE 的電腦）',open),o=mk('登出這台裝置',()=>{location.href='/logout';});
if(pop){const hr=pop.querySelector('hr');if(hr){pop.insertBefore(a,hr);pop.insertBefore(o,hr);}else{pop.appendChild(a);pop.appendChild(o);}}
else{const f=document.querySelector('footer')||document.body;const w=document.createElement('div');w.style.cssText='display:flex;gap:8px;justify-content:center;padding:12px';a.className=o.className='btn';w.append(a,o);f.appendChild(w);}}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',add);else add();})();</script>`;
// 「填報施工日誌」（例行事項 m01）改以 Notion 實際存在的日誌日期為準：開頁、送出、撤銷、復原、回到畫面時都對一次。
// 讀不到 Notion 時不改，避免誤判成沒有日誌。
const LOGSYNC_UI = `<script>(()=>{let busy=false,t0=0;
async function sync(){if(busy)return;busy=true;try{
  if(typeof state==='undefined'||!state||!state.mgr||!state.mgr.m01)return;
  const r=await fetch('/api/log?latest=1',{credentials:'same-origin',cache:'no-store'});if(!r.ok)return;const j=await r.json();if(!j||!Array.isArray(j.dates))return;
  const m=state.mgr.m01,last=j.dates[0]||'',prev=j.dates[1]||'';
  if(m.last!==last||m.prev!==prev){m.last=last;m.prev=prev;try{if(typeof save==='function')save();}catch(e){}try{if(typeof renderHome==='function')renderHome();else if(typeof renderMgr==='function')renderMgr();}catch(e){}}
  t0=Date.now();}catch(e){}finally{busy=false;}}
function wrap(n){try{const f=window[n];if(typeof f!=='function'||f.__ls)return;const g=async function(){try{return await f.apply(this,arguments);}finally{setTimeout(sync,300);}};g.__ls=1;window[n]=g;}catch(e){}}
function init(){['lgLoad','lgPatch','lgSend','pull'].forEach(wrap);sync();
  document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible'&&Date.now()-t0>60e3)sync();});
  document.addEventListener('click',e=>{const b=e.target.closest&&e.target.closest('[data-act="mgr"][data-id="m01"]');if(!b)return;const o=document.querySelector('[data-act="slog-open"]');if(!o)return;e.preventDefault();e.stopPropagation();o.click();},true);}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else setTimeout(init,0);})();</script>`;
// 例行事項精簡（v261224.02）：每天只留施工日誌；職安巡檢、出工名冊改在日誌表單勾選並存進 Notion；週到月的事到期或還沒開始記錄才出現；其餘收合（紀錄都保留）。
const MGRLITE_UI = `<script>(()=>{
if(window.__HS_NATIVE_MGR)return;/* 例行事項精簡（v261224.02）：每天只留施工日誌；職安巡檢、出工名冊改在日誌表單勾選；週到月的事到期才出現；其餘收合 */
if(typeof MGR==='undefined'||typeof state==='undefined'||!Array.isArray(MGR))return;
var MERGED={m02:1,m03:1};
MGR.forEach(function(x){if(MERGED[x.id]){x.every=0;x.merged=1;}});
var openX={};
function row(x){var i=mgrInfo(x),btn;
  if(x.id==='m01'){btn='<button type="button" class="btn'+(i.todayDone?' done':'')+'" data-act="slog-open" aria-label="填報施工日誌">'+(i.todayDone?ic('check','sm')+'已填':'填日誌')+'</button>';}
  else{btn='<button type="button" class="btn'+(i.todayDone?' done':'')+'" data-act="mgr" data-id="'+x.id+'" aria-pressed="'+i.todayDone+'" aria-label="'+esc(x.t)+'：'+(i.todayDone?'取消今天的紀錄':x.every?'今天做了':'記一筆')+'">'+(i.todayDone?ic('check','sm')+'已記':x.every?'今天做了':'記一筆')+'</button>';}
  var s=x.s;if(x.id==='m01')s=s+'；職安巡檢、出工名冊與證照核對也在表單裡勾選';
  return '<div class="mrow"><span class="mt"><b>'+esc(x.t)+'</b><span>'+esc(s)+'</span>'+(typeof capsSm==='function'?capsSm(x.c):'')+'</span>'+pill(i.c,i.t)+btn+'</div>';}
function box(key,title,xs){if(!xs.length)return '';
  return '<details class="mgrx" data-mgrx="'+key+'"'+(openX[key]?' open':'')+'><summary><span>'+esc(title)+'</span><span class="n">'+xs.length+' 項</span>'+ic('chev','chev')+'</summary>'+xs.map(row).join('')+'</details>';}
window.renderMgr=function(){
  var live=MGR.filter(function(x){return !x.merged;});
  var lateN=live.filter(function(x){return mgrInfo(x).late;}).length;
  var n=document.getElementById('mgr-n'),L=document.getElementById('mgr-list');if(!L)return;
  if(n){n.textContent=lateN?'逾期 '+lateN+' 項':'';n.style.color=lateN?'var(--red)':'';}
  var daily=live.filter(function(x){return x.every===1;});
  var per=live.filter(function(x){return x.every>1;});
  var show=per.filter(function(x){var i=mgrInfo(x);return !state.mgr[x.id].last||i.c==='red'||i.c==='amber'||i.todayDone;});
  var rest=per.filter(function(x){return show.indexOf(x)<0;});
  var occ=live.filter(function(x){return x.every===0;});
  var h='<h4>每天</h4>'+daily.map(row).join('');
  if(show.length)h+='<h4>到期或還沒開始記錄</h4>'+show.map(row).join('');
  h+=box('rest','每週到每月（還沒到期）',rest)+box('occ','遇到狀況時',occ);
  L.innerHTML=h;};
document.addEventListener('toggle',function(e){var d=e.target;if(d&&d.dataset&&d.dataset.mgrx)openX[d.dataset.mgrx]=d.open;},true);
var st=document.createElement('style');
st.textContent='.mgrx{border-top:1px solid var(--border);margin-top:6px}.mgrx>summary{list-style:none;cursor:pointer;display:flex;align-items:center;gap:8px;min-height:48px;font-size:14px;font-weight:700;color:var(--text-2)}.mgrx>summary::-webkit-details-marker{display:none}.mgrx>summary .n{font-weight:500;color:var(--text-3);font-size:13px}.mgrx>summary .chev{margin-left:auto;color:var(--text-3);transition:transform .2s}.mgrx[open]>summary .chev{transform:rotate(180deg);color:var(--primary)}.mgrx>.mrow:first-of-type{border-top:0}';
document.head.appendChild(st);
var p=document.querySelector('#mgr > p.small');if(p)p.textContent='每天只要填施工日誌，職安巡檢和出工名冊在日誌表單裡勾選。每週到每月的事，到期或還沒開始記錄才會出現在這裡，做完按「今天做了」；其餘收在下面，點開可查看或記錄。';
/* CSV：併入日誌的兩項標明，不再當成例行事項 */
if(typeof csvText==='function'){var oc=csvText;window.csvText=function(){var t=oc.apply(this,arguments);
  MGR.forEach(function(x){if(!x.merged)return;t=t.split('"工地主任例行","'+x.id+'","'+x.t+'","遇到狀況時"').join('"工地主任例行","'+x.id+'","'+x.t+'","已併入施工日誌表單"');});return t;};}
/* 施工日誌表單：加兩項勾選（不預設，由你自己選），隨日誌存進 Notion，日誌明細也看得到 */
try{
  if(typeof LG_SEL!=='undefined'&&Array.isArray(LG_SEL)){['patrol','roster'].forEach(function(k){if(LG_SEL.indexOf(k)<0)LG_SEL.push(k);});}
  if(typeof LV_SEL!=='undefined'&&Array.isArray(LV_SEL)&&!LV_SEL.some(function(g){return g[0]==='工地主任每日檢查';}))LV_SEL.push(['工地主任每日檢查',[['職安巡檢','職安巡檢'],['核對出工名冊與人員證照','出工名冊與證照核對']]]);
  var ppe=document.querySelector('#slog-dlg [data-act="lgsel"][data-f="ppe"]'),card=ppe&&ppe.closest('.lg-card');
  if(card&&!document.querySelector('#slog-dlg [data-f="patrol"]')){
    var seg=function(f,lab,a,b){return '<div class="lg-row st"><span class="lbl">'+lab+'</span><div class="seg" role="group" aria-label="'+lab+'"><button type="button" class="o" data-act="lgsel" data-f="'+f+'" data-v="'+a+'" aria-pressed="false">'+a+'</button><button type="button" class="o" data-act="lgsel" data-f="'+f+'" data-v="'+b+'" aria-pressed="false">'+b+'</button></div></div>';};
    card.insertAdjacentHTML('afterend','<p class="lg-gh">工地主任每日檢查</p><div class="lg-card">'+seg('patrol','職安巡檢（高處、開口、局限空間、動火、臨時用電）','已巡檢','未巡檢')+seg('roster','核對出工名冊與人員證照','已核對','未核對')+'</div><p class="lg-gf">不預設，請依當天實際狀況勾選；會跟著日誌存進 Notion。</p>');
    if(typeof lgPaintSel==='function')lgPaintSel();}
}catch(e){}
try{renderHome();}catch(e){}
})();</script>`;
const withPairUi = (page) => { const add = PAIR_UI + LOGSYNC_UI + MGRLITE_UI; return page.includes('</body>') ? page.replace(/<\/body>(?![\s\S]*<\/body>)/, add + '</body>') : page + add; };

// 進度雲端同步：只有登入的本人能讀寫；一個帳號只有一份快照，存在 Durable Object（Vault）
const MAX_STATE = 1024 * 1024;
async function stateApi(req, env, isOwner) {
  const J = (o, st = 200) => new Response(JSON.stringify(o), { status: st, headers: { 'Content-Type': 'application/json; charset=utf-8', ...SEC } });
  if (!isOwner) return J({ error: 'auth' }, 401);
  if (!sameSite(req)) return J({ error: 'origin' }, 403);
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
const SEL = { wam: ['晴', '陰', '雨', '颱風', '其他'], wpm: ['晴', '陰', '雨', '颱風', '其他'], tech: ['有', '無'], brief: ['有', '無'], newbie: ['有', '無', '無新進勞工'], ppe: ['有', '無'], patrol: ['已巡檢', '未巡檢'], roster: ['已核對', '未核對'], qc: ['未整理', '已整理待提報', '已提報工程司'] };
const TXT = { items: '一 施工項目及數量', mat: '二 材料使用', crew: '三 人員及機具', safety: '五 其他職安衛及行政事項', test: '六 施工取樣試驗', notify: '七 通知協力廠商事項', note: '八 重要事項記錄' };
const NUM = { elapsed: '累計工期(天)', remain: '剩餘工期(天)', ext: '展延天數', plan: '預定進度%', act: '實際進度%' };
const SELNAME = { wam: '天氣上午', wpm: '天氣下午', tech: '四 技術士', brief: '勤前教育(含危害告知)', newbie: '新進勞工勞保及教育訓練', ppe: '個人防護具檢查', patrol: '職安巡檢', roster: '出工名冊與證照核對', qc: '品管自主檢查紀錄' };
const rt = (v) => { const out = []; const t = String(v || '').slice(0, 6000); for (let i = 0; i < t.length; i += 1900) out.push({ type: 'text', text: { content: t.slice(i, i + 1900) } }); return out; };
async function notion(env, path, body, method = 'POST') {
  const r = await fetch('https://api.notion.com/v1/' + path, { method, headers: { Authorization: 'Bearer ' + env.NOTION_TOKEN, 'Notion-Version': NOTION_V, 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
  let j = null; try { j = await r.json(); } catch (e) {}
  return { ok: r.ok, status: r.status, j };
}
async function logApi(req, env, isOwner) {
  const J = (o, st = 200) => new Response(JSON.stringify(o), { status: st, headers: { 'Content-Type': 'application/json; charset=utf-8', ...SEC } });
  if (!isOwner) return J({ error: 'auth' }, 401);
  if (!sameSite(req)) return J({ error: 'origin' }, 403);
  if (!env.NOTION_TOKEN || !env.NOTION_DB_ID) return J({ error: 'no_notion' }, 503);
  if (req.method === 'GET') {
    // 最近有日誌的日期（Notion 裡實際存在、未撤銷的），給「填報施工日誌」例行事項用
    if (new URL(req.url).searchParams.get('latest') !== null) {
      const r = await notion(env, `databases/${env.NOTION_DB_ID}/query`, { page_size: 50, sorts: [{ property: '日期', direction: 'descending' }] });
      if (!r.ok) return J({ error: 'notion', status: r.status, code: r.j && r.j.code }, 502);
      const ds = [];
      for (const x of r.j.results || []) { const d = x.properties && x.properties['日期'] && x.properties['日期'].date ? String(x.properties['日期'].date.start).slice(0, 10) : ''; if (/^\d{4}-\d\d-\d\d$/.test(d) && !ds.includes(d)) ds.push(d); if (ds.length >= 2) break; }
      return J({ dates: ds });
    }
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
  let r = await notion(env, 'pages', { parent: { database_id: env.NOTION_DB_ID }, properties: props });
  if (!r.ok && r.status === 400 && r.j && r.j.code === 'validation_error' && (props[SELNAME.patrol] || props[SELNAME.roster] || props[SELNAME.qc])) {
    // 資料庫還沒有「職安巡檢」「出工名冊與證照核對」欄位時，補上後再送一次
    const add = {};
    for (const k of ['patrol', 'roster', 'qc']) add[SELNAME[k]] = { select: { options: SEL[k].map((name) => ({ name })) } };
    const u = await notion(env, 'databases/' + env.NOTION_DB_ID, { properties: add }, 'PATCH');
    if (u.ok) r = await notion(env, 'pages', { parent: { database_id: env.NOTION_DB_ID }, properties: props });
  }
  if (!r.ok) return J({ error: 'notion', status: r.status, code: r.j && r.j.code, msg: r.j && r.j.message }, 502);
  return J({ ok: true, url: r.j.url });
}

export class Vault {
  constructor(ctx) { this.ctx = ctx; }
  async fetch(req) {
    const path = new URL(req.url).pathname;
    if (path === '/pair/new' || path === '/pair/redeem') return this.pair(req, path);
    const cur = (await this.ctx.storage.get('snap')) || null, rev = cur ? cur.rev : 0;
    if (req.method === 'GET') return Response.json(cur ? { state: cur.state, rev, t: cur.t } : { state: null, rev: 0, t: 0 }, { headers: { 'Cache-Control': 'no-store' } });
    const b = await req.json();
    if (b.base !== rev) return Response.json({ state: cur && cur.state, rev, t: cur ? cur.t : 0 }, { status: 409, headers: { 'Cache-Control': 'no-store' } });
    const snap = { state: b.state, rev: rev + 1, t: b.t, updated: Date.now() };
    await this.ctx.storage.put('snap', snap);
    return Response.json({ ok: true, rev: snap.rev }, { headers: { 'Cache-Control': 'no-store' } });
  }
  async pair(req, path) {
    const H = { headers: { 'Cache-Control': 'no-store' } }, now = Date.now(), b = await req.json();
    const p = (await this.ctx.storage.get('pair')) || { h: '', exp: 0, bad: 0, lock: 0 };
    if (p.lock > now) return Response.json({ error: 'locked', until: p.lock }, { status: 429, ...H });
    if (path === '/pair/new') {
      await this.ctx.storage.put('pair', { h: String(b.h || ''), exp: Number(b.exp) || 0, bad: 0, lock: 0 });
      return Response.json({ ok: true }, H);
    }
    if (p.h && p.exp > now && b.h === p.h) {
      await this.ctx.storage.put('pair', { h: '', exp: 0, bad: 0, lock: 0 });
      return Response.json({ ok: true }, H);
    }
    const bad = (p.bad || 0) + 1;
    if (bad >= 5) { const lock = now + 15 * 60e3; await this.ctx.storage.put('pair', { h: '', exp: 0, bad: 0, lock }); return Response.json({ error: 'locked', until: lock }, { status: 429, ...H }); }
    await this.ctx.storage.put('pair', { ...p, bad });
    return Response.json({ error: 'bad', left: 5 - bad }, { status: 403, ...H });
  }
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url), p = url.pathname;
    if (!env.SESSION_KEY || !env.LINE_CHANNEL_ID || !env.LINE_CHANNEL_SECRET) return html(shell('戰情室', '<h1>戰情室</h1><p>伺服器還沒設定完成</p>'), 503);
    if (p === '/auth/line/start') return start(req, env, url);
    if (p === CB) return callback(req, env, url);
    if (p === '/auth/pair') return pairRedeem(req, env, url);
    if (p === '/logout') return redirect('/', ['hss=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax']);
    if (p === '/health') return new Response(JSON.stringify({ ok: true, line: true, owner: !!allowed(env), content: !!(ENC && ENC.c), key: !!env.CONTENT_PRIV, notion: !!(env.NOTION_TOKEN && env.NOTION_DB_ID) }), { headers: { 'Content-Type': 'application/json', ...SEC } });
    const s = await unsign(env.SESSION_KEY, cookie(req, 'hss'));
    const isOwner = !!(s && allowed(env) && s.u === allowed(env));
    if (p === '/api/state') return stateApi(req, env, isOwner);
    if (p === '/api/log') return logApi(req, env, isOwner);
    if (p === '/api/pair') return pairNew(req, env, isOwner);
    if (p !== '/' && p !== '/index.html') return redirect('/');
    if (isOwner) {
      let page = null;
      try { page = await getPage(env); } catch (e) { console.log('decrypt error', e && e.message); }
      return page ? html(withPairUi(page)) : html(shell('戰情室', '<h1>戰情室</h1><p>內容還沒準備好，請稍後再試</p>'), 503);
    }
    return loginPage();
  },
};
