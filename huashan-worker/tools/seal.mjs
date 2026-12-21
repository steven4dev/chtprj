// 換內容時用：用 Worker 的公鑰把戰情室 HTML 封存成 content.enc.json（只有 Cloudflare 上的私鑰解得開）
// 用法：node tools/seal.mjs content.pub.json 戰情室.html content.enc.json
import { readFileSync, writeFileSync } from 'node:fs';
import { webcrypto as crypto } from 'node:crypto';
const [,, pubPath, inp, out] = process.argv;
const pubJwk = JSON.parse(readFileSync(pubPath, 'utf8'));
const b64u = (u) => Buffer.from(u).toString('base64url');
const pub = await crypto.subtle.importKey('jwk', { ...pubJwk, ext: true }, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: pub }, eph.privateKey, 256);
const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
const hk = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode('huashan-content-v1') }, hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, readFileSync(inp));
const epk = await crypto.subtle.exportKey('jwk', eph.publicKey);
writeFileSync(out, JSON.stringify({ v: 1, epk: { x: epk.x, y: epk.y }, s: b64u(salt), i: b64u(iv), c: b64u(new Uint8Array(ct)) }));
console.log('封存完成', out);
