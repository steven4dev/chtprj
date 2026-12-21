// 部署時用：產生內容用的金鑰對。私鑰（JWK）只寫到 stdout 給 wrangler secret put，公鑰寫到 content.pub.json
// 用法：node tools/keygen.mjs content.pub.json | npx wrangler secret put CONTENT_PRIV
import { writeFileSync } from 'node:fs';
import { webcrypto as crypto } from 'node:crypto';
const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
const priv = await crypto.subtle.exportKey('jwk', kp.privateKey);
const pub = await crypto.subtle.exportKey('jwk', kp.publicKey);
writeFileSync(process.argv[2], JSON.stringify({ kty: 'EC', crv: 'P-256', x: pub.x, y: pub.y }));
process.stdout.write(JSON.stringify({ kty: 'EC', crv: 'P-256', x: priv.x, y: priv.y, d: priv.d }));
