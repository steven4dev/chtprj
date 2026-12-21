# 華山弱電戰情室（Cloudflare Worker）

只有指定的一個 LINE 帳號登入後，才看得到戰情室；沒登入或其他帳號只會看到登入畫面。

- 內容：`content.enc.json`，用公鑰 `content.pub.json` 封存（ECDH P-256＋AES-GCM）。解內容的私鑰 `CONTENT_PRIV` 只存在 Cloudflare，repo 公開也看不到內容。
- 換內容：`node tools/seal.mjs content.pub.json 新的戰情室.html content.enc.json`，推上 main 就會自動重新部署。
- 部署：Actions →「部署華山戰情室」→ Run workflow。需要的 secret 寫在 `.github/workflows/deploy-huashan.yml` 開頭。
- 網址：https://huashan-war-room.yiguandao2027.workers.dev（`huashan/index.html` 是 GitHub Pages 的轉址頁）
- 登出：開 `/logout`。
