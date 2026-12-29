# shadowrocket-rules-auto

自托管的 **iOS Shadowrocket（小火箭）** 全自动 DNS 防泄露分流规则仓库，综合权威上游规则、严密 DNS 防泄露与苹果国内外双账号优化，**全部规则表镜像自托管在本仓库内**（彻底不怕第三方个人仓库删库）。

## 核心特性（v4 极限低延迟 + 国内外精准纯广告）

- **精准分层分流（对标 Sukka / Aethersailor 黄金顺序）**：
  - `Lan` 局域网域名与私有 IP 置顶直连；`SteamCN` 与 `MicrosoftCN`（微软更新/Office CDN）独立强制直连，不烧 VPS 流量；
  - 国内生态（抖音/小红书/微信/B站/淘宝/京东/百度/`China.list` + 短视频图片 CDN 守护集）直连，未知域名经远程 DoH 解析后按 `GEOIP,CN,DIRECT` 二次判断，国外及不确定流量走 `FINAL,PROXY,force-remote-dns`。
- **极限低延迟防 DNS 泄露**：
  - 国内直连与节点域名优先使用纯 IP 阿里/腾讯高速解析（`223.5.5.5,119.29.29.29,https://223.5.5.5/dns-query`），省去手机蜂窝下 DoH 冷启动握手延迟；
  - 未知与海外域名 `dns-server` / `fallback-dns-server` 均走代理隧道纯 IP 加密 DoH（`1.1.1.1` / `8.8.8.8` `#proxy`），彻底杜绝超时回退国内造成的 DNS 泄露与污染；
  - `block-quic = all-proxy` 保留国内 HTTP/3 加速、阻断海外 QUIC 防止代理断流；地区 `url-test` 设为 `tolerance=50` 杜绝切线抖动。
- **国内外精准纯广告拦截（仅拦确定纯广告、零下单/图片误杀、零 OOM）**：
  - 采用 **AWAvenue 秋风 `Only.Ads`（仅纯广告，剔除隐私追踪/统计埋点）+ 核心纯海外广告网络**，经电商下单（淘宝/京东/拼多多/Shopify）、支付（支付宝/Stripe/PayPal）、验证码（Turnstile/reCAPTCHA）、短视频图片 CDN 与页面分析硬白名单清洗，生成约 **~650 条 / ~20 KB 外置 `rules/AdBlockStrict.list`**，主配置仅 **~23 KB**，免安装 MITM 证书。
- **苹果全系服务走代理（含 App Store 下载 / iCloud / 系统更新 / Apple ID / TV+）**：
  - `苹果海外` 与 `苹果服务` 两个策略组均默认走 **`PROXY`**（`AppleOverseas.list` 与 `Apple.list` 均置于 `China.list` 之前），所有苹果服务器请求统一走海外代理；若某天需要临时切换为国内直连下载，可在含策略组版中把 `苹果服务` 手动切回 `DIRECT`。

---

## 四个版本任选（Shadowrocket ≥ 2.2.92）

| 版本 | 适用场景 | 订阅链接 | 二维码 |
| --- | --- | --- | :---: |
| **含策略组 · 基础版（双苹果账号推荐）** | 可按应用（AI / 流媒体 / TikTok / **苹果服务**）分别指定节点 | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-group.conf` | ![group](qrcodes/lazy-dns-group.png) |
| **含策略组 · 国内外精准去广告版（推荐主力）** | 含策略组 + 国内外精准纯广告拦截（零下单/图片误杀） | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-group-ad.conf` | ![group-ad](qrcodes/lazy-dns-group-ad.png) |
| **无策略组 · 基础版** | 最简洁，极限低延迟 | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns.conf` | ![base](qrcodes/lazy-dns.png) |
| **无策略组 · 国内外精准去广告版** | 无策略组 + 国内外精准纯广告拦截（零下单/图片误杀） | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-ad.conf` | ![ad](qrcodes/lazy-dns-ad.png) |

---

## 手机端小火箭保姆级教程（4 步搞定）

> 推荐优先使用 **「含策略组 · 基础版」**，方便随时一键切换苹果国内外账号；如后续想体验去广告，再下载「去广告版」切换对比即可。

### 第 1 步：下载配置（二选一）

**方式 A（扫码最省事）：**
1. 电脑打开本页面，找到上方表格中你想要版本的二维码。
2. 手机打开小火箭 → 先点底部 **「配置」** → 再点 **左上角扫码图标**（⚠️ 别在「首页」扫码，首页扫码是导节点用的，必须先点进「配置」再扫）。
3. 对准二维码扫描并下载。

**方式 B（复制链接）：**
1. 打开小火箭 → 点底部 **「配置」** → 点右上角 **`+`**。
2. 粘贴上方任一订阅链接（例如含策略组基础版 `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-group.conf`）→ 点 **「下载」**。

### 第 2 步：启用这个配置

在「配置」页面的 **「远程文件」** 栏里，点一下刚下载出来的配置文件（例如 `lazy-dns-group.conf`）→ 在弹出的菜单里选 **「使用配置」**。

看到上方 **「本地文件」** 中该配置文件前面出现 **✓**，就说明启用成功了。

### 第 3 步：切到分流模式

点底部回到 **「首页」** → 找到 **「全局路由」** 点进去 → 选 **「配置」**（⚠️ 千万别选成「代理」或「直连」，不然分流规则不生效）。

### 第 4 步：连接与苹果双账号切换技巧

在首页选好你的节点，打开顶部总开关连接即可（首次使用按系统提示允许添加 VPN 配置）。

- **平时使用**：策略组里的 **`苹果服务`** 默认是 `DIRECT`（国区/美区下软件满速、不费节点流量，Apple TV+ / Apple News / Apple AI / 外区 Podcasts 已经自动走国外代理）。
- **美区号绑卡/买 App 时**：在首页策略组列表里，把 **`苹果服务`** 点成 `PROXY` 或 `美国节点`，操作完再点回 `DIRECT` 即可。
- **去广告版排查提示**：如果用去广告版时遇到个别国内 App（如银行、打车、外卖）打不开或加载转圈，切回「基础版」对比即可。

---

## 10 秒检查有没有配成功

连上后做两件事：
1. 打开 **淘宝 / 百度**：秒开，且在小火箭「数据 / 日志」里看到对应请求走 `DIRECT`（直连）。
2. 手机浏览器打开 https://ipleak.net 或 https://browserleaks.com/dns ：
   - 顶部显示的是你的 **国外节点 IP**；
   - 下方 **DNS** 列表里 **没有出现国内宽带 / 阿里 / 腾讯 DNS**（只看到 Cloudflare / Google 等国外 DNS），就说明 **国内外分流 + 防 DNS 泄露全部 100% 生效**。

---

## 更新说明与上游数据源

- 每日北京时间 **09:15** 通过 GitHub Actions 自动同步权威公开上游：
  - `Johnshall/Shadowrocket-ADBlock-Rules-Forever`（基础骨架与策略组模板）
  - `SynlenceLab/SynlenceRule`（全部细分规则表，全量镜像至 `rules/` 并清洗噪声、规范 IPv6/IP-CIDR、补齐 `,no-resolve`）
  - `TG-Twilight/AWAvenue-Ads-Rule`（`Only.Ads` 纯广告专版）+ `SukkaW/Surge`（`ruleset.skk.moe`：`microsoft_cdn`）
  - `v2fly/domain-list-community` + `ACL4SSR/ACL4SSR` + `gfwlist/gfwlist`（每日编译直连/代理补集 + 国内图片 CDN 守护集）
- **本地更新方式**：内部 `rules/*.list` 规则表会由小火箭自动刷新；如需更新主 `.conf` 文件本身，进「配置 → 远程文件」点一下地址选「使用配置」即可。

## 自定义规则

直接编辑仓库根目录的 `custom-rules.txt` 并提交，Actions 会自动把你的规则置顶编译进全部 4 套配置中。
