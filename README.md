# shadowrocket-rules-auto

自托管的 **iOS Shadowrocket（小火箭）** 全自动极简分流规则仓库，主打 **「极简、低延迟、高准确率、全自动维护」**。全部规则表均由 GitHub Actions 每日拉取、清洗、去重、合并并自托管在本仓库内，彻底摆脱第三方上游删库或限流风险。

## 核心特性（v4.2 Lite 极简五表 + 国内外精准纯广告）

- **极简主力架构（39 表合并精简为 5 表，0 策略组、0 后台测速）**：
  - 主力无策略组版（`lazy-dns-ad.conf`）将所有上游规则在云端清洗、去重并按出口合并为 **5 个精简表（`rules/lite/`）**，减少 **87%** 客户端规则拉取请求，取消 24 个冗余策略组与 6 个地区后台 `url-test` 测速，日常只需在首页选定一个节点即可全自动分流：
    1. `rules/lite/DirectPriority.list`（`DIRECT`）：局域网、私有/CGNAT IP、`SteamCN`、微软国内更新/Office CDN；
    2. `rules/lite/Reject.list`（`REJECT`）：约 **640 条** 国内外精准纯广告（基础版 `lazy-dns.conf` 不含此表）；
    3. `rules/lite/ProxyPriority.list`（`PROXY`）：苹果全系、AI、TikTok、流媒体、GitHub、`google.cn` 等优先代理；
    4. `rules/lite/China.list`（`DIRECT`）：国内网站、App、图片/短视频 CDN 守护集及国内补集；
    5. `rules/lite/Global.list`（`PROXY`）：其余海外域名补集，未知域名经远程 DoH 后按 `GEOIP,CN,DIRECT` 二次判定，最终兜底 `FINAL,PROXY,force-remote-dns`。
  - 如需按地区为 AI / Netflix / TikTok / 苹果服务分别指定不同国家 VPS，继续完整保留 **含策略组备用版（`lazy-dns-group*.conf`）**。
- **极限低延迟防 DNS 泄露**：
  - 国内直连与节点域名优先使用纯 IP 阿里/腾讯高速解析（`223.5.5.5,119.29.29.29,https://223.5.5.5/dns-query`），省去蜂窝网络下 DoH 握手延迟；
  - 未知与海外域名 `dns-server` / `fallback-dns-server` 均走代理隧道纯 IP DoH（`1.1.1.1` / `8.8.8.8` `#proxy`），彻底杜绝回退国内导致的 DNS 泄露；
  - `block-quic = all-proxy` 保留国内 HTTP/3 加速、限制海外 QUIC 避免弱 UDP 节点断流；清洗了 AWS / CloudFront / Cloudflare Challenge / OneTrust / DigiCert / Akamai `edgesuite.net` 等共享 CDN 误匹配。
- **国内外精准纯广告拦截（仅拦确定纯广告、零下单/图片误杀、零 OOM）**：
  - 采用 **AWAvenue 秋风 `Only.Ads` + 核心纯海外广告网络**，经电商下单（淘宝/京东/拼多多/Shopify）、支付（支付宝/Stripe/PayPal）、验证码（Turnstile/reCAPTCHA）、短视频图片 CDN 与页面分析白名单过滤，并配本地验证缓存回退与防缩水门禁（`< 500` 条或缩水 `> 20%` 自动中止），免安装 MITM 证书。
- **苹果全系服务默认走代理（含 App Store 下载 / iCloud / 系统更新 / Apple ID / 内购 / TV+ / `.com.cn`）**：
  - 全部 4 套配置均将苹果全系服务器（包括国区 `apple.com.cn`、`icloud.com.cn` 与 App Store 下载 CDN）置于 `China.list` 之前并默认走 **`PROXY`**。
  - **两项系统底层兼容性例外**：为避免 iOS 公共 Wi-Fi 认证弹窗失效与系统时钟失步，仅在 `[Host]`（及 `skip-proxy`）保留 `captive.apple.com = server:system` 与 `time.apple.com = server:system`。

---

## 四个版本任选（Shadowrocket ≥ 2.2.92）

| 版本 | 适用场景 | 订阅链接 | 二维码 |
| --- | --- | --- | :---: |
| **极简无策略组 · 5 表精准去广告版（⭐ 推荐主力）** | 5 个合并表、0 策略组、0 后台测速、640 条纯广告拦截、苹果全代理 | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-ad.conf` | ![ad](qrcodes/lazy-dns-ad.png) |
| **极简无策略组 · 4 表基础版** | 4 个合并表、0 策略组、不去广告、最简低延迟 | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns.conf` | ![base](qrcodes/lazy-dns.png) |
| **含策略组备用 · 精准去广告版** | 需为 AI / 流媒体 / TikTok / 苹果分别指定不同国家节点时使用 | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-group-ad.conf` | ![group-ad](qrcodes/lazy-dns-group-ad.png) |
| **含策略组备用 · 基础版** | 多区节点分流、不去广告 | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-group.conf` | ![group](qrcodes/lazy-dns-group.png) |

---

## 手机端小火箭保姆级教程（4 步搞定）

> 日常主力直接用 **「极简无策略组 · 5 表精准去广告版（`lazy-dns-ad.conf`）」** 即可，选一个好节点后全程零维护；仅当你有多国 VPS 需要按应用分流时，再选「含策略组备用版」。

### 第 1 步：下载配置（二选一）

**方式 A（扫码最省事）：**
1. 电脑打开本页面，找到上方表格中主力版（`lazy-dns-ad.conf`）的二维码。
2. 手机打开小火箭 → 先点底部 **「配置」** → 再点 **左上角扫码图标**（⚠️ 别在「首页」扫码，首页扫码是导节点用的，必须先点进「配置」再扫）。
3. 对准二维码扫描并下载。

**方式 B（复制链接）：**
1. 打开小火箭 → 点底部 **「配置」** → 点右上角 **`+`**。
2. 粘贴订阅链接（推荐主力：`https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-ad.conf`）→ 点 **「下载」**。

### 第 2 步：启用这个配置

在「配置」页面的 **「远程文件」** 栏里，点一下刚下载出来的配置文件（例如 `lazy-dns-ad.conf`）→ 在弹出的菜单里选 **「使用配置」**。

看到上方 **「本地文件」** 中该配置文件前面出现 **✓**，就说明启用成功了。

### 第 3 步：切到分流模式

点底部回到 **「首页」** → 找到 **「全局路由」** 点进去 → 选 **「配置」**（⚠️ 千万别选成「代理」或「直连」，不然分流规则不生效）。

### 第 4 步：连接与苹果/去广告说明

在首页选好你的代理节点，打开顶部总开关连接即可（首次使用按系统提示允许添加 VPN 配置）。

- **苹果全系默认走代理**：App Store 下载、系统更新、iCloud、Apple ID 登录与内购均默认走代理节点（除 `captive.apple.com` 与 `time.apple.com` 两项系统底层联网对时例外）。如使用含策略组备用版，想临时走直连下大文件时，可在策略组中手动把 `苹果服务` 切为 `DIRECT`。
- **去广告版排查提示**：本仓库仅拦截约 640 条纯广告域名（已白名单保护电商、支付、验证码与图片 CDN）；若偶遇个别 App 异常，切到 `lazy-dns.conf` 基础版对比即可。

---

## 10 秒检查有没有配成功

连上后做两件事：
1. 打开 **淘宝 / 百度**：秒开，且在小火箭「数据 / 日志」里看到对应请求走 `DIRECT`（直连）。
2. 手机浏览器打开 https://ipleak.net 或 https://browserleaks.com/dns ：
   - 顶部显示的是你的 **国外节点 IP**；
   - 下方 **DNS** 列表里 **没有出现国内宽带 / 阿里 / 腾讯 DNS**（只看到 Cloudflare / Google 等国外 DNS），就说明 **国内外分流 + 防 DNS 泄露全部 100% 生效**。

---

## 自动更新与容灾机制

- 每日北京时间 **09:15** 通过 GitHub Actions 自动拉取上游、清洗共享 CDN、合并 5 表、执行全量 640 条广告与四套配置路由回归测试后发布：
  - `Johnshall/Shadowrocket-ADBlock-Rules-Forever`（配置骨架与策略组模板）
  - `SynlenceLab/SynlenceRule`（细分规则表镜像与清洗）
  - `TG-Twilight/AWAvenue-Ads-Rule`（`Only.Ads` 纯广告专版，含本地缓存与防缩水门禁）+ `SukkaW/Surge`（`microsoft_cdn`）
  - `v2fly/domain-list-community` + `ACL4SSR/ACL4SSR` + `gfwlist/gfwlist`
- **容灾保护**：上游偶发 503/限流时自动回退最近一次验证通过的本地缓存；按真实 UTC 经过时长统计异常，连续故障超过 **168 小时（7 天）** 自动失败告警。
- **本地更新方式**：`rules/lite/*.list` 会由小火箭每日自动刷新；当主 `.conf` 本身有版本升级（如本次升级到 v4.2 Lite 5 表）时，请进「配置 → 远程文件」重新下载并点「使用配置」。

## 自定义规则

直接编辑仓库根目录的 `custom-rules.txt` 并提交，Actions 会自动把你的规则置顶编译进全部 4 套配置中。
