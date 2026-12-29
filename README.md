# shadowrocket-rules-auto

自托管的 **iOS Shadowrocket（小火箭）** 全自动极简分流规则仓库，**全仓统一为唯一一条智能分流配置（`lazy-dns-ad.conf`，v4.3 Unified）**，0 策略组、0 后台自动测速、5 个云端合并精简规则表、国内外 640 条精准纯广告拦截。

## 唯一订阅地址（Shadowrocket ≥ 2.2.92）

| 唯一统一规则 | 订阅链接 | 二维码 |
| --- | --- | :---: |
| **极简五表智能分流（国内外精准去广告·苹果全代理）** | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-ad.conf` | ![unified](qrcodes/lazy-dns-ad.png) |

## 核心特性（v4.3 极简单一版）

- **全仓仅 1 套配置 + 5 个合并精简表（`rules/lite/`）**：
  1. `DirectPriority.list`（`DIRECT`）：局域网、私有/CGNAT IP、Steam 国内下载 CDN、微软国内更新/Office CDN；
  2. `Reject.list`（`REJECT`）：约 **640 条** 国内外精准纯广告（AWAvenue `Only.Ads` + 核心纯海外广告，白名单保护电商下单、支付、验证码与图片 CDN）；
  3. `ProxyPriority.list`（`PROXY`）：苹果全系（含 `apple.com.cn`/`icloud.com.cn`/App Store 下载）、TikTok、AI、GitHub、流媒体、`google.cn` 等优先代理；
  4. `China.list`（`DIRECT`）：国内网站、App、短视频图片 CDN 守护集及国内补集；
  5. `Global.list`（`PROXY`）：其余海外域名补集，未知域名经远程 DoH 后按 `GEOIP,CN,DIRECT` 二次判定，兜底 `FINAL,PROXY,force-remote-dns`。
- **彻底清洗宽泛关键词与共享 CDN 误匹配**：
  - 移除上游过宽的 `DOMAIN-KEYWORD`（`github`/`openai`/`paypal`/`aliyun`/`alicdn`/`officecdn`/`jav`/`amazon`）和 `DOMAIN-WILDCARD`（`windows-*.net`/`amazonaws.*`/`amazon.*`），彻底杜绝 `hellogithub.com`、`openailab.com`、`paypal.com.cn`、`windows-abc.net` 等边界误判；
  - `www.xbox.com`、`steamusercontent.com`、`steamserver.net`、`login.microsoftonline.com` 与电脑端 `v2rayN` 100% 对齐走代理。
- **极限低延迟防 DNS 泄露 & 苹果系统兼容说明**：
  - 国内与节点域名用阿里/腾讯纯 IP 解析（`223.5.5.5,119.29.29.29,https://223.5.5.5/dns-query`），海外与未知域名走代理隧道纯 IP DoH（`1.1.1.1`/`8.8.8.8` `#proxy`），`block-quic = all-proxy`。
  - 苹果全系服务器默认走 `PROXY`；仅在 `[Host]` 与 `skip-proxy` 保留 `captive.apple.com`（公共 Wi-Fi 认证页）与 `time.apple.com`（iOS 系统对时）两项系统底层例外。
- **全上游缓存容灾**：`lazy.conf`、AWAvenue 纯广告源、Sukka `microsoft_cdn` 与全部 34 个上游规则表均建有本地验证缓存，上游 503 自动回退；按真实 UTC 经过时长监控，连续故障超过 **168 小时（7 天）** 自动报错告警。

---

## 手机端小火箭 4 步启用

1. 打开小火箭 → 点底部 **「配置」** → 点左上角扫码图标扫上方二维码（或点右上角 `+` 粘贴上方唯一链接点「下载」）。
2. 在「远程文件」栏点击 `lazy-dns-ad.conf` → 选 **「使用配置」**（看到本地文件出现 `✓`）。
3. 回到 **「首页」** → **「全局路由」** 选 **「配置」**。
4. 选好你的主力节点，打开顶部总开关连接即可。

## 自定义规则

编辑仓库根目录 `custom-rules.txt` 并提交，Actions 会自动把你的规则置顶编译进唯一配置中。
