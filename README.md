# shadowrocket-rules-auto

自托管的 **iOS Shadowrocket（小火箭）** 全自动极简分流规则仓库，**全仓仅保留唯一一条主力分流配置（`lazy-dns-ad.conf`，v4.4 Unified）**，0 策略组、0 后台测速、5 个云端合并精简表、国内外精准纯广告拦截。

## 唯一订阅地址（Shadowrocket ≥ 2.2.92）

| 唯一统一规则 | 订阅链接 | 二维码 |
| --- | --- | :---: |
| **v4.4 极简五表智能分流（国内外精准去广告·苹果全代理）** | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-ad.conf` | ![unified](qrcodes/lazy-dns-ad.png) |

## 核心特性（v4.4 长期稳定版）

- **全仓仅 1 套配置 + 5 个合并精简表（`rules/lite/`）**：
  1. `DirectPriority.list`（`DIRECT`）：局域网、私有/CGNAT IP、Steam 国内下载 CDN（`steamcontent.com`/国内镜像）、微软精确国内更新与 Office CDN（不含宽泛共享后缀 `msecnd.net`/`s-msedge.net`）；
  2. `Reject.list`（`REJECT`）：国内外精准纯广告（AWAvenue `Only.Ads` + 核心纯海外广告，白名单保护电商下单、支付、验证码、图片 CDN、移动深链 `adjust.com`/`adjust.cn` 及官方商业/归因 API `business-api.tiktok.com`、`ads-api.twitter.com`、`api-adservices.apple.com`）；
  3. `ProxyPriority.list`（`PROXY`）：苹果全系（含 `apple.com.cn`/`icloud.com.cn`/`appstore.com`/`cdn-apple-mapkit.com`）、TikTok 国际核心域与 CapCut、海外 AI 及国际版 AI（ChatGPT/Claude/Gemini/Grok、`kimi.ai`/`qwen.ai`/`minimax.io`/`qoder.com`/`lovart.ai`）、GitHub、Steam 社区与登录（`cm.steampowered.com`）、`google.cn` 等；
  4. `China.list`（`DIRECT`）：国内网站、App、国内版 AI（`kimi.com`/`moonshot.cn`/`tongyi.aliyun.com`/`minimaxi.com`/`hailuoai.com`）、上海迪士尼、完美世界国服、索尼/任天堂/亚马逊/贝宝中国等国内业务与短视频图片 CDN 守护集；
  5. `Global.list`（`PROXY`）：其余海外域名补集，未知域名经远程 DoH 后按 `GEOIP,CN,DIRECT` 二次判定，最终兜底 `FINAL,PROXY,force-remote-dns`。
- **彻底清洗宽泛关键词与共享 CDN 误匹配**：移除上游过宽的 `DOMAIN-KEYWORD`（`github`/`openai`/`paypal`/`aliyun`/`alicdn`/`officecdn`/`jav`/`amazon`）和 `DOMAIN-WILDCARD`（`windows-*.net`/`amazonaws.*`/`amazon.*`）及裸 `edgesuite.net`，避免误伤正常域名。
- **低延迟防泄露 DNS & 苹果系统兼容说明**：
  - 国内与节点域名用阿里/腾讯纯 IP 解析（`223.5.5.5,119.29.29.29,https://223.5.5.5/dns-query`），海外与未知域名走代理隧道纯 IP DoH（`1.1.1.1`/`8.8.8.8` `#proxy`），`block-quic = all-proxy`。
  - 苹果全系默认走 `PROXY`；仅在 `[Host]` 与 `skip-proxy` 保留 `captive.apple.com`（公共 Wi-Fi 认证页）与 `time.apple.com`（iOS 系统对时）两项系统底层兼容例外（iOS 实机系统旁路行为请以真机实测为准）。
- **全上游独立缓存与 168 小时告警**：`lazy.conf`、AWAvenue 广告源、Sukka `microsoft_cdn`、ACL4SSR/GFWList 四路补集与全部 34 个镜像规则表均建有独立验证缓存与真实 UTC 过期监控，上游异常自动无损回退，连续超时 > 168 小时自动报错停止异常发布。

---

## 首次使用与旧版升级步骤

1. 打开小火箭 → 点底部 **「配置」** → 扫上方二维码（或点右上角 `+` 粘贴唯一链接下载）。
2. 若此前使用过旧版配置，可在「远程文件」里对 `lazy-dns-ad.conf` 点 **「更新」** 后再点 **「使用配置」**（如列表里有旧的 `lazy-dns.conf` 或 `lazy-dns-group*.conf`，左滑删除即可）。
3. 确认首页 **「全局路由」** 为 **「配置」**，选好主力节点连接即可。

## 自定义规则

编辑仓库根目录 `custom-rules.txt` 并提交，Actions 会自动将其置顶编译进唯一配置中。
