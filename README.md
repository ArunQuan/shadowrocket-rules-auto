# shadowrocket-rules-auto

自托管的 **iOS Shadowrocket（小火箭）** 全自动极简分流规则仓库，**全仓仅保留唯一一条主力分流配置（`lazy-dns-ad.conf`，v4.5 Unified）**，0 策略组、0 后台测速、5 个云端合并精简表、国内外精准纯广告拦截（无实质规则变化时不产生无意义空提交）。

## 唯一订阅地址（Shadowrocket ≥ 2.2.92）

| 唯一统一规则 | 订阅链接 | 二维码 |
| --- | --- | :---: |
| **v4.5 极简五表智能分流（国内外精准去广告·苹果全代理）** | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-ad.conf` | ![unified](qrcodes/lazy-dns-ad.png) |

## 核心特性（v4.5 长期稳定版）

- **全仓仅 1 套配置 + 5 个合并精简表（`rules/lite/`）**：
  1. `DirectPriority.list`（`DIRECT`）：局域网、私有/CGNAT IP、`captive.apple.com`/`time.apple.com`、Steam 国服与国内下载 CDN（`steamcontent.com`/`*.csgo.wmsj.cn`/`*.dota2.wmsj.cn`/`wmsjsteam.com`）、PlayStation 国行更新（`dcn01.ps5.update.playstation.net`）、微软精确国内更新与 Office CDN（不含宽泛共享后缀 `msecnd.net`/`s-msedge.net`）；
  2. `Reject.list`（`REJECT`）：国内外精准纯广告（AWAvenue `Only.Ads` + 核心纯海外广告含 `doubleclick.cn`/`googleadsserving.cn`；与 Windows 端 100% 同步白名单，保护电商下单、支付、验证码、图片 CDN、移动深链整后缀 `adjust.com`/`adjust.cn` 及蓝奏云/Spotify 音频预加载/腾讯视频调度/西瓜搜索/乐播投屏核心接口等正常业务）；
  3. `ProxyPriority.list`（`PROXY`）：苹果全系（已剥离全局 `akadns.net`）、TikTok 国际核心域（含 `byteglb.com`/`byteoversea.net`）与 CapCut、海外及国际版 AI、常见被封/纯海外业务（PikPak、Sci-Hub、HoYoverse 国际服、Alibaba Cloud 国际站、Oracle/JetBrains 等）、GitHub、Steam 社区/登录（`cm.steampowered.com`）、`google.cn`；
  4. `China.list`（`DIRECT`）：国内网站、App、国内版 AI、上海迪士尼、完美世界国服、索尼/任天堂/亚马逊/贝宝中国与短视频图片 CDN 守护集（已修正 `v2fly` 递归 `@!cn` 过滤，且不再遮蔽微软海外域如 `outlook.com`/`office.com`/`aka.ms`/`msauth.net`/`visualstudio.com`/`xboxlive.com`/`windows.net`）；
  5. `Global.list`（`PROXY`）：其余海外域名补集（全类型跨层去重，零裸 IPv4 畸形规则），未知域名经远程 DoH 后按 `GEOIP,CN,DIRECT` 二次判定，最终兜底 `FINAL,PROXY,force-remote-dns`。
- **深度清洗规则噪声**：彻底剥离裸 `akadns.net`、裸 `edgesuite.net`、过宽 `DOMAIN-KEYWORD`（`porn`/`spotify`/`tiktok`/`telegram`/`twitter`/`facebook`/`antigravity`/`github`/`openai`/`paypal`/`amazon`/`jav`）、过宽 `DOMAIN-WILDCARD`（`apple.*`/`iphone.*`/`youtube.*`/`amazonaws.*`）、`Netflix.list` 大段公有云 `IP-CIDR` 与 `AI.list` 整条 Vultr ASN（`IP-ASN,20473`）。
- **低延迟防泄露 DNS & 内网路由器兼容**：
  - 国内与节点域名用阿里/腾讯纯 IP 解析（`223.5.5.5,119.29.29.29,https://223.5.5.5/dns-query`），海外与未知域名走代理隧道纯 IP DoH（`1.1.1.1`/`8.8.8.8` `#proxy`），`hijack-dns` 同时劫持 `8.8.8.8`/`8.8.4.4`/`1.1.1.1`/`1.0.0.1`，`block-quic = all-proxy`；
  - 保留 `allow-dns-svcb = false`（防 HTTPS/SVCB 绕过）并移除过于激进的 `allow-dns-all = false`（恢复企业邮箱/CalDAV/VoIP 所需的 `TXT`/`SRV`/`MX`/`PTR` 正常查询）；保持 `ipv6 = false` 规避国内移动网络双栈回退抖动；
  - `[Host]` 与 `skip-proxy` 同时放行 `captive.apple.com`、`time.apple.com` 及常见局域网/路由器域名（`miwifi.com`/`tplogin.cn`/`router.asus.com`/`*.lan`/`*.home.arpa`/`*.internal`/`*.localdomain`）走系统本地 DNS，内网访问与 iOS 对时不受影响。
- **全上游独立缓存与 168 小时告警**：`lazy.conf`、AWAvenue 广告源、Sukka `microsoft_cdn`、ACL4SSR/GFWList 四路补集与全部 34 个镜像规则表均建有独立验证缓存与基于 `first_failure_at` 的真实 168 小时熔断保护。

---

## 首次使用与旧版升级步骤

1. 打开小火箭 → 点底部 **「配置」** → 扫上方二维码（或点右上角 `+` 粘贴唯一链接下载）。
2. 若此前使用过旧版配置，可在「远程文件」里对 `lazy-dns-ad.conf` 点 **「更新」** 后再点 **「使用配置」**。
3. 确认首页 **「全局路由」** 为 **「配置」**，选好主力节点连接即可。

## 自定义规则

编辑仓库根目录 `custom-rules.txt` 并提交，Actions 会自动将其置顶编译进唯一主力配置 `lazy-dns-ad.conf` 中（`DOMAIN-SUFFIX` 放行规则会自动按后缀避让广告拦截）。
