# shadowrocket-rules-auto

自托管的 **iOS Shadowrocket（小火箭）** 全自动 DNS 防泄露分流规则仓库，综合权威上游规则、严密 DNS 防泄露与苹果国内外双账号优化，**全部规则表镜像自托管在本仓库内**（彻底不怕第三方个人仓库删库）。

## 核心特性

- **精准国内外分流**：确定的国内域名 + 服务器在国内（`GEOIP,CN`）→ **走国内直连**；国外域名 + 未知/不确定流量 → **走国外代理（`FINAL,PROXY,force-remote-dns`）**。
- **严密防 DNS 泄露**：
  - 未知域名预解析通过代理隧道访问 Cloudflare / Google DoH（`#proxy`），不经过国内 DNS；
  - 国内直连与节点域名解析走阿里 / 腾讯加密 DoH，禁止回落系统 DNS（`dns-fallback-system = false`）；
  - 全部镜像 `rules/*.list` 中的 IP 类规则强制补齐 `,no-resolve`，每次构建由 `scripts/verify.py` 自动断言审计。
- **苹果国内外双账号友好**：
  - 常规 App Store 下载 CDN、系统更新、国内 iCloud 默认走国内直连（满速下载、不浪费节点流量）；
  - 纯海外苹果专属服务（Apple TV+、Apple News、Apple Intelligence、外区 Podcasts）通过 `rules/AppleOverseas.list` 自动走代理；
  - **含策略组版**内置独立的 **`苹果服务`** 策略组（默认 `DIRECT`，美区 Apple ID 绑卡/消费时首页 1 秒切至国外节点，用完切回即可）。
- **免证书去广告**：去广告版直接内嵌纯域名拦截规则，无需安装 HTTPS 解密证书（MITM）。

---

## 四个版本任选（Shadowrocket ≥ 2.2.92）

| 版本 | 适用场景 | 订阅链接 | 二维码 |
| --- | --- | --- | :---: |
| **含策略组 · 基础版（双苹果账号推荐）** | 可按应用（AI / 流媒体 / TikTok / **苹果服务**）分别指定节点 | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-group.conf` | ![group](qrcodes/lazy-dns-group.png) |
| **含策略组 · 去广告版** | 含策略组 + 免证书去广告 | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-group-ad.conf` | ![group-ad](qrcodes/lazy-dns-group-ad.png) |
| **无策略组 · 基础版** | 最简洁，所有外网流量统一走当前选中节点 | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns.conf` | ![base](qrcodes/lazy-dns.png) |
| **无策略组 · 去广告版** | 无策略组 + 免证书去广告 | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-ad.conf` | ![ad](qrcodes/lazy-dns-ad.png) |

---

## 使用步骤

1. 打开小火箭，切到底部 **「配置」** 页面，点左上角扫码（或点右上角 `+` 粘贴上面任一订阅链接）下载。
2. 在 **「远程文件」** 中点击刚添加的配置，选 **「使用配置」**。
3. 回到首页，确保 **「全局路由」** 选为 **「配置」**，开启连接开关即可。
4. 建议先试 **基础版**；如果用 **去广告版** 时遇到个别国内 App 异常，切回基础版对比即可。

---

## 上游数据源与更新频率

- 每日北京时间 **09:15** 通过 GitHub Actions 自动同步权威公开上游：
  - `Johnshall/Shadowrocket-ADBlock-Rules-Forever`（`lazy.conf` / `lazy_group.conf` / `sr_ad_only.conf`）
  - `SynlenceLab/SynlenceRule`（全部细分规则表，全量镜像至 `rules/` 并补全 `,no-resolve`）
  - `v2fly/domain-list-community` + `ACL4SSR/ACL4SSR` + `gfwlist/gfwlist`（每日编译直连/代理补集，代理证据一票否决直连）

## 自定义规则

直接编辑仓库根目录的 `custom-rules.txt` 并提交，Actions 会自动把你的规则置顶编译进全部 4 套配置中。
