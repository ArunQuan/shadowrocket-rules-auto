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
- **免证书仅去国外广告（国内零误杀）**：去广告版在构建时自动剔除全部 `.cn` 及国内 App / 图片 CDN / 国内大厂相关的拦截规则，**绝不影响国内短视频、图片、微信、外卖与银行等正常使用**，仅屏蔽海外网站广告，且无需安装 HTTPS 解密证书（MITM）。

---

## 四个版本任选（Shadowrocket ≥ 2.2.92）

| 版本 | 适用场景 | 订阅链接 | 二维码 |
| --- | --- | --- | :---: |
| **含策略组 · 基础版（双苹果账号推荐）** | 可按应用（AI / 流媒体 / TikTok / **苹果服务**）分别指定节点 | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-group.conf` | ![group](qrcodes/lazy-dns-group.png) |
| **含策略组 · 仅去国外广告版（推荐主力）** | 含策略组 + 仅屏蔽海外广告（国内零误杀） | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-group-ad.conf` | ![group-ad](qrcodes/lazy-dns-group-ad.png) |
| **无策略组 · 基础版** | 最简洁，所有外网流量统一走当前选中节点 | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns.conf` | ![base](qrcodes/lazy-dns.png) |
| **无策略组 · 仅去国外广告版** | 无策略组 + 仅屏蔽海外广告（国内零误杀） | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-ad.conf` | ![ad](qrcodes/lazy-dns-ad.png) |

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
  - `Johnshall/Shadowrocket-ADBlock-Rules-Forever`（`lazy.conf` / `lazy_group.conf` / `sr_ad_only.conf`）
  - `SynlenceLab/SynlenceRule`（全部细分规则表，全量镜像至 `rules/` 并补全 `,no-resolve`）
  - `v2fly/domain-list-community` + `ACL4SSR/ACL4SSR` + `gfwlist/gfwlist`（每日编译直连/代理补集，代理证据一票否决直连）
- **本地更新方式**：内部 `rules/*.list` 规则表会由小火箭自动刷新；如需更新主 `.conf` 文件本身，进「配置 → 远程文件」点一下地址选「使用配置」即可。

## 自定义规则

直接编辑仓库根目录的 `custom-rules.txt` 并提交，Actions 会自动把你的规则置顶编译进全部 4 套配置中。
