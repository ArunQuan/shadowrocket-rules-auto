# shadowrocket-rules-auto

自托管的 **iOS Shadowrocket（小火箭）** 全自动严格分流规则仓库，遵循 **Policy v1.3**，**全仓仅保留唯一主力配置（`lazy-dns-ad.conf`，v5.3 Unified）**。与 [v2ray-rules-auto](https://github.com/ArunQuan/v2ray-rules-auto)（`Auto-v5.3`）**共用同一份规范编译产物（`geosite.dat` 中的 `PRIVATE` / `CN-STRICT` / `OVERSEAS-STRICT`）** 以及字节级一致的 `scripts/policy.json` 和 `scripts/core_expectations.json`，彻底消除双端域名分类漂移。

## 唯一订阅地址（Shadowrocket ≥ 2.2.92）

| 唯一统一规则 | 订阅链接 | 二维码 |
| --- | --- | :---: |
| **v5.3 Unified（严格海外优先·双端同源·跨国混合拆分·Steam国内下载例外·精准去广告）** | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-ad.conf` | ![unified](qrcodes/lazy-dns-ad.png) |

## Policy v1.3 规则优先级（v5.3 Unified）

0 策略组、0 后台测速、0 第三方噪声关键词，6 张云端精简规则表（`rules/lite/`）全部转码为标准小写 ASCII punycode，从上往下严格按以下顺序判定：

1. **精确自定义例外**（`custom-rules.txt`，同目标冲突自动中止；自定义的 `DIRECT`/`PROXY` 放行项会自动从 `Reject.list` 剔除，避免触发校验冲突；自定义 `PROXY` 严格限定为 `DOMAIN`/`DOMAIN-SUFFIX`，禁止 `DOMAIN-KEYWORD`/`WILDCARD`/`URL-REGEX`，且禁止落在大国内父域下）；
2. **`DirectPriority.list`（`DIRECT`）**：与 Windows 端完全一致的 `geosite:private` 局域网/路由器域名 + 私有/CGNAT IP + 中国公共 DNS（不含任何 Apple、Microsoft 或 Steam 条目）；
3. **`Reject.list`（`REJECT`）**：611 条国内外精准纯广告（与 Windows 端 100% 同步；含 6 个已核实 Apple iAd 广告域，白名单保护 `api-adservices.apple.com`、电商/支付/验证码/深链整后缀 `adjust.com`/`adjust.cn` 及蓝奏云/Spotify 音频预加载/腾讯视频调度/西瓜搜索/乐播投屏核心接口等）；
4. **`SteamDownloadCN.list`（`DIRECT`）**：**唯一海外下载直连例外**——仅精确放行 12 个经核实的中国大陆 Steam 游戏内容与补丁下载主机名（`alibaba.cdn.steampipe.steamcontent.com`、`steampipe.steamcontent.tnkjmec.com`、`dl.steam.clngaa.com`、`cdn-ali/qc/ws.content.steamchina.com` 等），严禁整段放行 `steamcontent.com`、`steamstatic.com` 或 `steamusercontent.com`；
5. **`ProxyPriority.list`（`PROXY`）**：四个固定海外站点（`cn.bing.com`、`download.microsoft.com`、`download.visualstudio.microsoft.com`、`dcn01.ps5.update.playstation.net`）、Apple 全系（含 `captive.apple.com`、`time.apple.com` 与中国区）、Microsoft 全系（含 `bingj.com`，取消全部微软国内 CDN / Office / Windows Update / NCSI 例外）、Google 全系（含 `googleapis.cn`、`gstatic.cn`、`ggpht.cn`、`google.cn`）、Steam 其余全业务、核心海外服务及非共享海外原生 IP；
6. **`Global.list`（`PROXY`）**：规范 `OVERSEAS-STRICT` 补集（含 `geolocation-!cn`、中资出海与跨国混合海外业务：`tencentcloudapi.com` 海外区域与国际 API、`ru.ccb.com` 等海外建行分支、`wetv.qq.com`、微博海外子域、`intl.miui.com`、`ap-southeast-1.volces.com`、`unionpayintl.com`、`ae-ad-1.myhuaweicloud.com`、`ap-singapore.tencentcos.com`、`ap-southeast-1.aliyuncs.com`、`global.market.xiaomi.com`、`c.mi.com`）；
7. **`China.list`（`DIRECT`）**：规范 `CN-STRICT` 国内白名单（合并 `cn ∪ geolocation-cn`，含 1,200+ 银行/政务 `.cn` 及拆分后的中国大陆云区域（含 `cn-*.log/fc/mns/ots/kms/nas/cr.aliyuncs.com`、`vod2/cos*/gz.file.myqcloud.com`、`cdn/console/api.qcloud.com`）、建行 31 省市分行、携程国内静态/图片 CDN（`dimg01..09`/`ws-*`/`pages.tripcdn.com`）、腾讯国服游戏与小程序/静态域及小米/澎湃/微博常用国内子域；与所有海外域及父域数学双向零重叠，不含裸 `.cn`）；
8. **`GEOIP,CN,DIRECT,no-resolve`**：仅对原生无域名国内 IP 生效，未知公网域名直接跳过；
9. **`FINAL,PROXY,force-remote-dns`**：所有未知公网域名（含陌生 `.cn`）与海外原生 IP 均走海外解析与代理。

## DNS 隔离与自动化容灾

- 节点引导 `proxy-dns-server` 默认使用国内纯 IP DNS（`223.5.5.5,119.29.29.29`），确保域名型节点在国内运营商环境下稳定建连；日常海外及未知域名仅走 `#proxy` DoH（`1.1.1.1` / `8.8.8.8`），`dns-fallback-system = false`、`dns-direct-system = false`、`private-ip-answer = false`，故障不回退国内 DNS；
- 若常连需要弹认证页的公共 Wi-Fi 或使用不支持 UDP 的纯 TCP 节点，可按需在 `custom-rules.txt` 放行 `DOMAIN,captive.apple.com,DIRECT`、`DOMAIN,time.apple.com,DIRECT`、`DOMAIN,msftconnecttest.com,DIRECT`；
- `[Host]` 与 `skip-proxy` 彻底清除所有公网业务通配符（含 Apple 与 `*.ccb.com`/`*.abchina.com.cn`/`*.psbc.com`），仅保留明确局域网/路由器域名与私有 IP；
- 每天北京时间 09:25（紧随 `v2ray-rules-auto` 09:10 发布后）自动同步（失败自动重试 3 次），严格校验 `policy_sha256` 一致性（策略哈希不匹配时严禁复用不兼容旧缓存），并校检全量 ~137,000+ 域名的 100% 跨端一致性、370+ 业务用例、611 条广告与 168 小时缓存容灾门禁，发现异常直接中止并保留上一稳定版本，无变更时不产生空提交。

## 首次使用与旧版升级

1. 打开小火箭 → **「配置」** → 对 `lazy-dns-ad.conf` 点 **「更新」**（或扫上方二维码下载）→ 点 **「使用配置」**。
2. 确认首页 **「全局路由」** 选 **「配置」**，切换 Wi-Fi 与蜂窝复测国内应用、Steam 下载与 Apple 服务。
