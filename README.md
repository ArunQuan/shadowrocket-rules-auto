# shadowrocket-rules-auto

自托管的 **iOS Shadowrocket（小火箭）** 全自动严格分流规则仓库，遵循 **策略版本 1.0**，**全仓仅保留唯一主力配置（`lazy-dns-ad.conf`，v5.0 Unified）**，与 [v2ray-rules-auto](https://github.com/ArunQuan/v2ray-rules-auto) 共用字节级一致的 `scripts/policy.json` 与 `scripts/core_expectations.json`。

## 唯一订阅地址（Shadowrocket ≥ 2.2.92）

| 唯一统一规则 | 订阅链接 | 二维码 |
| --- | --- | :---: |
| **v5.0 Unified（严格海外优先·Steam国内下载例外·精准去广告）** | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-ad.conf` | ![unified](qrcodes/lazy-dns-ad.png) |

## 策略版本 1.0 规则优先级（v5.0 Unified）

0 策略组、0 后台测速、6 张云端精简规则表（`rules/lite/`），从上往下严格按以下顺序判定：

1. **精确自定义例外**（`custom-rules.txt`，同目标冲突自动中止构建）；
2. **`DirectPriority.list`（`DIRECT`）**：仅明确本地/局域网设备名与私有/CGNAT IP（不含任何 Apple、Microsoft 或 Steam 条目）；
3. **`Reject.list`（`REJECT`）**：611 条国内外精准纯广告（含 5 个已核实的 Apple iAd 广告域；白名单保护 `api-adservices.apple.com`、电商/支付/验证码/深链整后缀 `adjust.com`/`adjust.cn` 及蓝奏云/Spotify 音频预加载/腾讯视频调度/西瓜搜索/乐播投屏核心接口等）；
4. **`SteamDownloadCN.list`（`DIRECT`）**：**唯一海外下载直连例外**——仅精确放行 12 个经核实的中国大陆 Steam 游戏内容与补丁下载主机名（`alibaba.cdn.steampipe.steamcontent.com`、`steampipe.steamcontent.tnkjmec.com`、`dl.steam.clngaa.com`、`cdn-ali/qc/ws.content.steamchina.com` 等），严禁整段放行 `steamcontent.com`、`SteamCN.list`、`steamstatic.com` 或 `steamusercontent.com`；
5. **`ProxyPriority.list`（`PROXY`）**：四个固定海外站点（`cn.bing.com`、`download.microsoft.com`、`download.visualstudio.microsoft.com`、`dcn01.ps5.update.playstation.net`）、Apple 全系（含 `captive.apple.com`、`time.apple.com` 与中国区）、Microsoft 全系（取消全部微软国内 CDN / Office / Windows Update / NCSI / `oneclient.sfx.ms` 例外）、Google 全系（含 `googleapis.cn`、`gstatic.cn`、`ggpht.cn`、`google.cn`）、Steam 其余全业务（登录/CM/商店/社区/海外下载/客户端更新 `client-update.queniuqe.com`/`*.8686c.com`）与核心海外服务；
6. **`Global.list`（`PROXY`）**：其余已知海外服务补集（排在国内白名单之前）；
7. **`China.list`（`DIRECT`）**：已确认的国内业务白名单（银行、政务、电商、国内应用、国内版 AI 与完美世界独立国服；数学保证与所有海外域及其父域零重叠，不含裸 `.cn`）；
8. **`GEOIP,CN,DIRECT,no-resolve`**：仅对原生无域名国内 IP 生效，未知公网域名直接跳过；
9. **`FINAL,PROXY,force-remote-dns`**：所有未知公网域名（含陌生 `.cn`）与海外原生 IP 均走海外解析与代理。

## DNS 隔离与使用提示

- 海外及未知域名仅走 `#proxy` DoH（`1.1.1.1` / `8.8.8.8`），`dns-fallback-system = false`、`dns-direct-system = false`，故障不回退国内 DNS；
- 节点引导 `proxy-dns-server` 设为海外 DoH（建议节点尽量填写固定 IP 并保留原有 TLS SNI；若节点必须使用域名且国内直连 DoH 首次建连超时，请按需在节点中改用 IP）；
- `[Host]` 与 `skip-proxy` 已彻底清除 `captive.apple.com` 与 `time.apple.com`，仅保留明确局域网/路由器域名（`miwifi.com`/`tplogin.cn`/`router.asus.com`/`*.lan`/`*.home.arpa`/`*.internal`/`*.localdomain`）走系统本地 DNS；公共 Wi-Fi 认证页与系统对时（需节点支持 UDP）请以 iPhone 真机实测为准；
- 保留 `allow-dns-svcb = false` 并移除 `allow-dns-all = false`（恢复 `TXT`/`SRV`/`MX`/`PTR` 正常查询），`hijack-dns` 覆盖 `8.8.8.8`/`8.8.4.4`/`1.1.1.1`/`1.0.0.1`，`block-quic = all-proxy`，`ipv6 = false`。

## 首次使用与旧版升级

1. 打开小火箭 → **「配置」** → 对 `lazy-dns-ad.conf` 点 **「更新」**（或扫上方二维码下载）→ 点 **「使用配置」**。
2. 确认首页 **「全局路由」** 选 **「配置」**，切换 Wi-Fi 与蜂窝复测国内应用、Steam 下载与 Apple 服务。
