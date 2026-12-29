# shadowrocket-rules-auto

自托管的 **iOS Shadowrocket（小火箭）** 全自动严格分流规则仓库，遵循 **Policy v1.4**，**全仓仅保留唯一主力配置（`lazy-dns-ad.conf`，v5.4 Unified）**。与 [v2ray-rules-auto](https://github.com/ArunQuan/v2ray-rules-auto)（`Auto-v5.4`）**共用同一份规范编译产物（`geosite.dat` 中的 `PRIVATE` / `CN-STRICT` / `OVERSEAS-STRICT`）** 以及字节级一致的 `scripts/policy.json` 和 `scripts/core_expectations.json`，彻底消除双端域名分类漂移。

## 唯一订阅地址（Shadowrocket ≥ 2.2.92）

| 唯一统一规则 | 订阅链接 | 二维码 |
| --- | --- | :---: |
| **v5.4 Unified（严格海外优先·双端同源·DOMAIN-SET低内存·Steam国内下载例外·精准去广告）** | `https://raw.githubusercontent.com/ArunQuan/shadowrocket-rules-auto/main/lazy-dns-ad.conf` | ![unified](qrcodes/lazy-dns-ad.png) |

## Policy v1.4 规则优先级（v5.4 Unified · 5 表极简低内存架构）

0 策略组、0 后台测速、0 第三方噪声关键词、**彻底移除冗余 `Global.list`（净省 27,000+ 条与 805 KB）**；纯域名重表改用小火箭原生前缀树压缩的 **`DOMAIN-SET`**（`RULE-SET` 混合规则从 13.8 万条压降至不足 500 条，规则总下载体积减半，显著降低 iOS 50 MB 内存硬顶断流风险）：

1. **精确自定义例外**（`custom-rules.txt`，同目标冲突自动中止；自定义的 `DIRECT`/`PROXY` 放行项会自动从 `Reject.domainset.list` 剔除，避免触发校验冲突；自定义 `PROXY` 严格限定为 `DOMAIN`/`DOMAIN-SUFFIX`，禁止 `DOMAIN-KEYWORD`/`WILDCARD`/`URL-REGEX`，且禁止落在大国内父域下）；
2. **`RULE-SET` `DirectPriority.list`（`DIRECT`）**：与 Windows 端完全对齐的 `geosite:private` 局域网/路由器域名 + 私有/CGNAT IP + 中国公共 DNS（IPv4/IPv6 与域名均已同步）；
3. **`DOMAIN-SET` `Reject.domainset.list`（`REJECT`）**：国内外精准纯广告（与 Windows 端 100% 同步；含 6 个已核实 Apple iAd 广告域，白名单保护 `api-adservices.apple.com`、电商/支付/京东活动页 `sh.jd.com`/`wn.x.jd.com`/智能电视服务/深链 `adjust.com`/`adjust.cn`/蓝奏云/Spotify 音频预加载/腾讯视频调度/西瓜搜索/乐播投屏核心接口等）；
4. **`DOMAIN-SET` `SteamDownloadCN.domainset.list`（`DIRECT`）**：**唯一海外下载直连例外**——仅精确放行 12 个经核实的中国大陆 Steam 游戏内容与补丁下载主机名，严禁整段放行 `steamcontent.com`、`steamstatic.com` 或 `steamusercontent.com`；
5. **`RULE-SET` `ProxyPriority.list`（`PROXY`）**：四个固定海外站点、Apple 全系（含 `captive.apple.com`、`time.apple.com` 与中国区）、Microsoft 全系（取消全部微软国内 CDN / Office / Windows Update / NCSI 例外）、Google 全系、Steam 其余全业务、核心海外服务及非共享海外原生 IP；
6. **`DOMAIN-SET` `China.domainset.list`（`DIRECT`）**：规范 `CN-STRICT` 国内白名单（合并 `cn ∪ geolocation-cn`，含 1,200+ 银行/政务 `.cn`、主流三甲医院与城商行，以及拆分后的中国大陆云区域、建行 31 省市分行、31 省移动、携程 `dimg01..20`/国内 CDN、腾讯国服游戏/QQ音乐/腾讯视频/微信读书/起点/应用宝及小米/澎湃/微博常用国内子域；与全部 `OVERSEAS-STRICT` 数学双向零重叠，不含裸 `.cn`）；
7. **`GEOIP,CN,DIRECT,no-resolve`**：仅对原生无域名国内 IP 生效，未知公网域名直接跳过；
8. **`FINAL,PROXY,force-remote-dns`**：所有已知海外补集、未知公网域名（含陌生 `.cn`）与海外原生 IP 均走海外解析与代理（与 Windows `OVERSEAS-STRICT + 未知域名代理` 100.00% 等价）。

## DNS 隔离与自动化容灾

- 节点引导 `proxy-dns-server` 默认使用国内纯 IP DNS（`223.5.5.5,119.29.29.29`），确保域名型节点在国内运营商环境下稳定建连；日常海外及未知域名仅走 `#proxy` DoH（`1.1.1.1` / `8.8.8.8`），`dns-fallback-system = false`、`dns-direct-system = false`，故障不回退国内 DNS；
- 开启 `private-ip-answer = true` 确保 `[Host]` 下的路由器/NAS 等局域网域名可正常返回私网 IP（公网未知域名因 `GEOIP,CN,DIRECT,no-resolve` 跳过域名仍强制走代理，不受 DNS 重绑定影响）；
- 若常连需要弹认证页的公共 Wi-Fi 或使用不支持 UDP 的纯 TCP 节点，可按需在 `custom-rules.txt` 放行 `DOMAIN,captive.apple.com,DIRECT`、`DOMAIN,time.apple.com,DIRECT`、`DOMAIN,msftconnecttest.com,DIRECT`；
- `[Host]` 与 `skip-proxy` 彻底清除所有公网业务通配符，仅保留明确局域网/路由器域名与私有 IP；
- 每天北京时间 09:40（在 `v2ray-rules-auto` 09:10 发布 30 分钟后）自动同步（失败自动重试 3 次），严格校验 `policy_sha256` 一致性，并校检全量 ~138,000+ 域名的 100% 跨端一致性、420+ 业务用例、全量广告与 168 小时缓存容灾门禁，发现异常直接中止并保留上一稳定版本，无变更时不产生空提交。

## 首次使用与旧版升级

1. 打开小火箭 → **「配置」** → 对 `lazy-dns-ad.conf` 点 **「更新」**（或扫上方二维码下载）→ 点 **「使用配置」**。
2. 确认首页 **「全局路由」** 选 **「配置」**，切换 Wi-Fi 与蜂窝复测国内应用、Steam 下载与 Apple 服务。
