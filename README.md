# gcp-credit-vpn

中文 | [English](./README.en.md)

把 Google Cloud 赠金（Google AI Pro / Ultra 每月赠金，或 `$300` 试用金）一键变成自用 VPN（VLESS + Reality / Hysteria 2）。**不用买域名**，主打抗干扰、防误扣卡、安全隔离。

## 设计亮点

- **防封与极致性能（$0 额外成本）**：内置直连质量探测脚本按**丢包 + 中位/P95 延迟 + 抖动**实测香港 / 东京 / 台湾 / 新加坡 / 首尔选出单个最优亚太主区，多样本洁净 IP 验收后再转静态 IP；服务端采用 **CAKE/FQ 抗 Bufferbloat 队列**（无每分钟队列重置）+ 完整 Linux BBR/TCP 内核与 systemd 抗 OOM 加固；默认仅部署 TCP 443 **VLESS + Reality**（`$40+` 档采用「单亚太主力 + 美西免费热备」跨洋冗余而非堆叠邻近亚太区，避免晚高峰共出口同步丢包，并规避 Hysteria 2 在小核机器上的高 CPU 开销及 Brutal/UDP 端口跳跃触发 GCP 出站 DoS 误报；如需 Hysteria 2 仅按需开启单端口 BBR 模式），并支持 AI 一键蓝绿换 IP。
- **不超赠金（防扣卡）**：默认 Standard 网络白嫖每月 `200 GiB` 免费出站，部署前先算账准入，配套四层熔断（VM 开机门禁 + 60 秒硬停、净/总预算自动解绑、到期前自动解绑、关闭 GCS 软删除与日志瘦身）。
- **云端安全隔离**：独立 GCP 项目，全程无静态私钥，公开订阅与私有解绑服务权限分离；禁用公网 SSH（仅走 IAP）、开启 Shielded VM 与自动安全更新，代理层封死私网、GCP 元数据（防 SSRF）与 BT。
- **开箱即用**：交付自包含 Mihomo 订阅链接（兼容 Clash Verge Rev / FlClash / Mihomo Party，无需本地 `proxy-providers` 缓存即可跨设备/跨网络一键导入；`Proxy` 搭配可见的 `auto` 测速组，支持抗抖动 60 秒活跃故障切换（`timeout: 3500` / `tolerance: 60`）、界面内随时取消节点固定、`unified-delay`、`tcp-concurrent` 与抗休眠保活，支持 `ETag/304` 与每小时更新）和离线备份 YAML，国内网站与网盘自动直连，且默认不干扰用户的全局扩展脚本与企业/局域网分流 DNS。

## 使用方法

把 `gcp-credit-vpn` 放进 Agent 的 skills 目录，输入 `/gcp-credit-vpn`（或 `$gcp-credit-vpn`）调用即可。

流程：`核对赠金 → gcloud auth login → 确认方案 → 自动部署与实测（约 10 分钟）→ 导入订阅`

## 注意事项

- 只有**未升级的 `$300` 试用账号**在 GCP 平台层面保证绝对不扣卡；付费账号上的月赠金受账单延迟与税费影响，四层防护会把超额风险压到极低，但无法做出 100% 绝对零自付承诺。
- 自动解绑结算后，GCP 可能停止或不可逆删除该项目内的资源；不用时请删掉独立项目和对应的两条预算，避免静态 IP 与磁盘继续计费。

## License

MIT
