# gcp-credit-vpn

中文 | [English](./README.en.md)

将 Google Cloud 赠金（Google One / Google AI Pro / Ultra 每月赠金，或 `$300` 免费试用金）自动化部署为自用 VLESS + Reality 代理节点，配合四层防超额保护，最大限度降低超出赠金扣卡的风险。

## 主要功能

- 自动检测本机环境（macOS / Linux / Windows PowerShell、Git Bash、WSL）与本地代理并安装 `gcloud` CLI，新建独立隔离的 GCP 项目（支持中断续跑与彻底销毁），部署 Debian 12 + 固定版本 Xray（VLESS + Reality）。
- 默认支持高性价比 Standard 网络（每月每结算账号共享 200 GiB 免费出站）与低抖动 Premium 选项，配合强化国内分流规则（国内站点、视频、网盘、系统/游戏更新直连，双厂商加密国内 DoH 适配封禁 UDP 53 的办公/校园网），最大限度节省流量。
- 四层防超额保护：L1 VM `tc` 限速 + 每 60 秒 `disable --now` & `nftables` 硬熔断（跨月自动恢复）；L2 净实付超额 Pub/Sub 自动解绑结算；L3 赠金到期前自动解绑；L4 Artifact Registry 自动清理 + Cloud Run 单实例限制 + 请求日志排除。
- 一次交付 Mihomo ≥ 1.19（Clash Verge Rev / FlClash / Mihomo Party）HTTPS 订阅链接（带实时流量进度条）、离线备份 YAML，以及原生 `vless://` 链接。

## 使用方法

将 `gcp-credit-vpn` 目录放入 Agent 的 skills 目录，输入 `/gcp-credit-vpn`（或 `$gcp-credit-vpn`）显式调用。

流程：`领赠金并确认方案 → 终端运行 gcloud auth login → AI 自动部署（约 10 分钟）→ 导入订阅链接`

## 风险提示

- 四层防护旨在最大限度降低超额扣费风险，但**无法做出零自付的绝对保证**：GCP 账单统计存在数小时至 24 小时延迟，部分地区税费（如 VAT）、试用账号手动升级付费、或同结算账号下其他项目消耗均可能影响抵扣。
- L2/L3 触发**自动解绑结算账号**后，Google Cloud 可能会停止甚至不可逆地删除该项目内的 VM 与静态 IP 等资源。
- 停用时请删除独立项目并清理对应预算，避免静态 IP 与磁盘持续计费。请自行遵守 Google Cloud 服务条款并承担相关风险。

## License

MIT
