# gcp-credit-vpn

[中文](./README.md) | English

Automate turning Google Cloud promotional credits (Google One / Google AI Pro / Ultra monthly credits, or the `$300` Free Trial) into a personal VLESS + Reality proxy server with four-layer anti-overcharge safeguards designed to minimize out-of-pocket risk.

## What It Does

- Automatically checks your environment (macOS / Linux / Windows PowerShell, Git Bash, or WSL) and local proxy, installs the `gcloud` CLI, provisions an isolated GCP project (with resume support and clean teardown), and deploys Debian 12 + pinned Xray (VLESS + Reality).
- Defaults to cost-saving Standard Tier (200 GiB/month free internet egress shared per billing account) with a low-jitter Premium Tier option, paired with strengthened China split-routing (direct for domestic sites, video, cloud drives, and OS/game updates, plus dual-vendor encrypted CN DoH that works even on corporate/campus networks blocking UDP 53).
- Four-layer billing safeguards: L1 VM `tc` rate cap + 60-second `disable --now` & `nftables` hard cutoff (auto-resumes next billing month); L2 Pub/Sub auto-unlink on net spend; L3 scheduled auto-unlink before credit expiry; L4 Artifact Registry cleanup, Cloud Run `max-instances=1`, and request log exclusion.
- Delivers an HTTPS subscription URL (with live traffic progress bar) and offline backup YAML for Mihomo >= 1.19 clients (Clash Verge Rev / FlClash / Mihomo Party), plus a native `vless://` link.

## Usage

Place the `gcp-credit-vpn` directory into your agent's skills folder and invoke it explicitly with `/gcp-credit-vpn` (or `$gcp-credit-vpn`).

Flow: `Claim credits & confirm plan → Run gcloud auth login → AI deploys (~10 min) → Import subscription`

## Disclaimer

- These safeguards significantly reduce overcharge risk, but **cannot guarantee zero out-of-pocket charges**: GCP billing data can lag by hours to 24 hours, and regional taxes (e.g. VAT), upgrading a free-trial account, or sibling projects on the same billing account can affect credit coverage.
- Triggering L2/L3 **automatic billing unlink** stops services and may cause Google Cloud to irreversibly delete project resources (such as VMs and static IPs).
- When stopping, delete the dedicated project and its billing budgets to avoid residual static IP/disk charges. You are responsible for complying with the Google Cloud Terms of Service and any resulting billing or account risks.

## License

MIT
