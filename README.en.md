# gcp-credit-vpn

[中文](./README.md) | English

Turn Google Cloud credits (Google AI Pro / Ultra monthly credits or the `$300` Free Trial) into a personal VPN (VLESS + Reality / Hysteria 2) with one skill invocation. **No custom domain needed**—built for resilience, cost safety, and cloud security.

## Highlights

- **Anti-Blocking & Performance ($0 Extra Cost)**: Ships a direct region quality prober ranking Hong Kong, Tokyo, Taiwan, Singapore, and Seoul by **packet loss, median/p95 RTT, and jitter** to pick a single best Asia primary, gates candidate IPs with multi-sample quality checks before promoting to static IPs, and tunes every VM with **CAKE/FQ anti-bufferbloat queuing** (zero 60s queue flushes), full Linux BBR/TCP kernel tuning, and systemd OOM/priority hardening; defaults to TCP 443 **VLESS + Reality** (`$40+` pairs 1 Asia primary + 1 Always Free US-West backup for true cross-Pacific redundancy rather than stacking nearby Asia regions that share congested evening-peak exits, while avoiding `e2-micro` UDP overhead and GCP outbound DoS false positives from Brutal/port-hopping; single-port BBR-only Hysteria 2 remains strictly opt-in), plus one-click Blue-Green IP repair.
- **Stay Inside Credits**: Uses Standard Tier (`200 GiB/mo` free egress) with strict pre-deployment cost admission and four-layer safeguards (boot-gated VM `tc` + 60s hard cutoff, net/gross budget auto-unlink, credit-expiry auto-unlink, and GCS `soft-delete=0d` + log hygiene).
- **Cloud Security by Default**: Isolated GCP project, zero static SA keys, split public read-only subscription (`vpn-sub`) vs. private billing guard (`vpn-guard`), IAP-only SSH, Shielded VM with auto security updates, and proxy-level blocking of private networks, GCP metadata (anti-SSRF), and BitTorrent.
- **Cross-Client Delivery**: Delivers a self-contained Mihomo subscription URL (works across Clash Verge Rev, FlClash, and Mihomo Party on any device/network with zero `proxy-providers` bootstrap deadlock, `ETag/304`, and `Profile-Update-Interval: 1`; flat `Proxy` group plus a visible `auto` `url-test` group with jitter-tolerant 60s `lazy` failover (`timeout: 3500`, `tolerance: 60`) and easy in-UI unpinning, `unified-delay`, `tcp-concurrent`, and NAT keep-alive, plus opt-in `proxy-providers`) and an offline backup YAML with China split-routing that stays compatible with custom extend scripts and split-horizon DNS.

## Usage

Place `gcp-credit-vpn` in your agent's skills directory and invoke `/gcp-credit-vpn` (or `$gcp-credit-vpn`).

Flow: `Check credits → gcloud auth login → Confirm plan → Automated deploy & verify (~10 min) → Import subscription`

## Notes

- Only an **un-upgraded `$300` Free Trial** is guaranteed zero-charge by GCP itself; monthly credits on paid billing accounts are still subject to GCP billing lag and regional taxes, so the four safeguards minimize—but cannot absolutely eliminate—overcharge risk.
- Automatic billing unlink may stop or irreversibly delete project resources. When retiring the VPN, delete both the dedicated project and both billing budgets to stop residual IP/disk charges.

## License

MIT
