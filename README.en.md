# gcp-credit-vpn

[中文](./README.md) | English

Turn Google Cloud credits (Google AI Pro / Ultra monthly credits or the `$300` Free Trial) into a personal VPN (VLESS + Reality / Hysteria 2) with one skill invocation. **No custom domain needed**—built for resilience, cost safety, and cloud security.

## Highlights

- **Anti-Blocking & Speed**: Benchmarks Hong Kong, Tokyo, Taiwan, and Singapore from your real network to pick the fastest primary region, verifies clean IPs before promoting to static IPs, and auto-probes UDP to enable port-hopping Hysteria 2 with conservative Brutal congestion control; `$40+` pairs Asia primary with an Always Free US-West backup, plus one-click Blue-Green IP repair.
- **Stay Inside Credits**: Uses Standard Tier (`200 GiB/mo` free egress) with strict pre-deployment cost admission and four-layer safeguards (boot-gated VM `tc` + 60s hard cutoff, net/gross budget auto-unlink, credit-expiry auto-unlink, and GCS `soft-delete=0d` + log hygiene).
- **Cloud Security by Default**: Isolated GCP project, zero static SA keys, split public read-only subscription (`vpn-sub`) vs. private billing guard (`vpn-guard`), IAP-only SSH, Shielded VM with auto security updates, and proxy-level blocking of private networks, GCP metadata (anti-SSRF), and BitTorrent.
- **Cross-Client Delivery**: Delivers a Mihomo `proxy-providers` subscription URL (works across Clash Verge Rev, FlClash, and Mihomo Party; single `Proxy` group with built-in `auto` fastest-node selector) plus an offline backup YAML with China split-routing.

## Usage

Place `gcp-credit-vpn` in your agent's skills directory and invoke `/gcp-credit-vpn` (or `$gcp-credit-vpn`).

Flow: `Check credits → gcloud auth login → Confirm plan → Automated deploy & verify (~10 min) → Import subscription`

## Notes

- Only an **un-upgraded `$300` Free Trial** is guaranteed zero-charge by GCP itself; monthly credits on paid billing accounts are still subject to GCP billing lag and regional taxes, so the four safeguards minimize—but cannot absolutely eliminate—overcharge risk.
- Automatic billing unlink may stop or irreversibly delete project resources. When retiring the VPN, delete both the dedicated project and both billing budgets to stop residual IP/disk charges.

## License

MIT
