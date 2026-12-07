# gcp-credit-vpn

[中文](./README.md) | English

Turn Google Cloud credits (Google AI Pro / Ultra monthly credits or the `$300` Free Trial) into a personal VLESS + Reality VPN with one skill invocation. **No custom domain needed**—built for resilience, cost safety, and cloud security.

## Highlights

- **Anti-Blocking & Resilience**: Benchmarks Hong Kong, Tokyo, Taiwan, and Singapore from your real network to pick the fastest primary region, verifies clean IPs before promoting them to static IPs, and validates Reality targets dynamically. Auto-probes UDP on the primary node to enable `nftables` port-hopping Hysteria 2 with conservative Brutal congestion control against evening-peak packet loss, pairs Asia primary + Always Free US-West backup on `$40+` in a single visible `Proxy` group with an `auto` fastest-node selector, and supports one-click Day-2 Blue-Green IP repair.
- **Stay Inside Credits**: Defaults to Standard Tier (`200 GiB/mo` free egress) with strict pre-deployment cost admission and four-layer safeguards (boot-gated VM `tc` + 60s hard cutoff, exact-ID net/gross budget auto-unlink, credit-expiry auto-unlink, and GCS `soft-delete=0d` + log hygiene).
- **Cloud Security by Default**: Dedicated isolated GCP project, zero static SA private keys, split public read-only subscription (`vpn-sub`) vs. private OIDC-only billing guard (`vpn-guard`), IAP-only SSH, Shielded VM with automatic security updates, and strict proxy-level blocking of private networks, GCP metadata (anti-SSRF), and BitTorrent.
- **Cross-Client Delivery**: Delivers Mihomo native `proxy-providers` (works across Clash Verge Rev, FlClash, and Mihomo Party) plus a self-contained offline YAML with China split-routing.

## Usage

Place `gcp-credit-vpn` in your agent's skills directory and invoke `/gcp-credit-vpn` (or `$gcp-credit-vpn`).

Flow: `Check credits → gcloud auth login → Confirm plan → Automated deploy & verify (~10 min) → Import subscription`

## Notes

- Only an **un-upgraded `$300` Free Trial** is guaranteed zero-charge by GCP itself; monthly credits on paid billing accounts are still subject to GCP billing lag and regional taxes, so the four safeguards minimize—but cannot absolutely eliminate—overcharge risk.
- Automatic billing unlink may stop or irreversibly delete project resources. When retiring the VPN, delete both the dedicated project and both billing budgets to stop residual IP/disk charges.

## License

MIT
