---
name: gcp-credit-vpn
description: Explicit-invocation only (/gcp-credit-vpn or $gcp-credit-vpn); do not auto-invoke. Guide any user through turning Google Cloud credits ($10/$40/$100/mo or $300 Free Trial) into a cost-guarded, ultra-resilient VLESS + Reality VPN (dual-region primary + backup on $40+, single-region on $10) with CAKE/FQ anti-bufferbloat queuing, kernel TCP/UDP tuning, strict four-layer anti-overcharge safeguards, China split-routing, optional opt-in BBR-only Hysteria 2 (disabled by default to avoid GCP DoS false positives), and self-contained cross-client Mihomo subscription (flat Proxy select group + visible auto url-test group with 60s active failover, plus optional proxy-providers) + offline YAML delivery.
user-invocable: true
disable-model-invocation: true
---

# GCP Credit VPN Autopilot

Turn Google Cloud promotional credits into a personal, ultra-resilient **VLESS + Reality** VPN (with **cross-Pacific dual-region redundancy on `$40+`**: 1 fastest Asia primary + 1 Always Free `us-west1` backup, **CAKE/FQ anti-bufferbloat traffic shaping + full Linux BBR/TCP kernel tuning**, **strict four-layer anti-overcharge safeguards**, and optional **opt-in BBR-only single-port Hysteria 2** disabled by default to avoid `e2-micro` UDP overhead and GCP DoS false positives) using **Standard Tier** networking — zero custom domain or third-party account required (`gcloud auth login` only). Clash/Mihomo profiles expose **`Proxy`** (`select`) containing **`auto`** (a visible `url-test` selector with `unified-delay`, `tcp-concurrent`, `timeout: 3500`, `tolerance: 60`, and 60s `lazy` failover over TCP Reality nodes) plus every individual node for one-click manual selection. Keeping `auto` visible ensures users can see which node it picked and unpin a manually fixed node directly in the UI.

## Core Principles

1. **Stay strictly inside promotional credits (non-negotiable red line).**
   - Always run a **pre-deployment cost admission check** (accounting for sibling projects on the same billing account, Always Free `e2-micro` & 200 GiB Standard egress contention, 60s sampling overshoot, and ancillary SKUs). If a configuration cannot fit comfortably under the credit ceiling, **downgrade or refuse to deploy**.
   - Always deploy all four guard layers:
     - **L1 (VM)**: boot-gate verified `tc` rate cap (fail-closed) + 60s `disable --now` & high-priority `nftables` TCP/UDP cutoff + local `CREDIT_EXPIRE_DATE` gate + missing/corrupt `state.json` fail-closed.
     - **L2 (Billing)**: private `--no-allow-unauthenticated` `vpn-guard` verifying exact `billingAccountId` / `budgetId` / billing cycle -> auto-unlink billing.
     - **L3 (Expiry)**: daily Cloud Scheduler OIDC check -> auto-unlink billing 2 days before credit expiration (paired with VM local expiry gate).
     - **L4 (Hygiene)**: split read-only `vpn-sub` (with in-memory cache + ETag/304) from private `vpn-guard`; GCS `soft-delete=0d`; Artifact Registry `keepCount=1`; Cloud Logging request log exclusion.
   - **Be honest about the platform boundary**: only an **un-upgraded `$300` Free Trial** guarantees hard zero-charge stop at the GCP platform layer. On paid billing accounts carrying `$10/$40/$100/mo` credits, GCP billing data lags by hours to 24h and regional taxes (VAT) or sibling projects can affect credit coverage — always require explicit user confirmation before provisioning.
2. **Concise, crystal-clear interaction.** Keep every user prompt to 1–3 lines: state what to do, where to click, and what to reply. Pause explicitly for credit confirmation, `gcloud auth login`, plan/risk confirmation, optional add-ons, and client import.
3. **Zero side effects on existing setups.** Always create a dedicated isolated GCP project and pass `--project="$PROJ_ID"` explicitly on every `gcloud` call (never run `gcloud config set project`). Persist `~/.config/gcp-credit-vpn/deploy-state.json` (`chmod 600`) immediately after project creation to support resume, Day-2 IP repair, and clean teardown. Never edit existing Clash GUI config files unless the user explicitly asks (and always back up first).
4. **Cross-platform (macOS, Linux, and native Windows PowerShell).** Detect OS and Python (`python3` on macOS/Linux; `py -3` or `python` on Windows, or `gcloud`'s bundled Python) first. Use Python for local file/temp-file generation, template rendering (`assets/render_clash.py`), JSON/IAM inspection, proxy probing, and state updates. Pass complex `gcloud` flags via files (`--condition-from-file`, `--env-vars-file`, `--policy`, `--flags-file`). *(Examples below use POSIX variables; translate to PowerShell on Windows. VM commands via `gcloud compute ssh --tunnel-through-iap` always run on Debian 12 Linux.)*

---

## Step 1 — Check Existing State, Claim Credits & Confirm Tier

First check `~/.config/gcp-credit-vpn/deploy-state.json`:
- If a **completed deployment** exists, ask in 2 lines what the user wants to do:
  > 检测到已有部署（项目 `<PROJECT_ID>`），你想做什么？
  > 1. **一键维修换 IP**（主节点被封/变慢时安全换新 IP）  2. **检查用量/诊断**  3. **彻底销毁旧项目后重装**
  *(If the user chooses **1**, jump directly to **Day-2 Safe IP Repair** in [troubleshooting-and-ops.md](references/troubleshooting-and-ops.md).)*
- If an **unfinished deployment** exists, ask in 1 line whether to **继续上次部署** or **先销毁旧项目与预算再重来**.

No public GCP API exposes live promotional credit balances or expiration dates, so prompt the user in **3 lines**:

> 1. 打开 [Developer Benefits](https://me.developers.google.com/benefits) 领取赠金、绑定结算账号并勾选 **“始终使用此结算账号”**（避免次月漏发），再到 [GCP 结算 -> 赠金](https://console.cloud.google.com/billing) 确认状态为 **可用（Active）** 且覆盖 Compute/Network（`$300` 试用金切勿点“升级付费账号”）。
> 2. 直接发一张**赠金页截图**（我来读金额和到期日），或回复：`金额 + 到期日`（例如 `$40/月，2027-05-01到期`）。
> 3. 如果只知道套餐名（如 Google AI Pro / Ultra），回复套餐名即可。

- Official Google Developer Program plan reference (confirm actual amount & expiry from the billing page; never guess expiration dates):
  - `Google AI Pro` -> **`$10/月`**；`Google AI Ultra 5x` -> **`$40/月`**；`Google AI Ultra 20x`（`$200/月` 订阅）-> **`$100/月`**；`GCP 免费试用` -> **`$300`（90 天）**。
- When multiple active grants coexist (e.g., an expiring trial-upgrade grant alongside 12-month monthly grants), set `CREDIT_EXPIRE_DATE` to the latest active grant covering the monthly budget—not the earliest expiring grant—to avoid prematurely unlinking an actively funded project.

---

## Step 2 — Auto-Probe Network, Cost Admission & User Confirmation

1. **Detect OS, Python, `gcloud`, and local proxy automatically**:
   - Check `gcloud` and working Python 3; install `gcloud` if missing (`brew install --cask gcloud-cli` / apt / `winget install --id Google.CloudSDK -e`).
   - Test Google API reachability directly via Python `urllib.request`; if unreachable, auto-probe common local proxy ports (`7897`, `7890`, `10808`, `1087`) and export `HTTPS_PROXY=http://127.0.0.1:<port>` if one works. Only ask the user in 1 line if all fail:
     > 终端连不上 Google，请开启本地代理（或 TUN 模式），或告诉我代理端口，弄好后回“好了”。
2. **Authorize `gcloud` (if not signed in)** in **1 line**:
   > 请在终端运行 `gcloud auth login`，用**领赠金的同一个 Google 账号**点允许，完成后回“好了”。
3. **Inspect billing account, currency, sibling projects & Scheduler quota**:
   - `gcloud billing accounts list` (auto-select if only one `OPEN` account; ask in 1 line only if multiple `OPEN` accounts exist).
   - Read currency: `gcloud billing accounts describe "$BILLING_ACCOUNT_ID" --format="value(currencyCode)"` (default `USD`; convert budget amounts to integer currency units before creating budgets).
   - `gcloud billing projects list --billing-account="$BILLING_ACCOUNT_ID"` to detect sibling projects competing for Always Free `e2-micro`, the account-wide **200 GiB/mo** Standard Tier free egress, and the 3 free Cloud Scheduler jobs.
4. **Live Asia Region Quality Probe (for `$40+` / `$300` tiers)**:
   - Run `python3 scripts/probe_regions.py --asia-only` (bypasses `HTTP(S)_PROXY` to measure direct reachability, loss %, median/p95 RTT, and jitter across `asia-east2` HK, `asia-northeast1` Tokyo, `asia-east1` Taiwan, `asia-southeast1` Singapore, and `asia-northeast3` Seoul) so the primary region is chosen empirically by lowest composite latency/jitter/loss score for the user's ISP instead of guessing.
   - If all `*.a.run.app` probes return `UNREACH`, the local ISP may filter Cloud Run hostnames—benchmark ephemeral Compute Engine IPs on TCP 443 directly instead. For users primarily accessing region-restricted AI services (e.g. Gemini, ChatGPT, Claude), avoid locations such as `asia-east2` (Hong Kong) as the sole primary even if RTT is lowest.

### Cost Admission & Topology Matrix (Default: `Standard` Tier + `On-Demand`)

> Verify current prices on `https://cloud.google.com/vpc/network-pricing` and `https://cloud.google.com/products/compute/pricing/general-purpose` before provisioning. Standard Tier shares **200 GiB/mo free egress per billing account** (`~$0.085/GiB` overage across Hong Kong, Tokyo, Taiwan, Singapore, and Oregon). Always Free `e2-micro` + 30 GB `pd-standard` covers **1 instance-month total across eligible US regions (`us-west1` / `us-central1` / `us-east1`)**.

| Monthly Credit | Default Topology | Est. Fixed (31d, VM+IP+Disk) | Pre-Split L1 Cap (`LIMIT_GIB`) | `tc` Cap | Gross Budget (`exclude-all-credits`) | Net Guard (`include-all-credits`) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **`$10/mo`** (AI Pro) | **Single VM**: `us-west1` Standard *(refuse if Always Free VM is taken!)* | `~$3.72` *(free VM+disk)* | `180 GiB` *(40 GiB if shared egress)* | `50 Mbps` | **`8` USD eq.** | **`1` USD eq.** (auto-unlink) |
| **`$40/mo`** | **Dual-Region Standard**: Fastest Asia (`asia-east2` HK / `asia-northeast1` JP / `asia-east1` TW) + `us-west1` Backup | `~$15.1–$16.6` *(unshared)* / `~$22–$23` *(0 free)* | **Unshared**: Primary `180` + Backup `60`<br>**Shared (0 free)**: Primary `80` + Backup `20` | `150 Mbps` / `80 Mbps` | **`36` USD eq.** | **`1` USD eq.** (auto-unlink) |
| **`$100/mo`** | **Dual-Region Standard** *(default)*: Fastest Asia + `us-west1` Backup<br>*(Optional **Premium** quality mode for low-volume users prioritizing peak-hour stability)* | `~$15.1–$16.6` *(unshared)* / `~$22–$23` *(0 free)* | **Standard**: Unshared `500 + 150` / Shared `400 + 100`<br>**Premium (opt-in)**: size so `fixed + egress × dest_rate + overshoot <= 90` *(e.g. at `$0.23/GiB`, keep total Premium ≤ `240–300 GiB`)* | `200 Mbps` / `150 Mbps` | **`90` USD eq.** | **`1` USD eq.** (auto-unlink) |
| **`$300` Trial (90d)** | Size by remaining balance & remaining days (Dual-Region Standard if balance ≥ `$120` & ≥ 30d left) | Same as above | Sized so `(fixed + overage + 60s overshoot) × remaining_months < balance × 0.85` | `150 Mbps` | `85%` of remaining balance | Platform hard stop (un-upgraded) |

- **Hard Admission Rules (never bypass)**:
  - **`$10/mo`**: If sibling projects already consume the account's Always Free `e2-micro` (`~$9.95/mo` for 1 paid VM + IP alone before disk/control plane), **stop and refuse deployment** rather than risking overcharge. Never deploy 2 VMs on `$10/mo`.
  - **`$40/mo` with sibling projects (assume 0 free VM + 0 free egress)**: Fixed 2-VM cost is `~$22–$23/mo`. Pre-split quotas **must** stay ≤ `80 GiB` primary + `20 GiB` backup (`100 × $0.085 = $8.50`, plus worst-case 60s overshoot `~1.6 GiB` and `$3` buffer ≈ `$34.50 < $36`). If the user wants higher quota on a shared `$40/mo` account, downgrade to single-region Standard.
  - **Cross-Pacific redundancy (never dual-Asia)**: Pair **1 fastest Asia primary + 1 `us-west1` backup** rather than stacking two nearby Asia regions (e.g., Taiwan + Japan). Domestic ISPs (especially China Telecom) typically route nearby Asia regions through shared international exits that degrade together during evening peaks, whereas `us-west1` provides independent cross-Pacific failover while utilizing the Always Free `e2-micro` allowance.
  - **VLESS + Reality (TCP 443 + BBR + CAKE/FQ) is the default on all nodes — Hysteria 2 is strictly opt-in**: Do **NOT** deploy Hysteria 2, Brutal CC, or UDP port hopping (`20000-20049`) by default on GCP. Userspace UDP/QUIC amplifies CPU load and retransmit egress on 1 GB `e2-micro` VMs under packet loss, and Brutal CC (`ignoreClientBandwidth: false`) + Salamander obfuscation + rotating UDP port hopping produces high-PPS random UDP bursts that trigger **Google Cloud Trust & Safety outbound DoS / rate-limit alerts** (resulting in VM throttling or suspension). Only deploy Hysteria 2 if the user explicitly requests it after being warned, and when enabled **always** enforce `ignoreClientBandwidth: true` (BBR congestion control, never Brutal), a **single UDP port** (no port hopping), conservative cap `min(int(RATE_LIMIT_MBPS * 0.5), 50) mbps` (with no client `up`/`down` Brutal rates), and manual-only selection (excluded from `auto`).

5. **Present ONE clear plan & explicit choices in 3–4 lines and wait for user confirmation**:

> 按你的 `<额度>` 赠金与实测结果，推荐：**`<拓扑>`（主区 `<主区>` + 备区 `<备区/无>`，Standard 网络，月上限 `<上限>`，预算 `<GROSS_BUDGET>`）**，月固定费约 `<估算>`，配四层防超额保护与到期前 2 天自动解绑。
> ⚠️ 提示：仅未升级的 `$300` 试用账号由 GCP 平台硬保零扣费；付费结算账号的月赠金受账单延迟影响，无法绝对保证 100% 零自付，且触发自动解绑后项目资源可能被不可逆删除。
> 请确认回复：**开始**（如需换地区、改单机省赠金，或需额外开启 BBR 模式单端口 Hysteria 2 请一并说明；默认仅部署更安全的 TCP 443 VLESS+Reality 以避免触发 GCP 出站 DoS 误报）。

---

## Step 3 — Provision Isolated Project, Hardened VMs & Verified Clean IPs (Automated)

Before starting Steps 3–5, inform the user in 1 line:
> 接下来会自动完成全部部署与连通性验收（约 **8–12 分钟**），期间无需操作。

Print one progress line per stage (`[1/5]` … `[5/5]`). Persist `~/.config/gcp-credit-vpn/deploy-state.json` (`chmod 600`) immediately after project creation and update after each stage (`project_id`, `billing_account_id`, `currency`, `topology`, `nodes[]` with `role`/`vm_name`/`region`/`zone`/`static_ip_name`/`observed_ip`/`network_tier`/`limit_gib`/`rate_limit_mbps`/`state_object`/`vless_port`/`uuid`/`servername`/`public_key`/`short_id` and optional `hy2_port`/`hy2_password`/`hy2_obfs_password`/`hy2_fingerprint`/`hy2_max_mbps`/`hy2_sni`, `bucket`, `sub_url`, `providers_url`, `guard_url`, `profile_file`, `offline_profile_file`, `credit_expire_date`, `budget_ids`, `enable_failover`, `use_providers`, `completed_step`) so Day-2 IP repair via `scripts/repair_ip.py` requires no SSH.

### `[1/5]` Isolated Project, APIs, Bucket (`soft-delete=0d`) & Least-Privilege SAs
Generate random project/bucket suffixes via Python `secrets`. Enable required APIs:
```bash
gcloud projects create "$PROJ_ID" --name="personal-vpn" --quiet
# Immediately record project_id in deploy-state.json before linking billing
gcloud billing projects link "$PROJ_ID" --billing-account="$BILLING_ACCOUNT_ID" --quiet
gcloud services enable --project="$PROJ_ID" --quiet \
  compute.googleapis.com \
  iap.googleapis.com \
  billingbudgets.googleapis.com \
  cloudbilling.googleapis.com \
  run.googleapis.com \
  cloudbuild.googleapis.com \
  artifactregistry.googleapis.com \
  storage.googleapis.com \
  iam.googleapis.com \
  pubsub.googleapis.com \
  cloudscheduler.googleapis.com
```
Create the dedicated GCS bucket with **soft delete disabled (`--soft-delete-duration=0d`)** so overwriting `state-*.json` every 5 minutes never accumulates hidden soft-deleted storage charges, then create per-node writer SA (`vpn-node-writer`) restricted via IAM Condition ONLY to `state*.json` objects:
```bash
gcloud storage buckets create "gs://$BUCKET" --project="$PROJ_ID" \
  --location="$PRIMARY_REGION" \
  --uniform-bucket-level-access \
  --public-access-prevention \
  --soft-delete-duration=0d \
  --quiet

gcloud iam service-accounts create vpn-node-writer --project="$PROJ_ID" \
  --display-name="VPN L1 Traffic Guard State Writer" --quiet

# IAM Condition JSON written via Python (--condition-from-file):
#   {"title": "only-state-json", "expression": "resource.name.startsWith(\"projects/_/buckets/${BUCKET}/objects/state\") && resource.name.endsWith(\".json\")"}
gcloud storage buckets add-iam-policy-binding "gs://$BUCKET" \
  --member="serviceAccount:vpn-node-writer@${PROJ_ID}.iam.gserviceaccount.com" \
  --role="roles/storage.objectUser" \
  --condition-from-file="$COND_FILE" \
  --quiet
# Remove $COND_FILE immediately and verify via Python get-iam-policy JSON
```

### `[2/5]` Network Hardening & VM Provisioning (Single or Dual-Region)
1. **Firewall rules (strictly driven by configured port list)**:
   - Allow ingress TCP `443` for tag `vpn-node` (`allow-vpn-443`).
   - Do **not** open UDP ports or create `allow-vpn-hy2` by default. Only if the user explicitly opted into Hysteria 2, allow ingress on a **single** UDP port `<HY2_PORT>` for tag `vpn-node` (`allow-vpn-hy2`) — never open a UDP port-hopping range (`20000-20049`) on GCP.
   - Delete `default-allow-rdp` idempotently (`|| true`).
   - Restrict `default-allow-ssh` to GCP IAP (`--source-ranges=35.235.240.0/20`).
2. **Create VM(s) initially with Shielded VM enabled and a temporary `STANDARD` external IP** (so an unreachable recycled IP can be swapped cheaply before promoting to a reserved Static IP):
   ```bash
   # Run for primary (and backup when dual-region is selected)
   gcloud compute instances create "$VM_NAME" --project="$PROJ_ID" \
     --zone="$ZONE" \
     --machine-type=e2-micro \
     --image-family=debian-12 \
     --image-project=debian-cloud \
     --boot-disk-type=pd-standard \
     --boot-disk-size=10GB \
     --network-tier=STANDARD \
     --shielded-secure-boot \
     --shielded-vtpm \
     --shielded-integrity-monitoring \
     --tags="$VM_TAGS" \
     --service-account="vpn-node-writer@${PROJ_ID}.iam.gserviceaccount.com" \
     --scopes="https://www.googleapis.com/auth/devstorage.read_write" \
     --quiet
   ```

### `[3/5]` OS Hardening, Dynamic Reality Target Selection, Pinned Xray, Optional Opt-In HY2 & Boot-Gated L1
Connect via IAP (`gcloud compute ssh ... --tunnel-through-iap`; on Windows write scripts with `newline="\n"`, copy via `gcloud compute scp --tunnel-through-iap`, and run a single quote-free command):
1. **Packages, Automatic Security Updates, 1 GB Swap & Full Kernel Network Tuning**: install `nftables vnstat iproute2 conntrack unattended-upgrades`, enable automatic Debian security patching (`dpkg-reconfigure -f noninteractive unattended-upgrades`), create 1G `/swapfile` (`chmod 600`, `/etc/fstab`), copy `assets/99-vpn-net.conf` -> `/etc/sysctl.d/99-vpn-net.conf` (`fq`, `bbr`, `tcp_slow_start_after_idle=0`, `tcp_fastopen=3`, `tcp_mtu_probing=1`, `tcp_notsent_lowat=16384`, `tcp_ecn=1`, 16 MB TCP/UDP auto-tuning buffers, CGNAT keepalive, `vm.swappiness=10`), and apply with `sudo /usr/sbin/sysctl --system`.
2. **Install pinned Xray** (`XTLS/Xray-install` pinned commit SHA + verified Xray `v26.11.9`; download to file first, never pipe `curl | bash`):
   ```bash
   curl -fsSL https://raw.githubusercontent.com/XTLS/Xray-install/9d3ad49a3294d4c1d042f1fb6a16360b4d1befd1/install-release.sh -o /tmp/xray-install.sh
   sudo bash /tmp/xray-install.sh install --version v26.11.9
   rm -f /tmp/xray-install.sh
   ```
3. **Select Reality Target by Acceptance Rules (NOT a fixed hardcoded list)**:
   - Probe candidate non-CN enterprise TLS 1.3 + HTTP/2 targets from the VM's region (`curl -sI -o /dev/null --max-time 5 -w "code=%{http_code} ver=%{http_version} time=%{time_total}" --tlsv1.3 --http2 "https://$h/"`):
     - Require HTTP `200` (no redirect), HTTP/2 (`ver=2`), TLS 1.3 with X25519, exact SNI/cert match, low regional RTT, and **zero warnings** from `xray run -test`.
     - For dual-region deployments, pick **two distinct targets on different CDNs/upstream providers** for primary and backup.
   - Generate per-VM `UUID`, `x25519` keypair (match both `PublicKey:` and `Password (PublicKey):` from `xray x25519` and verify non-empty), and 8-byte hex `SHORT_ID`; render `assets/xray-config.template.json` to `/usr/local/etc/xray/config.json` (`root:xray`, `0640`) and verify zero warnings with `sudo /usr/local/bin/xray run -test -config /usr/local/etc/xray/config.json`.
4. **Optional Opt-In Hysteria 2 (Disabled by Default — GCP DoS-Safe BBR Single-Port Mode Only)**:
   - Skip this step entirely unless the user explicitly requested Hysteria 2 after being warned of GCP's UDP-flood DoS false positives.
   - When explicitly requested: install pinned Hysteria 2 release binary running under a dedicated unprivileged `hysteria` user (with `CAP_NET_BIND_SERVICE` only, never `root` or `CAP_NET_ADMIN`), generate a self-signed ECDSA P-256 cert (`/etc/hysteria/cert.pem`, `/etc/hysteria/key.pem`, `0640` `root:hysteria`), compute its lowercase SHA-256 fingerprint (`openssl x509 -noout -fingerprint -sha256`), and render `assets/hysteria2-config.template.yaml` -> `/etc/hysteria/config.yaml` with a single UDP port, `ignoreClientBandwidth: true` (BBR congestion control, never Brutal), and `__HY2_MAX_MBPS__` = `min(int(RATE_LIMIT_MBPS * 0.5), 50)`.
   - In `/etc/systemd/system/hysteria-server.service.d/10-traffic-guard.conf`, include the resilience settings below (`Restart=on-failure`, `RestartSec=2s`, `Nice=-5`, `OOMScoreAdjust=-500`, `LimitNOFILE=65536`, `MemoryMax=300M`).
   - Add `hysteria-server` to `PROXY_SERVICES` and `<HY2_PORT>` to `UDP_PORTS` in `/etc/xray-traffic-guard/config.env` so L1 `nftables` (`priority -150`) cuts off the listen port when capped.
   - In the Mihomo client profile, omit `ports`, `hop-interval`, `up`, and `down` (so the client does not request Brutal CC or port hopping), and keep HY2 manual-only (excluded from `auto`). During step 6 direct acceptance, verify UDP/HY2 reachability; if blocked, disable `hysteria-server`, delete `allow-vpn-hy2`, and omit HY2 without failing deployment.
5. **Deploy Boot-Gated L1 Traffic Guard (CAKE / TBF+FQ) & Systemd Resilience**:
   - Render `assets/xray-traffic-guard.conf.template` -> `/etc/xray-traffic-guard/config.env` (`NODE_ROLE`, `IFACE`, `GCS_BUCKET`, `STATE_OBJECT`, `LIMIT_GIB`, `RATE_LIMIT_MBPS`, `TCP_PORTS`, `UDP_PORTS`, `PROXY_SERVICES`, `CREDIT_EXPIRE_DATE`).
   - Install `assets/xray-traffic-guard.py` -> `/usr/local/sbin/xray-traffic-guard.py` (`chmod 755`, enforces `CAKE` AQM + flow isolation or `TBF+FQ` fallback without resetting the qdisc on every 60s timer tick), plus `xray-traffic-guard-boot.service`, `xray-traffic-guard.service`, and `xray-traffic-guard.timer` -> `/etc/systemd/system/`.
   - Add systemd drop-in `/etc/systemd/system/xray.service.d/10-traffic-guard.conf` (and same for `hysteria-server.service.d/` when enabled) with `Requires=xray-traffic-guard-boot.service`, `After=xray-traffic-guard-boot.service`, `Restart=on-failure`, `RestartSec=2s`, `StartLimitIntervalSec=60`, `StartLimitBurst=10`, `Nice=-5`, `OOMScoreAdjust=-500`, `LimitNOFILE=65536`, and `MemoryMax=350M` (`300M` for `hysteria-server`) so proxies never start unless L1 passes, stay prioritized over `unattended-upgrades`, and self-heal within 2 seconds.
   - Enable `xray-traffic-guard-boot.service`, `xray-traffic-guard.timer`, and proxy service(s); run `sudo /usr/local/sbin/xray-traffic-guard.py --status` and confirm `GCS Sync OK: True`, `applied=True` for `tc`, and `Capped: False`.
6. **Direct User-Network Clean-IP Quality Acceptance -> Promote to Static IP**:
   - Test the VM's temporary IP from the user's real network (bypassing `HTTPS_PROXY` when not behind a forced host TUN): multi-sample (5x) TCP 443 -> TLS 1.3 SNI -> real VLESS Reality auth & `generate_204` via isolated local Mihomo if installed, rejecting IPs with >20% probe loss or severe latency degradation.
   - If unreachable from the user's direct network while healthy on the VM itself, swap the temporary IP on the node's chosen tier (`delete-access-config` + `add-access-config --network-tier="$TIER"`) up to **3 attempts** (stop and report diagnostics if all 3 fail). If a host TUN / fake-IP interface prevents direct isolation (e.g., route points to `utun` / `198.18.x.x` or cross-border TCP RTT `< 5 ms`), explicitly record `direct_verified=false` in the report.
   - Once accepted, **promote the working ephemeral IP to a regional Static IP on the same tier** (`gcloud compute addresses create "$IP_NAME" --project="$PROJ_ID" --region="$REGION" --addresses="$VM_IP" --network-tier="$TIER" --quiet`) and verify zero unattached addresses exist.

---

## Step 4 — Split Cloud Run Services (`vpn-sub` & `vpn-guard`), Providers & L2/L3/L4

### `[4/5]` Deploy Read-Only `vpn-sub`, Private `vpn-guard` & Render Mihomo Profiles
Follow [references/billing-guard-and-l2-l4.md](references/billing-guard-and-l2-l4.md) to execute:
1. Generate a 256-bit `SUB_TOKEN` via Python (only written to a temporary `0600` `--env-vars-file`, deleted immediately after deploy; never on CLI flags).
2. Deploy **`vpn-sub`** (`assets/cloudrun-sub/`, public `--allow-unauthenticated`, `vpn-sub-reader` SA holding **ONLY** `roles/storage.objectViewer` on `gs://$BUCKET`, `gen1`, `--max-instances=1`, `--memory=128Mi`, `STATE_OBJECTS=state-primary.json,state-backup.json` or `state.json`, `CACHE_TTL_SEC=60`).
3. Verify whether `SUB_URL` (`https://<vpn-sub-host>`) is reachable via `DIRECT` from the user's current network so you can report whether direct subscription fetching works there or requires an existing proxy / offline YAML bootstrap on restricted networks (such as residential ISPs blocking `*.a.run.app`).
4. Render `providers.yaml`, remote `${PROFILE_FILE}`, and offline backup `${OFFLINE_PROFILE_FILE}` (`chmod 600`) using **`assets/render_clash.py`**, and upload `providers.yaml` and `${PROFILE_FILE}` to `gs://$BUCKET/`.
   - **Default (self-contained `${PROFILE_FILE}`, strongly recommended)**: embeds `proxies:` directly inside `${PROFILE_FILE}` with **`Proxy`** (`select`) and a visible **`auto`** (`url-test`) selector (never `hidden: true`, so users can always inspect or unpin a manually fixed node in Clash/Mihomo UIs), and does **not** force `DOMAIN,<SUB_HOST>,DIRECT`. Every device/network that downloads the subscription URL immediately gets all nodes and groups without a second-stage `providers.yaml` download or local provider cache, and subsequent subscription updates work both directly and via proxy fallback (with `Profile-Update-Interval: 1` and `ETag/304`).
   - Optional flags: `--enable-failover` renders explicit `Auto-Failover` / `Manual-Select` groups; `--use-providers` renders `proxy-providers` (`gcp-nodes`) instead (only use when explicitly requested and `vpn-sub` is directly reachable on all target networks).
5. Create L2 budgets (exact `NET_BUDGET_ID` + `GROSS_BUDGET_ID` in billing account currency), record both IDs in `deploy-state.json`, and deploy **private** **`vpn-guard`** (`assets/cloudrun-guard/`, `--no-allow-unauthenticated`, `vpn-guard-sa` holding **ONLY** project-scoped `roles/billing.projectManager`, configured with `EXPECTED_BILLING_ACCOUNT_ID`, `NET_BUDGET_ID`, `GROSS_BUDGET_ID`, `GUARD_INVOKER_SA`, `GUARD_AUDIENCE`, `CREDIT_EXPIRE_DATE`).
6. Wire L2 Pub/Sub OIDC push (`roles/run.invoker` on `vpn-guard` for `vpn-guard-invoker`), L3 Cloud Scheduler daily OIDC check (after verifying 3-free-job quota), L4 Artifact Registry cleanup (`keepCount: 1`) + Cloud Logging `_Default` sink exclusion for `vpn-sub` request logs, and remove the legacy `roles/editor` binding from `${PROJ_NUM}-compute@developer.gserviceaccount.com` once both Cloud Run services are deployed (keeping `roles/run.builder` only).

---

## Step 5 — End-to-End Verification & Concise Delivery

### `[5/5]` Verify Every Layer Before Handover
Run cross-platform Python checks (`urllib.request` / `ssl`):
1. **Split Cloud Run & L2/L3/L4**:
   - `vpn-sub`: wrong path -> `404`; valid profile & `providers.yaml` URLs -> `200` with `ETag` and `Subscription-Userinfo`; repeat with `If-None-Match` -> `304`.
   - `vpn-guard`: unauthenticated `POST /_internal/billing-guard` & `/_internal/expiry-check` -> `401`/`403` at IAM layer.
   - **L2 positive OIDC test**: publish a harmless `costAmount: 0.0` message with `billingAccountId`, `budgetId`, and current `costIntervalStart` via `--flags-file` JSON and confirm `billing-guard noop` in `vpn-guard` logs.
   - **L3 positive OIDC test** (when outside buffer window): trigger `vpn-credit-expiry-check` and confirm HTTP `200` noop.
   - **L4 hygiene check**: confirm `vpn-sub` request logs are excluded, bucket soft delete is `0`, and zero unattached static IPs exist.
2. **Local Mihomo Core Verification (when `verge-mihomo` / `mihomo` is installed locally)**:
   - Record the **exact client app version & Mihomo core version** tested (`mihomo -v`).
   - Validate and boot the rendered offline & remote YAML in an isolated temp `-d` directory on an unused port (e.g. `17890`).
   - Verify `https://www.google.com/generate_204` -> `204` via **Primary** (and **Backup** by selecting it in `Proxy` in dual-region), `https://api.ipify.org` returns the expected VM IP, and `www.baidu.com` / `www.bilibili.com` route **DIRECT**.
   - If opt-in Hysteria 2 was explicitly enabled, test both valid SHA-256 `fingerprint` (single UDP port, no Brutal `up`/`down`) and wrong fingerprint (fails closed).
   - If no local Mihomo binary exists, note that live client verification was skipped and show the 1-line install hint.

### User Delivery (Clear Summary + 3-Line Import Guide)
Present clearly (never leak private keys in logs):
- **Mihomo 订阅链接**（`https://<vpn-sub>/<SUB_TOKEN>/<PROFILE_FILE>`，自包含全部节点 + `Proxy` 选择组与可见的 `auto` 自动测速组（支持在客户端内直接取消手动固定节点），含 60s 测速切换、`ETag/304` 与每小时更新，切勿公开分享；泄露需同时更换 `SUB_TOKEN` 与节点凭据）
- **离线自包含备份 YAML**（`~/${OFFLINE_PROFILE_FILE}`，`0600` 权限，已内置验收通过的主/备节点，无代理设备可直接首次联网）
- **架构与防护清单**：项目 ID、拓扑（单区/双区）、地区与 IP、预分月上限 `LIMIT_GIB` + `tc` 限速、L2 净/总预算自动解绑、L3 到期前 2 天自动解绑（与本地到期门禁）、实测客户端核心版本与直连验收状态。
- **日常维护与彻底销毁**：
  - 节点被封或变慢时，直接对 AI 说 **“帮我一键换 IP”**（按 [troubleshooting-and-ops.md](references/troubleshooting-and-ops.md) 安全验通再回收旧 IP）；
  - 停用零残留：删除项目 **并** 删除账号下两条预算（见 [troubleshooting-and-ops.md](references/troubleshooting-and-ops.md)）。

If no local Mihomo client was found, prepend 1 line:
> 检测到本机尚未安装 Mihomo 客户端，推荐安装 **Clash Verge Rev**（macOS：`brew install --cask clash-verge-rev`；Windows：`winget install --id ClashVergeRev.ClashVergeRev -e`；[GitHub Releases](https://github.com/clash-verge-rev/clash-verge-rev/releases)）或 Android **FlClash**，如需我帮你装请回“帮我装”。

Finish with this **3-line** import guide:
> 1. 打开 **Clash Verge Rev**（需 Mihomo `>= 1.19` 内核，勿用已归档旧版 Clash Verge）/ **FlClash** / **Mihomo Party** -> **订阅** -> 粘贴以 `${PROFILE_FILE}` 结尾的订阅链接导入（切勿误填 `providers.yaml`）。
> 2. 若其他设备或家庭宽带直连 `*.a.run.app` 失败，可先开启已有代理再导入，或先导入离线文件 `${OFFLINE_PROFILE_FILE}` 联网后再导入/更新订阅链接。
> 3. 保持默认 `Proxy -> auto`（自动选最快节点）验证 Google（代理）与百度（直连）；需要指定线路时直接在 `Proxy` 中点选对应节点即可，切勿分享链接。
