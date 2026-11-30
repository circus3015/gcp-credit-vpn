---
name: gcp-credit-vpn
description: Explicit-invocation only (/gcp-credit-vpn or $gcp-credit-vpn); do not auto-invoke. Guide any user through turning Google Cloud credits ($10/$40/$100/mo or $300 Free Trial) into a four-layer billing-guarded VLESS + Reality VPN with China split-routing and cross-device Mihomo subscription + offline YAML delivery.
user-invocable: true
disable-model-invocation: true
---

# GCP Credit VPN Autopilot

Turn Google Cloud promotional credits into a personal VLESS + Reality VPN with **four-layer anti-overcharge safeguards**, China split-routing, and HTTPS subscription delivery for Mihomo ≥ 1.19 clients.

## Core Principles

1. **Minimize out-of-pocket risk (top priority).** Always deploy all four guard layers: L1 VM `tc` rate cap + 60s `disable --now`/nftables hard cutoff, L2 net-spend Pub/Sub -> auto-unlink billing, L3 credit-expiry Scheduler auto-unlink, L4 AR cleanup + Cloud Run `max-instances=1` + log exclusion. Never promise an absolute zero-charge guarantee (GCP billing data lags by hours to 24h, and VAT/sibling projects can affect coverage).
2. **AI does the work; user prompts stay 1–3 lines.** Only pause for browser credit checks, `gcloud auth login`, plan confirmation, and client import. Every prompt states: what to do, where to go, what to click, and what to reply.
3. **Never touch existing projects, global `gcloud` defaults, or Clash configs.** Create a dedicated isolated GCP project and pass `--project="$PROJ_ID"` explicitly on every command (never run `gcloud config set project`). Record progress in `~/.config/gcp-credit-vpn/deploy-state.json` immediately after project creation to resume after interruptions and cleanly remove account-level budgets on teardown. Never edit Clash Verge config unless the user explicitly asks (and always back up first).
4. **Cross-platform (macOS, Linux, and native Windows PowerShell).** Detect OS and Python (`python3` on macOS/Linux; `python` or `py -3` on Windows, or `gcloud`'s bundled Python) first. Use Python for all local file/temp-file generation, template rendering, JSON/IAM inspection, proxy probing, and state updates (avoid POSIX-only `mktemp`, `cat <<EOF`, `chmod`, `grep`, `sed`, `openssl` on the local host). Pass all complex `gcloud` flags via files (`--condition-from-file`, `--env-vars-file`, `--policy`, `--flags-file`) so `cmd.exe`/PowerShell never mangles `^`, `%`, or quotes. *(Examples below use POSIX variables; on Windows PowerShell translate `VAR="x"` -> `$VAR = "x"`, `export HTTPS_PROXY=...` -> `$env:HTTPS_PROXY = "..."`, `\` -> `` ` ``, and `chmod 600` -> `icacls <file> /inheritance:r /grant:r "$($env:USERNAME):(R,W)"`. Commands run inside the VM via `gcloud compute ssh` always execute on Debian 12 Linux.)*

---

## Step 1 — Claim Credits & Check Eligibility (User Browser Step)

First check `~/.config/gcp-credit-vpn/deploy-state.json`: if an unfinished deployment exists, ask in 1 line whether to **继续上次部署** or **先销毁旧项目与预算再重来**.

No public GCP CLI/API (`gcloud billing`, Cloud Billing API, Budgets API, or BigQuery export) exposes live promotional credit balances or expiration dates, so prompt the user in **3 lines**:

> 1. 打开 [Developer Benefits](https://me.developers.google.com/benefits) 领取每月赠金并绑定结算账号，再到 [GCP 结算 -> 赠金](https://console.cloud.google.com/billing) 确认状态为 **可用（Active）**，并核对赠金涵盖 Compute/Network（`$300` 试用金切勿点“升级付费账号”；注意部分税区 VAT 可能不由赠金抵扣）。
> 2. 直接发一张**赠金页截图**（我来读金额和到期日），或回复：`金额 + 到期日`（例如 `$40/月，2027-05-01到期`）。
> 3. 如果只知道订阅套餐名（如 Google AI Pro / Ultra），直接告诉我套餐名即可。

- **If the user only gives a subscription name**, infer from official [Google Developer Program plans](https://developers.google.com/program/plans-and-pricing) and confirm actual credit amount and expiration date in 1 line:
  - `Google AI Pro` -> **`$10/月`**；`Google AI Ultra (20TB)` -> **`$40/月`**；`Google AI Ultra (30TB)` -> **`$100/月`**；`GCP 免费试用` -> **`$300`（90 天）**。（官方档位随活动可能调整，不凭套餐名猜测到期日。）

---

## Step 2 — Auto-Probe Proxy, Authorize `gcloud` & Recommend One Plan

1. **Detect OS, Python, network & local proxy automatically**:
   - Check `gcloud` (`command -v gcloud` on macOS/Linux; `Get-Command gcloud` on Windows PowerShell) and a working Python 3 (`python3 --version` on macOS/Linux; on Windows test `py -3 --version` or `python --version` by actually running it — avoid the WindowsApps Store stub — or fall back to `gcloud`'s bundled `platform\bundledpython\python.exe`).
   - Test Google API reachability directly via Python `urllib.request`; if unreachable, auto-probe common local proxy ports (`7897`, `7890`, `10808`, `1087`) and set `HTTPS_PROXY=http://127.0.0.1:<port>` (`$env:HTTPS_PROXY` on PowerShell) if one works. Only ask the user in 1–2 lines if all fail:
     > 终端目前连不上 Google，请打开本地代理（或 TUN 模式），或告诉我代理端口号，弄好后回我“好了”。
2. **Install `gcloud` if missing**: macOS `brew install --cask gcloud-cli`; Linux/WSL apt or official tarball; Windows `winget install --id Google.CloudSDK -e` (refresh `PATH` in the current PowerShell session from Machine+User env vars or invoke `$env:LOCALAPPDATA\Google\Cloud SDK\google-cloud-sdk\bin\gcloud.cmd`).
3. **If not signed in**, prompt in **1–2 lines**:
   > 请在终端运行 `gcloud auth login`，在弹出的浏览器里用**领赠金的同一个 Google 账号**点允许，完成后回我“好了”。
4. **Inspect billing account, currency & sibling projects automatically**:
   - Run `gcloud billing accounts list` (auto-select if only one `OPEN` account; ask in 1 line only if multiple `OPEN` accounts exist).
   - Read billing currency via `gcloud billing accounts describe "$BILLING_ACCOUNT_ID" --format="value(currencyCode)"` (defaults to `USD` if empty; convert USD budget amounts into the billing account's currency before creating budgets).
   - Run `gcloud billing projects list --billing-account="$BILLING_ACCOUNT_ID"` to detect whether other active projects share this billing account's credits, Standard Tier 200 GiB/mo free egress, and Always Free `e2-micro`.

### Tier & Budget Matrix (check `https://cloud.google.com/vpc/network-pricing` at deploy time)

> **Pricing check**: Confirm on `https://cloud.google.com/vpc/network-pricing` whether Standard Tier's **200 GiB/mo free egress** is per billing account (current rule) or per region; overage is `~$0.085/GiB` (Premium to China is `~$0.23/GiB`). Estimates below assume USD and an unshared account; when sibling projects exist, pick the lower shared `LIMIT_GIB` (and factor in VM cost if Always Free `e2-micro` may be taken). For `$300` 90-day trial, size against remaining balance and remaining days.

| Monthly Credit | Region & Network Tier | Hard Cap (`LIMIT_GIB`) | `tc` Cap | Est. Worst-Case | Gross Budget (`exclude-all-credits`) | Net Guard (`include-all-credits`) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **`$10/mo`** (AI Pro) | `us-west1` + **Standard** *(default)* | `190 GiB` *(50 GiB if shared)* | `50 Mbps` | `~$3.65` *(if Always Free VM)* | **`8` USD eq.** | **`1` USD eq.** (auto-unlink) |
| **`$40/mo`** | `asia-east1` + **Standard** *(default)* | `300 GiB` *(200 GiB if shared)* | `150 Mbps` | `~$20` *(~$11.5 at 200G)* | **`36` USD eq.** | **`1` USD eq.** (auto-unlink) |
| **`$40/mo`** *(low-jitter)* | `asia-east1` + **Premium** | `100 GiB` *(80 GiB if shared)* | `150 Mbps` | `~$34.5` | **`36` USD eq.** | **`1` USD eq.** (auto-unlink) |
| **`$60/mo`** | `asia-east1` + **Standard** / **Premium** | `500 GiB` (Std, `350` shared) / `180 GiB` (Prem, `150` shared) | `200 Mbps` | `~$37` (Std) / `~$53` (Prem) | **`55` USD eq.** | **`1` USD eq.** (auto-unlink) |
| **`$100/mo`** | `asia-east1` + **Standard** / **Premium** | `700 GiB` (Std, `500` shared) / `300 GiB` (Prem, `220` shared) | `200 Mbps` | `~$54` (Std) / `~$80.5` (Prem) | **`90` USD eq.** | **`1` USD eq.** (auto-unlink) |

5. **Output ONE tailored recommendation in 2–3 lines** (explicitly mentioning that auto-unlink may irreversibly delete project resources, and lowering `LIMIT_GIB` if sibling projects were detected):

> 按你的 `<额度>` 赠金，推荐：`<地区> + Standard 网络 + 月上限 <LIMIT_GIB> GiB + 预算 <GROSS_BUDGET>`（月费估算 `<估算>`，配四层防超额保护与到期前 2 天自动解绑；账单存在延迟无法绝对保证零自付，且触发自动解绑后该项目 VM/IP 可能被不可逆删除）。
> 确认按此配置请回复 **开始**（需要晚高峰更稳的 Premium 或换地区请直说）。

*(Optional alt region: `asia-northeast1` Tokyo, same ~$11.4/mo fixed cost. Parameterize `REGION_LABEL`, `NODE_NAME="GCP-${REGION_LABEL}-Reality"`, `PROFILE_FILE="gcp-${REGION_CODE}.yaml"` e.g. `gcp-tw.yaml` / `gcp-usw.yaml` / `gcp-jp.yaml`.)*

---

## Step 3 — Provision Isolated Project, Hardened VM & Xray (Automated)

Before starting Steps 3–5, tell the user:
> 接下来我会自动完成全部部署，全程约 **10 分钟**，期间你无需操作。

Output one progress line per stage (`[1/5]` … `[5/5]`). Persist `~/.config/gcp-credit-vpn/deploy-state.json` (`chmod 600`) **immediately after creating the project** and update after each stage (`project_id`, `billing_account_id`, `currency`, `region`, `zone`, `network_tier`, `bucket`, `static_ip`, `limit_gib`, `rate_limit_mbps`, `profile_file`, `node_name`, `credit_expire_date`, `budget_ids`, `completed_step`). Pass `--project="$PROJ_ID"` explicitly on every `gcloud` call.

### `[1/5]` Project, APIs & Least-Privilege SAs
Generate IDs cross-platform via `python3 -c "import secrets, datetime; print(...)"`:
```bash
gcloud projects create "$PROJ_ID" --name="personal-vpn" --quiet
# Immediately record project_id in ~/.config/gcp-credit-vpn/deploy-state.json before linking billing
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
Create bucket & `vpn-sub-writer` SA **before** VM creation so the VM attaches `vpn-sub-writer` directly (zero static JSON private keys!), then verify the IAM condition took effect:
```bash
gcloud storage buckets create "gs://$BUCKET" --project="$PROJ_ID" \
  --location="$REGION" --uniform-bucket-level-access --public-access-prevention --quiet

gcloud iam service-accounts create vpn-sub-writer --project="$PROJ_ID" \
  --display-name="VPN Traffic Guard Writer" --quiet

# IAM Condition via --condition-from-file (works identically on macOS, Linux, and Windows PowerShell)
# Write temp JSON with Python:
#   {"title": "only-state-json", "expression": "resource.name == \"projects/_/buckets/${BUCKET}/objects/state.json\""}
gcloud storage buckets add-iam-policy-binding "gs://$BUCKET" \
  --member="serviceAccount:vpn-sub-writer@${PROJ_ID}.iam.gserviceaccount.com" \
  --role="roles/storage.objectUser" \
  --condition-from-file="$COND_FILE" \
  --quiet
# Remove $COND_FILE immediately, then verify via Python that get-iam-policy JSON contains objects/state.json
```

### `[2/5]` Network Hardening & VM Creation
```bash
# Static IP matching chosen NETWORK_TIER (STANDARD or PREMIUM)
gcloud compute addresses create vpn-ip --project="$PROJ_ID" \
  --region="$REGION" --network-tier="$NETWORK_TIER" --quiet
STATIC_IP=$(gcloud compute addresses describe vpn-ip --project="$PROJ_ID" \
  --region="$REGION" --format='value(address)')

# Ingress: TCP 443 only (no UDP 443); delete RDP idempotently; restrict SSH to GCP IAP only
gcloud compute firewall-rules create allow-vpn-443 --project="$PROJ_ID" \
  --allow=tcp:443 --target-tags=vpn-node --direction=INGRESS --quiet
gcloud compute firewall-rules delete default-allow-rdp --project="$PROJ_ID" --quiet || true
gcloud compute firewall-rules update default-allow-ssh --project="$PROJ_ID" \
  --source-ranges=35.235.240.0/20 --quiet

# Always specify pd-standard (10GB), debian-12, network-tier, and least-privilege SA
gcloud compute instances create vpn-node --project="$PROJ_ID" \
  --zone="$ZONE" \
  --machine-type=e2-micro \
  --image-family=debian-12 \
  --image-project=debian-cloud \
  --boot-disk-type=pd-standard \
  --boot-disk-size=10GB \
  --network-tier="$NETWORK_TIER" \
  --address="$STATIC_IP" \
  --tags=vpn-node \
  --service-account="vpn-sub-writer@${PROJ_ID}.iam.gserviceaccount.com" \
  --scopes="https://www.googleapis.com/auth/devstorage.read_write" \
  --quiet
```

### `[3/5]` OS, Swap, BBR, Pinned Xray & L1 Traffic Guard
Connect via IAP (`gcloud compute ssh vpn-node --project="$PROJ_ID" --zone="$ZONE" --tunnel-through-iap --quiet`; on Windows PowerShell, write all VM files/scripts locally with Python `newline="\n"` so Debian never sees CRLF, upload via `gcloud compute scp --tunnel-through-iap`, and execute a single quote-free `--command="bash /tmp/vpn-setup/setup.sh"`):
1. **Packages, 1 GB Swap & BBR**: install `nftables vnstat iproute2`, create 1G `/swapfile` (`chmod 600`, `/etc/fstab`), apply `/etc/sysctl.d/99-bbr.conf` (`fq`, `bbr`, `vm.swappiness=10`) with `sudo /usr/sbin/sysctl --system`.
2. **Install pinned Xray version** (download to file first so a failed `curl` never runs an empty shell; pinned commit SHA of `XTLS/Xray-install` + verified Xray `v26.11.9`; see [troubleshooting-and-ops.md](references/troubleshooting-and-ops.md) for updating):
   ```bash
   curl -fsSL https://raw.githubusercontent.com/XTLS/Xray-install/9d3ad49a3294d4c1d042f1fb6a16360b4d1befd1/install-release.sh -o /tmp/xray-install.sh
   sudo bash /tmp/xray-install.sh install --version v26.11.9
   rm -f /tmp/xray-install.sh
   /usr/local/bin/xray version | head -n 1
   ```
3. **Generate credentials & Reality target**:
   - Run `xray uuid`, `xray x25519` (Xray v26+ prints `PrivateKey:` and `Password (PublicKey):`), and `python3 -c "import secrets; print(secrets.token_hex(8))"` for `SHORT_ID`.
   - Probe clean enterprise targets (`www.asus.com`, `www.oracle.com`, `www.cisco.com`; **never** `microsoft.com` / `apple.com` / `icloud.com`) with `curl -sI -o /dev/null --max-time 5 -w "code=%{http_code} ver=%{http_version} time=%{time_total}" --tlsv1.3 --http2 "https://$h/"`.
   - Render `assets/xray-config.template.json` to `/usr/local/etc/xray/config.json` (`root:xray`, `0640`). The template sets `domainStrategy: IPIfNonMatch` and blocks `geoip:private`, `169.254.169.254/32`, `metadata.google.internal`, `google.internal`, and `bittorrent`.
   - Validate with `sudo /usr/local/bin/xray run -test -config /usr/local/etc/xray/config.json` (must show zero warnings), restart, and check `systemctl is-active xray`.
4. **Deploy L1 Traffic Guard**:
   - Detect default NIC (`ip route show default`, typically `ens4`).
   - Render `assets/xray-traffic-guard.conf.template` -> `/etc/xray-traffic-guard/config.env` (`chmod 644`, with `IFACE`, `GCS_BUCKET`, `LIMIT_GIB`, `RATE_LIMIT_MBPS`).
   - Copy `assets/xray-traffic-guard.py` -> `/usr/local/sbin/xray-traffic-guard.py` (`chmod 755`). Uses `systemctl disable --now xray` + `nftables` TCP 443 drop with post-condition verification.
   - Copy `assets/xray-traffic-guard.service` and `assets/xray-traffic-guard.timer` -> `/etc/systemd/system/`, then `sudo systemctl daemon-reload && sudo systemctl enable --now xray-traffic-guard.timer`.
   - Run `sudo /usr/local/sbin/xray-traffic-guard.py --status` and verify `GCS Sync OK: True` and `applied=True` for `tc`.

---

## Step 4 — Clash YAML, Cloud Run Subscription & L2/L3/L4 Guards

### `[4/5]` Upload Clash YAML, Deploy Cloud Run & Wire L2/L3/L4
1. Generate a 256-bit subscription token via `SUB_TOKEN=$(python3 -c "import secrets; print(secrets.token_hex(32))")` (never pass `SUB_TOKEN` on CLI flags where it lands in shell history; only write it into the temporary `chmod 600` `--env-vars-file`).
2. Render `assets/clash-profile.template.yaml` (substituting `__NODE_NAME__`, `__STATIC_IP__`, `__UUID__`, `__SERVERNAME__`, `__PUBLIC_KEY__`, `__SHORT_ID__`, preserving quotes around `short-id`), save a local offline copy (`~/${PROFILE_FILE}`, `chmod 600`), and upload to `gs://${BUCKET}/${PROFILE_FILE}`.
3. Follow [references/billing-guard-and-l2-l4.md](references/billing-guard-and-l2-l4.md) to execute:
   - Create `vpn-sub-reader` (`roles/storage.objectViewer` on bucket + project-only `roles/billing.projectManager`) and `vpn-guard-invoker`.
   - Deploy `assets/cloudrun-sub/` using a `chmod 600` temp `--env-vars-file` (deleted immediately), `--execution-environment=gen1`, `--max-instances=1`, `--memory=128Mi`, then set `GUARD_AUDIENCE=${SERVICE_URL}`.
   - Wire **L2**: Pub/Sub topic + OIDC push subscription (`/_internal/billing-guard`, `--ack-deadline=60`) + `1` USD-eq. `include-all-credits` net-spend budget + tier `exclude-all-credits` gross budget in the billing account's currency; record both budget IDs in `deploy-state.json`.
   - Wire **L3**: If `CREDIT_EXPIRE_DATE` is set (validate `YYYY-MM-DD` ISO format first), create the Cloud Scheduler daily job (`/_internal/expiry-check`, OIDC; check 3-free-job account quota first).
   - Wire **L4**: Artifact Registry `cloud-run-source-deploy` cleanup policy (`keepCount: 1`) + Cloud Logging `_Default` sink exclusion for `vpn-sub` request logs.
4. Construct:
   - `FULL_SUB_URL="${SERVICE_URL}/${SUB_TOKEN}/${PROFILE_FILE}"`
   - `VLESS_URI="vless://${UUID}@${STATIC_IP}:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=${SERVERNAME}&fp=chrome&pbk=${PUBLIC_KEY}&sid=${SHORT_ID}&type=tcp#${NODE_NAME_URLENCODED}"`

---

## Step 5 — End-to-End Verification & Concise Delivery

### `[5/5]` Verify Every Layer Before Handing Over
Use Python (`urllib.request` and `ssl`) for local HTTP/TLS verification so checks work identically on Windows PowerShell (where `curl` aliases `Invoke-WebRequest` and `openssl` may be absent), macOS, and Linux:
1. **Cloud Run & L2/L3/L4**:
   - Wrong path -> `404`; unauthenticated `POST /_internal/billing-guard` & `/_internal/expiry-check` -> `403`; `FULL_SUB_URL` -> `200` with `Subscription-Userinfo`.
   - **L2 positive OIDC check**: publish one harmless `costAmount: 0.0` message to `vpn-billing-alerts` (via `--flags-file` JSON on Windows/cross-platform; see [billing-guard-and-l2-l4.md](references/billing-guard-and-l2-l4.md)) and confirm `billing-guard noop` appears in Cloud Run logs (verifies Pub/Sub -> OIDC -> Cloud Run without unlinking).
   - **L3 positive OIDC check** (when `CREDIT_EXPIRE_DATE` is set and outside buffer window): run `gcloud scheduler jobs run vpn-credit-expiry-check` and confirm HTTP `200` in Cloud Scheduler logs.
   - **L4 log exclusion check**: verify `run.googleapis.com/requests` for `vpn-sub` is not written to `_Default` logs.
2. **Reality TLS**: verify TLS 1.3 handshake to `<STATIC_IP>:443` with SNI `<SERVERNAME>` via Python `ssl.create_default_context().wrap_socket(...)` (or `openssl s_client`) — proves TLS camouflage path only; actual VLESS authentication is verified below.
3. **Live Split-Routing Test & Local Client Detection** (check for local `Clash Verge Rev` / `FlClash` / `Mihomo Party` / `mihomo` — e.g. `/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo` on macOS, `%ProgramFiles%\Clash Verge\verge-mihomo.exe` or `%LOCALAPPDATA%\Programs\Clash Verge\verge-mihomo.exe` on Windows, or `mihomo` on `PATH`):
   - If a local `mihomo` / `verge-mihomo` binary is found: use an **isolated temp `-d` directory** (copy geodata with Python `shutil.copy2` rather than symlinks so Windows works without Admin) and unused port (e.g. `17890`) to validate (`-t -d <tmp> -f <fetched.yaml>`) and run the fetched YAML; confirm geodata loaded without empty-db warnings.
   - Verify `https://www.google.com/generate_204` -> HTTP `204` via **Proxy**, `https://api.ipify.org` -> returns `<STATIC_IP>`, and `https://www.baidu.com/`, `https://www.bilibili.com/`, `https://www.qq.com/` -> match `GeoSite(cn)` and route **DIRECT** in the test core's own log.
   - **Host TUN caveat**: If the host already runs a TUN VPN (`dns-hijack: any:53`), do **not** disable the user's VPN; bind the test config to the physical NIC (`interface-name`) if feasible, or explicitly report that kernel `DIRECT` routing passed while physical UDP-53-blocked egress was not isolated.
   - If **no** local Mihomo client is found, note that live client split-routing was skipped and include the official install hint in User Delivery below (do not auto-install GUI apps unless the user asks).

### User Delivery (Deliverables + 3-Line Import Guide)
Present clearly:
- **Mihomo ≥ 1.19 订阅链接**（`Clash Verge Rev` / `FlClash` / `Mihomo Party`，切勿分享；注意订阅和 YAML 含节点 UUID，泄露后需同时更换 UUID 与 Token）
- **离线备份 YAML**（`~/${PROFILE_FILE}`，`0600` 权限，供无代理设备首次联网）
- **原生 `vless://` 链接**（仅作兼容参考；因 Xray v26.9.8+ 强制 `X25519MLKEM768` 而 URI 不含该参数，Stash / Shadowrocket / 旧版 v2rayN 未实测兼容，优先使用上方 Mihomo 订阅）
- **核心参数与防护**：项目 ID、地区/网络层、IP（需可用 IPv4）、月上限 `LIMIT_GIB` + `tc` 限速（约 60s 采样窗口）、L2 净实付自动解绑、L3 到期前自动解绑日期（或注明未配置），并重申解绑可能不可逆删除项目资源。
- **流量提醒**：规则已对常见国内站点/视频/网盘/系统与游戏更新及常见下载器做尽力直连，并启用服务端 BT 嗅探拦截，但加密 BT 仍可能走流量，大文件下载请保持直连。
- **彻底销毁（停用零残留）**：删除项目 **并** 删除账号下两条预算（见 [references/troubleshooting-and-ops.md](references/troubleshooting-and-ops.md)）：
  `gcloud projects delete <PROJECT_ID> --quiet` + `gcloud billing budgets delete <BUDGET_ID> --billing-account=<BILLING_ACCOUNT_ID> --quiet`。

If no local Mihomo client was detected, prepend this **1-line install hint** matching the user's OS (and offer to install it for them if they reply yes):
> 检测到本机尚未安装 Clash 客户端，可先安装官方 **Clash Verge Rev**（macOS：`brew install --cask clash-verge-rev`；Windows：`winget install --id ClashVergeRev.ClashVergeRev -e`；Linux / 手动下载：[GitHub Releases](https://github.com/clash-verge-rev/clash-verge-rev/releases)；Android 推荐 [FlClash](https://github.com/chen08209/FlClash/releases)），如需我帮你直接安装请回“帮我装”。

Give the user this **3-line** import guide:
> 1. 打开 Clash Verge Rev / FlClash / Mihomo Party（内核 ≥ 1.19）-> **订阅** -> 粘贴订阅链接 -> 开启**通过代理更新**并导入。
> 2. 若当前设备尚无代理，先导入本地备份文件 `${PROFILE_FILE}` 联网，再导入订阅链接即可显示实时流量条。
> 3. 切到 `Proxy` 组验证访问 Google 与百度（分别走代理和直连），切勿公开分享链接。

*Default: do **not** auto-edit Clash Verge Rev `profiles.yaml`. Only if the user explicitly asks, quit Clash Verge first, back up `profiles.yaml` to `profiles.yaml.bak.<timestamp>` (roll back on error), append an independent `type: remote` profile without altering existing ones, and reopen Clash Verge.*
