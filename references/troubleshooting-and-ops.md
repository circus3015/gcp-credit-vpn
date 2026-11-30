# Troubleshooting & Day-2 Operations

All SSH commands below use `--tunnel-through-iap` because TCP 22 is restricted to GCP IAP (`35.235.240.0/20`) and never exposed to the public internet. Always pass `--project=<PROJECT_ID>` explicitly.

---

## Complete Destruction (Zero Residual Billing & Clean Budgets)

> **Warning**: Stopping only the VM does **NOT** stop billing — the static IPv4 (`$0.005/h`, or `$0.01/h` when unattached!) and boot disk keep accruing charges. Deleting the dedicated project stops all project resources, and deleting the two account-level budgets prevents orphan budgets from accumulating on your billing account:

```bash
# 1. Delete the dedicated VPN project
gcloud projects delete <PROJECT_ID> --quiet

# 2. Delete the two billing-account budgets recorded in ~/.config/gcp-credit-vpn/deploy-state.json
gcloud billing budgets delete <NET_BUDGET_ID> --billing-account=<BILLING_ACCOUNT_ID> --quiet
gcloud billing budgets delete <GROSS_BUDGET_ID> --billing-account=<BILLING_ACCOUNT_ID> --quiet

# 3. Remove local state file
rm -f ~/.config/gcp-credit-vpn/deploy-state.json
```

*(Deleting a project cannot erase usage that already occurred before deletion.)*

---

## Known Pitfalls & Exact Fixes

### 1. Mihomo / Clash Verge shows `timeout` or non-Mihomo client fails on Reality node
- **Symptom**: TCP port 443 is open, `openssl s_client` succeeds, but the client logs `REALITY authentication failed` or times out.
- **Root cause**: Xray v26.9.8+ requires `X25519MLKEM768` in REALITY ClientHello with modern TLS 1.3 targets (no server-side toggle). Mihomo v1.19+ defaults `support-x25519mlkem768` to `false`, and plain `vless://` URIs do not carry this option.
- **Fix**: Use a Mihomo ≥ 1.19 client (Clash Verge Rev / FlClash / Mihomo Party) with the HTTPS subscription YAML keeping `support-x25519mlkem768: true` inside `reality-opts` and `short-id` quoted as a string (`"__SHORT_ID__"`). Stash, Shadowrocket, and older v2rayN cores are unverified against Xray v26.9.8+.

### 2. Xray warns target domain increases GFW IP-blocking risk
- **Root cause**: Mega-domains (`www.microsoft.com`, `gateway.icloud.com`, `www.apple.com`) are flagged by Xray.
- **Fix**: Pick a regional/enterprise TLS 1.3 + HTTP/2 target (`www.asus.com`, `www.oracle.com`, `www.cisco.com`) and verify `sudo /usr/local/bin/xray run -test -config /usr/local/etc/xray/config.json` prints zero warnings.

### 3. Debian 12 `sysctl` / `swapon` / `tc` / `nft` PATH & Python 3.11 quirks
- Non-root SSH sessions on Debian 12 omit `/usr/sbin` from `PATH`; invoke via `sudo /usr/sbin/...`.
- Official Xray install script exits unless executed as root (`sudo bash /tmp/xray-install.sh ...`).
- Debian 12 ships Python 3.11; avoid backslashes inside f-string expressions (`{...}`).

### 4. Cloud Run `--source` build fails with permission denied on new projects
- **Root cause**: Newer GCP projects run Cloud Build under `<PROJ_NUM>-compute@developer.gserviceaccount.com`, which may lack `roles/run.builder`.
- **Fix**: Grant `roles/run.builder` to `${PROJ_NUM}-compute@developer.gserviceaccount.com` (see [billing-guard-and-l2-l4.md](billing-guard-and-l2-l4.md)).

### 5. Cloud Run startup fails with `ZoneInfoNotFoundError`
- **Root cause**: `python:3.12-slim` omits system zoneinfo.
- **Fix**: `assets/cloudrun-sub/Dockerfile` installs `tzdata` via `pip install --no-cache-dir tzdata`.

### 6. `state.json` corrupted -> conservative fail-closed cap triggered
- **Symptom**: `xray-traffic-guard.py --check-only` reports `Capped: True (corrupt_recovery: True)` and a backup `state.json.corrupt.<ts>` exists under `/var/lib/xray-traffic-guard/`.
- **Fix**: Check actual monthly usage via `vnstat -m`, then either wait for the next billing month (auto-resumes) or raise `LIMIT_GIB` in `/etc/xray-traffic-guard/config.env` / reset `state.json` with the real byte count from `vnstat -m` and run `sudo /usr/local/sbin/xray-traffic-guard.py --status`.

### 7. IAP SSH returns permission denied
- **Fix**: Ensure `iap.googleapis.com` is enabled and grant `roles/iap.tunnelResourceAccessor` to the current user (`gcloud projects add-iam-policy-binding <PROJECT_ID> --member="user:<EMAIL>" --role="roles/iap.tunnelResourceAccessor"`).

### 8. Domestic (`DIRECT`) sites or corporate/LAN intranet domains fail to resolve
- **Symptom A (corporate/campus Wi-Fi blocking UDP 53)**: Google works via Proxy, while Baidu/Bilibili fail with `dns resolve failed ... context deadline exceeded`.
  - **Fix**: The default template uses encrypted IP DoH (`https://223.5.5.5/dns-query`) + DNSPod (`https://doh.pub/dns-query`) with encrypted IP DoH bootstrap (`223.5.5.5` / `223.6.6.6`) and explicit top-level `DIRECT` rules so domestic resolution works without UDP 53.
- **Symptom B (Linux `systemd-resolved` + TUN loopback on `geosite:private`)**: On Linux TUN setups where `system` DNS points back to the TUN fake-ip stub, replace `- system` under `"geosite:private"` with your LAN router's IP (e.g. `192.168.1.1`).
- **Symptom C (corporate split-horizon domains under a public suffix)**: Public-domain corporate hostnames are not in `geosite:private`. Add your corporate domain suffix (e.g. `"+.corp.example.com": [<internal-dns-ip>]`) to `nameserver-policy`, add a matching `DOMAIN-SUFFIX` `DIRECT` rule + `fake-ip-filter` entry, and set `direct-nameserver-follow-policy: true` only if your client passes domains rather than resolved IPs to `DIRECT`.

### 9. Game updates or specific domestic apps break
- `category-game-platforms-download` and `steamcontent.com` are set `DIRECT` to save VPN egress; if an overseas game CDN is blocked locally, remove or comment out that line in your YAML.
- `GEOSITE,category-ads-all,REJECT` blocks common trackers/ads; if any domestic app feature fails to load, comment out that line and re-upload to GCS.

### 10. Confirming / updating pinned Xray version
Check the latest stable tag at `https://github.com/XTLS/Xray-core/releases` and latest commit SHA of `https://github.com/XTLS/Xray-install/commits/main`, verify changelog for breaking Reality/CLI changes, then update the pinned SHA and `--version` tag before re-running install.

---

## Day-2 Operations

### Check monthly traffic usage (read-only)
```bash
gcloud compute ssh vpn-node --zone=<ZONE> --project=<PROJECT_ID> --tunnel-through-iap \
  --command='sudo /usr/local/sbin/xray-traffic-guard.py --check-only'
```

### Change monthly traffic cap (`LIMIT_GIB`) or rate limit (`RATE_LIMIT_MBPS`)
Edit `/etc/xray-traffic-guard/config.env` (never `sed` the Python script). Running `--status` immediately updates the server cap, auto-enables/resumes Xray + clears nftables if usage is now below the new limit, and syncs the new denominator to all Mihomo clients:

```bash
gcloud compute ssh vpn-node --zone=<ZONE> --project=<PROJECT_ID> --tunnel-through-iap --command='
sudo sed -i "s/^LIMIT_GIB=.*/LIMIT_GIB=300/" /etc/xray-traffic-guard/config.env
sudo /usr/local/sbin/xray-traffic-guard.py --status
'
```

### Update credit expiration date (`CREDIT_EXPIRE_DATE`)
When you claim new credits or extend expiry, update the Cloud Run env var (and create the `vpn-credit-expiry-check` Scheduler job from [billing-guard-and-l2-l4.md](billing-guard-and-l2-l4.md) if it was not created during initial setup):
```bash
gcloud run services update vpn-sub \
  --project=<PROJECT_ID> --region=<REGION> \
  --update-env-vars="CREDIT_EXPIRE_DATE=YYYY-MM-DD" \
  --quiet
```

### Re-link billing after L2/L3 auto-unlink
Before re-linking billing, **first** confirm fresh credits are active and update `CREDIT_EXPIRE_DATE` or raise your gross budget if the same calendar month is still above 100% (otherwise the next budget/scheduler tick will immediately unlink billing again):
```bash
gcloud billing projects link <PROJECT_ID> --billing-account=<BILLING_ACCOUNT_ID> --quiet
```
*(Note: after unlinking, Google Cloud may stop or irreversibly delete GCE/Cloud Run resources depending on how long billing remained disabled.)*

### Update Clash rules across all devices
Edit your local YAML, validate with an isolated `mihomo -t -d <tmp-dir> -f <PROFILE_FILE>`, and upload to GCS:
```bash
gcloud storage cp <PROFILE_FILE> "gs://<BUCKET>/<PROFILE_FILE>"
```

### Subscription URL / Credential Leak Response
> **Important**: Rotating `SUB_TOKEN` only stops new subscription downloads — anyone who already downloaded the YAML or `vless://` link still holds your Xray `UUID` and can keep using the node.

1. **Rotate `SUB_TOKEN` without leaking it to shell history** (write a restricted temporary `--env-vars-file` via Python containing all env vars from Step 4 with a fresh `secrets.token_hex(32)` token, or update `SUB_TOKEN` directly in Cloud Console; never pass `SUB_TOKEN` via `--update-env-vars=SUB_TOKEN=...`):
   ```bash
   gcloud run services update vpn-sub \
     --project=<PROJECT_ID> --region=<REGION> \
     --env-vars-file=<TEMP_ENV_FILE> --quiet
   # Delete <TEMP_ENV_FILE> immediately after the command finishes
   ```
2. **Revoke node access**: SSH into the VM via IAP, generate a new UUID (`xray uuid`), update `/usr/local/etc/xray/config.json`, validate (`xray run -test`), restart `xray`, re-render and re-upload `<PROFILE_FILE>` to GCS, and verify the old UUID is rejected.
