# Troubleshooting & Day-2 Operations

All SSH commands below use `--tunnel-through-iap` because TCP 22 is restricted to GCP IAP (`35.235.240.0/20`) and never exposed to the public internet. Always pass `--project=<PROJECT_ID>` explicitly.

---

## Complete Destruction (Zero Residual Billing & Clean Budgets)

> **Warning**: Stopping VMs does **NOT** stop billing — static IPv4 reservations (`$0.005/h` attached, `$0.01/h` unattached!) and boot disks keep accruing charges. Deleting the dedicated project stops all project resources, and deleting both account-level budgets prevents orphan budgets from accumulating:

```bash
# 1. Delete the dedicated VPN project
gcloud projects delete <PROJECT_ID> --quiet

# 2. Delete both billing-account budgets recorded in ~/.config/gcp-credit-vpn/deploy-state.json
gcloud billing budgets delete <NET_BUDGET_ID> --billing-account=<BILLING_ACCOUNT_ID> --billing-project=<PROJECT_ID> --quiet
gcloud billing budgets delete <GROSS_BUDGET_ID> --billing-account=<BILLING_ACCOUNT_ID> --billing-project=<PROJECT_ID> --quiet

# 3. Remove local state file
rm -f ~/.config/gcp-credit-vpn/deploy-state.json
```

*(Deleting a project cannot erase usage that already occurred before deletion.)*

---

## Day-2 Safe One-Click IP Repair (With Rollback & Zero Tier Drift)

Use this workflow whenever a VM's IP becomes blocked or severely throttled. On dual-region deployments (`$40+`), **first confirm the backup node is reachable from the user's network** so traffic stays online throughout the swap. On single-VM (`$10`) deployments, expect a brief interruption during the in-place IP swap.

### Automated Helper (`scripts/repair_ip.py`)
Run the bundled stdlib helper to execute the Blue-Green IP swap below end-to-end (uses `gcloud` auth only, zero extra setup):
```bash
# Repairs the primary node by default (use --role backup or --vm <VM_NAME> for other nodes)
python3 scripts/repair_ip.py
```
The script automatically detects whether `gcloud` needs a local proxy, reserves a fresh static IP matching each node's configured `network_tier` (`STANDARD` by default, or `PREMIUM`), performs Blue-Green access-config swap on that same tier, runs a multi-sample (5x) reachability/loss/latency check directly from your network (via isolated local Mihomo `generate_204` if installed, or direct TLS 1.3 handshake fallback, rejecting high-loss/degraded IPs and flagging suspiciously low `< 5ms` RTT from host TUN interception), updates `providers.yaml` (with GCS `--if-generation-match`) and your local offline YAML, releases the old IP immediately (asserting zero unattached `RESERVED` IPs remain), and rolls back automatically if all attempts fail.

### Manual Step-by-Step Reference (for auditing or custom overrides)

1. **Optional read-only cross-check via Globalping** (diagnostic only — never sends `SUB_TOKEN`, UUIDs, or credentials, and never triggers automated mutations):
   - Query `https://api.globalping.io/v1/measurements` with a lightweight `http` / TLS test toward `<VM_IP>:443` from `China` and an overseas control region to compare whether the issue is local-ISP-specific or regional. Treat missing probes / timeouts / rate limits as `unknown`.
2. **Reserve a fresh static IP on the node's configured tier (`TIER=STANDARD` or `PREMIUM`) BEFORE touching the VM**:
   ```bash
   NEW_IP_NAME="${VM_NAME}-ip-$(date +%y%m%d%H%M)"
   gcloud compute addresses create "$NEW_IP_NAME" --project="$PROJ_ID" \
     --region="$REGION" --network-tier="$TIER" --quiet
   NEW_IP=$(gcloud compute addresses describe "$NEW_IP_NAME" --project="$PROJ_ID" \
     --region="$REGION" --format='value(address)')
   ```
3. **Swap the VM's access config explicitly on `$TIER`** (never omit `--network-tier`, otherwise `gcloud` defaults to `PREMIUM`!):
   ```bash
   ACCESS_CONFIG_NAME=$(gcloud compute instances describe "$VM_NAME" --project="$PROJ_ID" \
     --zone="$ZONE" --format='value(networkInterfaces[0].accessConfigs[0].name)')

   gcloud compute instances delete-access-config "$VM_NAME" --project="$PROJ_ID" \
     --zone="$ZONE" --access-config-name="$ACCESS_CONFIG_NAME" --quiet

   gcloud compute instances add-access-config "$VM_NAME" --project="$PROJ_ID" \
     --zone="$ZONE" --access-config-name="$ACCESS_CONFIG_NAME" \
     --address="$NEW_IP" --network-tier="$TIER" --quiet
   ```
   *(Xray and Hysteria 2 bind `0.0.0.0`, so no SSH or service restart is required. Keep `<OLD_IP_NAME>` reserved briefly until step 4 passes so rollback is instant if `add-access-config` or verification fails.)*
4. **Verify real end-to-end proxy auth on `$NEW_IP` from the user's network**:
   - Re-render `providers.yaml`, remote `${PROFILE_FILE}`, and offline `${OFFLINE_PROFILE_FILE}` via `assets/render_clash.py`.
   - Test real VLESS Reality auth & `generate_204` against `$NEW_IP` (via isolated local Mihomo).
   - If `$NEW_IP` fails user-side verification while the VM is healthy, retry with another fresh `STANDARD` IP (up to 3 total attempts) or roll back to `<OLD_IP_NAME>`.
5. **Publish with GCS generation precondition & immediately delete `<OLD_IP_NAME>`**:
   ```bash
   GEN=$(gcloud storage objects describe "gs://${BUCKET}/providers.yaml" \
     --project="$PROJ_ID" --format='value(generation)')
   gcloud storage cp "$OUT_PROVIDERS" "gs://${BUCKET}/providers.yaml" \
     --project="$PROJ_ID" --if-generation-match="$GEN" --quiet
   gcloud storage cp "$OUT_REMOTE_PROFILE" "gs://${BUCKET}/${PROFILE_FILE}" \
     --project="$PROJ_ID" --quiet

   # Release the old static IP immediately to avoid $0.01/h unattached IPv4 billing
   gcloud compute addresses delete "$OLD_IP_NAME" --project="$PROJ_ID" \
     --region="$REGION" --quiet
   ```
   Verify `gcloud compute addresses list --project="$PROJ_ID" --filter="status=RESERVED"` returns empty, and update `~/.config/gcp-credit-vpn/deploy-state.json`.

---

## Known Pitfalls & Exact Fixes

### 1. Mihomo / Clash Verge shows `timeout` or non-Mihomo client fails on Reality node
- **Symptom**: TCP 443 is reachable, TLS handshake succeeds, but client logs `REALITY authentication failed` or times out.
- **Root cause**: Xray v26.9.8+ requires `X25519MLKEM768` in REALITY ClientHello with modern TLS 1.3 targets. Mihomo defaults `support-x25519mlkem768` to `false`, and plain `vless://` URIs do not carry this option.
- **Fix**: Verify the exact **app version + Mihomo core version** (e.g. Mihomo v1.19.33+ / Clash Verge Rev / FlClash / Mihomo Party) and keep `support-x25519mlkem768: true` inside `reality-opts` with `short-id` quoted as a string.

### 2. Google Cloud DoS / "abnormal outbound activity" rate-limit alert (or Hysteria 2 issues)
- **Symptom**: Google Cloud Trust & Safety sends a warning (`似乎正在进行拒绝服务 (DoS) 攻击` / `因出站活动异常导致我们针对受影响的资源设置了出站带宽速率限制`), throttles egress, or stops the VM.
- **Root cause**: Running **Hysteria 2 with Brutal CC (`ignoreClientBandwidth: false`) + Salamander obfuscation + UDP port hopping (`20000-20049`)**. On lossy cross-border links, Brutal CC amplifies outbound UDP send rates instead of backing off, producing high-PPS random-payload UDP bursts across rotating source ports that GCP's automated DoS detector flags as an outbound UDP flood attack.
- **Fix (disable Hysteria 2 and keep TCP 443 VLESS + Reality)**:
  1. Delete the UDP firewall rule: `gcloud compute firewall-rules delete allow-vpn-hy2 --project=<PROJECT_ID> --quiet`.
  2. On every VM (via IAP SSH), disable `hysteria-server`, remove `/etc/nftables.d/hysteria-porthop.conf` and the `inet hysteria_porthop` nftables table, update `/etc/xray-traffic-guard/config.env` (`UDP_PORTS=` and `PROXY_SERVICES=xray`), and run `sudo /usr/local/sbin/xray-traffic-guard.py --status`.
  3. Confirm no unauthorized logins (`last -n 10`) or unexpected outbound processes (`sudo ss -tunlp`), ensure `/usr/local/etc/xray/config.json` blocks TCP 25 and UDP reflection ports (`17,19,111,123,137-138,161,389,1900,5353,11211`), and re-render/upload `providers.yaml` and `<PROFILE_FILE>` to GCS without HY2 nodes.
  4. If GCP stopped or rate-limited the VM, start the VM (if permitted) and submit a brief appeal in GCP Console / Trust & Safety email explaining it was a personal VPN misconfigured with UDP Brutal congestion control, which has now been permanently disabled (TCP 443 only).
- **If a user still explicitly opts into Hysteria 2**: Enforce `ignoreClientBandwidth: true` (BBR, never Brutal), use a single UDP port (no port hopping), omit client `up`/`down` Brutal rates, keep `fingerprint` pinned to `/etc/hysteria/cert.pem`'s lowercase SHA-256 (`skip-cert-verify: false`), and keep HY2 manual-only (excluded from `auto`).

### 3. Debian 12 `sysctl` / `swapon` / `tc` / `nft` / `conntrack` PATH & Python 3.11 quirks
- Non-root SSH sessions on Debian 12 omit `/usr/sbin` from `PATH`; invoke via `sudo /usr/sbin/...`.
- Official Xray install script exits unless executed as root (`sudo bash /tmp/xray-install.sh ...`).
- Debian 12 ships Python 3.11; avoid backslashes inside f-string expressions (`{...}`).

### 4. Cloud Run `--source` build fails with permission denied on new projects
- **Fix**: Grant `roles/run.builder` to `${PROJ_NUM}-compute@developer.gserviceaccount.com` (see [billing-guard-and-l2-l4.md](billing-guard-and-l2-l4.md)).

### 5. `state.json` missing/corrupted, `tc` failed, or local expiry gate triggered -> fail-closed cap
- **Symptom**: `xray-traffic-guard.py --check-only` reports `Capped: True` with `reason: corrupt_state`, `missing_state`, `tc_failed`, or `credit_expiring_in_N_days`, and proxy services are disabled.
- **Fix**:
  - For `corrupt_state` / `missing_state`: inspect actual monthly usage via `vnstat -m`, restore a valid `state.json` with real byte count (or wait for next billing month), then run `sudo /usr/local/sbin/xray-traffic-guard.py --status`.
  - For `credit_expiring_*`: confirm fresh credits are active, update `CREDIT_EXPIRE_DATE` in both `/etc/xray-traffic-guard/config.env` on every VM and `vpn-guard`, then run `--status`.
  - Remember: local L1 capping stops proxy traffic only — VM, disk, and IPv4 charges continue until L3 unlinks billing or you delete the project.

### 6. IAP SSH returns permission denied
- **Fix**: Ensure `iap.googleapis.com` is enabled and grant `roles/iap.tunnelResourceAccessor` to the current user (`gcloud projects add-iam-policy-binding <PROJECT_ID> --member="user:<EMAIL>" --role="roles/iap.tunnelResourceAccessor"`).

### 7. Domestic (`DIRECT`) sites or corporate/LAN intranet domains fail to resolve
- **UDP 53 blocked**: Default template uses encrypted IP DoH (`https://223.5.5.5/dns-query`) + `https://doh.pub/dns-query` with encrypted IP DoH bootstrap and explicit top-level `DIRECT` rules.
- **Linux `systemd-resolved` + TUN loopback on `geosite:private`**: Replace `- system` under `"geosite:private"` with your LAN router's IP (e.g. `192.168.1.1`).
- **Corporate split-horizon domains**: Add `"+.corp.example.com": [<internal-dns-ip>]` to `nameserver-policy`, plus matching `DOMAIN-SUFFIX` `DIRECT` and `fake-ip-filter` entries.

### 8. Updating pinned Xray or Hysteria 2 version
Check latest stable releases (`XTLS/Xray-core`, `XTLS/Xray-install` commit SHA, `apernet/hysteria`), verify changelogs for breaking Reality/CLI/TLS changes, update the pinned versions, and test `xray run -test` before restarting.

### 9. Importing the subscription URL on another device shows no proxy groups or empty nodes
- **Check the imported URL**: Ensure you pasted the profile URL ending with `<PROFILE_FILE>` (e.g. `gcp-vpn.yaml`), **not** `providers.yaml` (`providers.yaml` contains `proxies:` only and defines zero `proxy-groups`).
- **Check the client core version**: The profile requires **Mihomo `>= 1.19`** (e.g., **Clash Verge Rev**, **FlClash**, or **Mihomo Party**). The legacy archived Clash Verge / Clash Premium core will fail profile validation.
- **Check `*.a.run.app` reachability / re-render self-contained profile**: Residential ISPs often reset TLS (`tls handshake eof`) to `*.a.run.app`. Profiles rendered by the current `assets/render_clash.py` embed all nodes directly inside `<PROFILE_FILE>` without `DOMAIN,<SUB_HOST>,DIRECT`, so you can import/update the URL through an existing proxy or after loading the offline backup YAML. If an older deployment used `--use-providers` (`proxy: DIRECT` + `DOMAIN,<SUB_HOST>,DIRECT`), re-render without `--use-providers` and re-upload `<PROFILE_FILE>` to `gs://$BUCKET/`.

---

## Day-2 Routine Operations

### Check monthly traffic usage & CAKE/FQ qdisc health on a VM (read-only)
```bash
gcloud compute ssh <VM_NAME> --zone=<ZONE> --project=<PROJECT_ID> --tunnel-through-iap \
  --command='sudo /usr/local/sbin/xray-traffic-guard.py --check-only && sudo /usr/sbin/tc -s qdisc show dev ens4'
```

### Change monthly traffic cap (`LIMIT_GIB`) or rate limit (`RATE_LIMIT_MBPS`)
Edit `/etc/xray-traffic-guard/config.env` on the target VM and run `--status` (immediately syncs to GCS and re-enables proxies if usage is now below limit):
```bash
gcloud compute ssh <VM_NAME> --zone=<ZONE> --project=<PROJECT_ID> --tunnel-through-iap --command='
sudo sed -i "s/^LIMIT_GIB=.*/LIMIT_GIB=150/" /etc/xray-traffic-guard/config.env
sudo /usr/local/sbin/xray-traffic-guard.py --status
'
```

### Update credit expiration date (`CREDIT_EXPIRE_DATE`)
Update **both** `vpn-guard` and every VM's `/etc/xray-traffic-guard/config.env`:
```bash
gcloud run services update vpn-guard \
  --project=<PROJECT_ID> --region=<PRIMARY_REGION> \
  --update-env-vars="CREDIT_EXPIRE_DATE=YYYY-MM-DD" \
  --quiet
```

### Re-link billing after L2/L3 auto-unlink
First confirm fresh credits are active and update `CREDIT_EXPIRE_DATE` / budgets (otherwise the next tick unlinks again immediately):
```bash
gcloud billing projects link <PROJECT_ID> --billing-account=<BILLING_ACCOUNT_ID> --quiet
```
*(Note: after unlinking, Google Cloud may stop or irreversibly delete GCE/Cloud Run resources depending on how long billing remained disabled.)*

### Subscription URL / Credential Leak Response
> **Important**: Rotating `SUB_TOKEN` only stops new downloads — anyone who already fetched `providers.yaml` or the offline YAML holds your node UUID (and optional HY2 password).

1. **Rotate `SUB_TOKEN`** via a restricted temporary `--env-vars-file` on `vpn-sub` (delete the temp file immediately; never pass `SUB_TOKEN` on CLI flags).
2. **Revoke node credentials**: SSH into each VM via IAP, generate new UUID (`xray uuid`) and optional new HY2 password, update `/usr/local/etc/xray/config.json` (and `/etc/hysteria/config.yaml`), test, restart, re-render via `assets/render_clash.py`, upload to GCS, and verify old credentials fail.
