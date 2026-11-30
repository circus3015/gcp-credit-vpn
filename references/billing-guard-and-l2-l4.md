# L2 / L3 / L4 Anti-Overcharge Setup & Pricing Reference

This reference holds the exact `gcloud` commands and policy templates for the L2 (net-spend billing unlink), L3 (credit expiration auto-unlink), and L4 (配套资源卫生) layers referenced from `SKILL.md`. All commands pass `--project="$PROJ_ID"` explicitly without modifying global `gcloud` defaults.

---

## 1. Network Tier Pricing & Billing Currency Verification

Before creating the static IP and VM:
1. Check the official VPC Network Pricing page (`https://cloud.google.com/vpc/network-pricing`) to confirm:
   - **Standard Tier free egress allowance**: whether the **200 GiB/month** free internet egress is counted **per billing account (across all regions)** (current GCP rule) or per region. If other projects on the same billing account use Standard Tier egress, lower `LIMIT_GIB` accordingly.
   - **Standard Tier overage rate**: `~$0.085 / GiB` (first 10 TiB for both `us-west1` and `asia-east1`).
   - **Premium Tier to Mainland China**: `~$0.23 / GiB` (first 1 TiB; North America 1 GiB Always Free excludes China).
2. Read the billing account's currency (budget amounts **must** match the billing account currency, otherwise `gcloud billing budgets create` fails):
   ```bash
   CURRENCY=$(gcloud billing accounts describe "$BILLING_ACCOUNT_ID" --format="value(currencyCode)")
   CURRENCY=${CURRENCY:-USD}
   ```
   Convert the USD budget thresholds (e.g., `1` USD net guard and `8`/`36`/`55`/`90` USD gross budget) to integer amounts in `${CURRENCY}` (e.g., `1USD`, `8HKD`, `150JPY`).

---

## 2. Cloud Run Runtime & OIDC Invoker Service Accounts (Least Privilege)

Create two separate SAs with minimal scopes:
1. `vpn-sub-reader` (Cloud Run runtime SA): reads GCS bucket + has project-scoped `roles/billing.projectManager` (`resourcemanager.projects.deleteBillingAssignment`), which allows direct idempotent `PUT /v1/projects/{project}/billingInfo {"billingAccountName": ""}` to unlink billing on `$PROJ_ID` with **zero** billing-account-level permissions.
2. `vpn-guard-invoker` (OIDC caller SA): used exclusively by Pub/Sub push and Cloud Scheduler to call `/_internal/*`.

```bash
gcloud iam service-accounts create vpn-sub-reader --project="$PROJ_ID" \
  --display-name="VPN Subscription & Billing Guard" --quiet
gcloud iam service-accounts create vpn-guard-invoker --project="$PROJ_ID" \
  --display-name="VPN Guard OIDC Invoker" --quiet

# Read-only access to the subscription bucket
gcloud storage buckets add-iam-policy-binding "gs://$BUCKET" \
  --member="serviceAccount:vpn-sub-reader@${PROJ_ID}.iam.gserviceaccount.com" \
  --role="roles/storage.objectViewer" \
  --quiet

# Project-scoped ONLY: allows resourcemanager.projects.deleteBillingAssignment (direct PUT unlink)
# without granting billing-account-level permissions.
gcloud projects add-iam-policy-binding "$PROJ_ID" \
  --member="serviceAccount:vpn-sub-reader@${PROJ_ID}.iam.gserviceaccount.com" \
  --role="roles/billing.projectManager" \
  --condition=None \
  --quiet
```

### Cloud Build SA note (`--source` deployment on newer projects)
If `gcloud run deploy --source` fails with a Cloud Build / Artifact Registry permission error on a newly created project, grant `roles/run.builder` to the default Compute Engine SA:
```bash
PROJ_NUM=$(gcloud projects describe "$PROJ_ID" --format='value(projectNumber)')
gcloud projects add-iam-policy-binding "$PROJ_ID" \
  --member="serviceAccount:${PROJ_NUM}-compute@developer.gserviceaccount.com" \
  --role="roles/run.builder" \
  --condition=None \
  --quiet
```

---

## 3. Deploy Cloud Run Without Leaking `SUB_TOKEN` to Shell History

Generate the temporary env-vars YAML file via Python (works identically on macOS, Linux, and Windows PowerShell; restrict permissions with `0600` on POSIX or `icacls` on Windows) and delete it immediately after deployment:

```yaml
# Temporary env-vars.yaml written by Python (UTF-8, LF), passed via --env-vars-file
SUB_TOKEN: "<64-hex-token>"
GCS_BUCKET: "<BUCKET>"
PROFILE_FILE: "<PROFILE_FILE>"
DOWNLOAD_FILENAME: "<DOWNLOAD_FILENAME>"
LIMIT_GIB: "<LIMIT_GIB>"
GCP_PROJECT_ID: "<PROJ_ID>"
GUARD_INVOKER_SA: "vpn-guard-invoker@<PROJ_ID>.iam.gserviceaccount.com"
NET_BUDGET_NAME: "vpn-net-spend-guard"
GROSS_KILL_THRESHOLD: "1.0"
CREDIT_EXPIRE_DATE: "<YYYY-MM-DD-or-empty>"
EXPIRY_BUFFER_DAYS: "2"
```

```bash
# Gen1 supports --memory=128Mi; if switching to Gen2, set --memory=512Mi.
gcloud run deploy vpn-sub \
  --project="$PROJ_ID" \
  --region="$REGION" \
  --source="<path-to-assets/cloudrun-sub>" \
  --service-account="vpn-sub-reader@${PROJ_ID}.iam.gserviceaccount.com" \
  --env-vars-file="$ENV_FILE" \
  --execution-environment=gen1 \
  --allow-unauthenticated \
  --min-instances=0 \
  --max-instances=1 \
  --memory=128Mi \
  --cpu=1 \
  --quiet
# Immediately delete $ENV_FILE via Python Path.unlink()

SERVICE_URL=$(gcloud run services describe vpn-sub \
  --project="$PROJ_ID" --region="$REGION" --format='value(status.url)')

# Bind GUARD_AUDIENCE to the deployed Cloud Run URL so OIDC verification enforces exact aud match
gcloud run services update vpn-sub \
  --project="$PROJ_ID" --region="$REGION" \
  --update-env-vars="GUARD_AUDIENCE=${SERVICE_URL}" \
  --quiet
```

---

## 4. L2: Net-Spend Budget + Pub/Sub Push -> Auto-Unlink Billing

> **Why both budgets?**
> - **Net-spend budget (`include-all-credits`, `1` USD-eq. in `${CURRENCY}`)**: fires and unlinks billing when out-of-pocket net spend reaches the small threshold (e.g. credit expired, exhausted, SKU ineligible, or drained by another project), while avoiding false positives from a `$0.01` credit-posting lag or stale prior-month notifications.
> - **Gross-spend budget (`exclude-all-credits`, tier amount in `${CURRENCY}`)**: warns by email at `50%` / `80%` / `95%` / `100%` of the credit budget and also unlinks at `100%`.
> - **Remember**: GCP billing notifications have a **several-hour to 24-hour delay**, so L2 is a backstop paired with L1 (`tc` + 60s hard cap). Unlinking billing stops services and may irreversibly delete project resources.

```bash
PROJ_NUM=$(gcloud projects describe "$PROJ_ID" --format='value(projectNumber)')

# 1. Create Pub/Sub topic and allow Pub/Sub service agent to mint OIDC tokens for vpn-guard-invoker
gcloud pubsub topics create vpn-billing-alerts --project="$PROJ_ID" --quiet

gcloud iam service-accounts add-iam-policy-binding \
  "vpn-guard-invoker@${PROJ_ID}.iam.gserviceaccount.com" \
  --project="$PROJ_ID" \
  --member="serviceAccount:service-${PROJ_NUM}@gcp-sa-pubsub.iam.gserviceaccount.com" \
  --role="roles/iam.serviceAccountTokenCreator" \
  --condition=None \
  --quiet

# 2. Push subscription -> Cloud Run private OIDC-verified route (60s ack deadline covers cold start + tokeninfo + PUT)
gcloud pubsub subscriptions create vpn-billing-guard-sub \
  --project="$PROJ_ID" \
  --topic=vpn-billing-alerts \
  --ack-deadline=60 \
  --push-endpoint="${SERVICE_URL}/_internal/billing-guard" \
  --push-auth-service-account="vpn-guard-invoker@${PROJ_ID}.iam.gserviceaccount.com" \
  --push-auth-token-audience="${SERVICE_URL}" \
  --quiet

# 3. Net-spend budget (include-all-credits, e.g. NET_BUDGET="1USD") -> Pub/Sub
NET_BUDGET_ID=$(gcloud billing budgets create \
  --billing-account="$BILLING_ACCOUNT_ID" \
  --display-name="vpn-net-spend-guard" \
  --budget-amount="${NET_BUDGET}" \
  --credit-types-treatment=include-all-credits \
  --filter-projects="projects/${PROJ_ID}" \
  --threshold-rule=percent=1.00 \
  --notifications-rule-pubsub-topic="projects/${PROJ_ID}/topics/vpn-billing-alerts" \
  --format="value(name.basename())" \
  --quiet)

# 4. Gross-spend budget (exclude-all-credits, e.g. GROSS_BUDGET="36USD")
GROSS_BUDGET_ID=$(gcloud billing budgets create \
  --billing-account="$BILLING_ACCOUNT_ID" \
  --display-name="vpn-gross-budget-${GROSS_BUDGET}" \
  --budget-amount="${GROSS_BUDGET}" \
  --credit-types-treatment=exclude-all-credits \
  --filter-projects="projects/${PROJ_ID}" \
  --threshold-rule=percent=0.50 \
  --threshold-rule=percent=0.80 \
  --threshold-rule=percent=0.95 \
  --threshold-rule=percent=1.00 \
  --notifications-rule-pubsub-topic="projects/${PROJ_ID}/topics/vpn-billing-alerts" \
  --format="value(name.basename())" \
  --quiet)
```

*(Never write `"$36"` inside double quotes in bash — always use `36USD` or the billing account's currency code. Record `NET_BUDGET_ID` and `GROSS_BUDGET_ID` in `deploy-state.json` so teardown cleans them up.)*

### Positive L2 OIDC End-to-End Self-Test (Safe No-Op)
Verify the full Pub/Sub -> OIDC -> Cloud Run chain without triggering unlink (use `--flags-file` JSON via Python so quotes in `--message` are never stripped by Windows `cmd.exe`/PowerShell):
```json
// Temporary pubsub-test-flags.json
{
  "--message": "{\"budgetDisplayName\":\"vpn-net-spend-guard\",\"costAmount\":0.0,\"budgetAmount\":1.0}"
}
```
```bash
gcloud pubsub topics publish vpn-billing-alerts --project="$PROJ_ID" \
  --flags-file="$PUBSUB_FLAGS_FILE" --quiet
# Wait ~6s, then check Cloud Run stderr logs for "billing-guard noop"
gcloud logging read \
  'resource.type="cloud_run_revision" AND resource.labels.service_name="vpn-sub" AND textPayload:"billing-guard noop"' \
  --project="$PROJ_ID" --limit=3 --format="value(timestamp,textPayload)"
```

---

## 5. L3: Credit Expiration Daily Check (Cloud Scheduler)

Configure whenever the user has a known expiration date (mandatory for `$300` 90-day trial credits; recommended for fixed-term promotional credits). Validate `CREDIT_EXPIRE_DATE` as ISO `YYYY-MM-DD` before creating the job.

> **Free-tier check**: Cloud Scheduler gives **3 free jobs per billing account** (`$0.10/job/mo` beyond 3). Before creating, check whether other projects on this billing account already use Scheduler jobs.

```bash
# Run daily at 01:00 US Pacific Time; unlinks billing 2 days before CREDIT_EXPIRE_DATE
gcloud scheduler jobs create http vpn-credit-expiry-check \
  --project="$PROJ_ID" \
  --location="$REGION" \
  --schedule="0 1 * * *" \
  --time-zone="America/Los_Angeles" \
  --uri="${SERVICE_URL}/_internal/expiry-check" \
  --http-method=POST \
  --oidc-service-account-email="vpn-guard-invoker@${PROJ_ID}.iam.gserviceaccount.com" \
  --oidc-token-audience="${SERVICE_URL}" \
  --quiet

# Positive OIDC test (only when CREDIT_EXPIRE_DATE is >2 days away -> expect HTTP 200 noop)
gcloud scheduler jobs run vpn-credit-expiry-check \
  --project="$PROJ_ID" --location="$REGION" --quiet
```

To update the expiration date later (e.g., after claiming new credits):
```bash
gcloud run services update vpn-sub \
  --project="$PROJ_ID" --region="$REGION" \
  --update-env-vars="CREDIT_EXPIRE_DATE=YYYY-MM-DD" \
  --quiet
```

---

## 6. L4: Artifact Registry Cleanup & Cloud Logging Exclusions

### Artifact Registry cleanup policy (keep storage well below 0.5 GB free tier)
Cloud Run `--source` creates the `cloud-run-source-deploy` repository in `$REGION`. Write the JSON policy via Python to a temp file and attach it:

```json
[
  {
    "name": "delete-old-images",
    "action": { "type": "Delete" },
    "condition": { "tagState": "ANY", "olderThan": "1d" }
  },
  {
    "name": "keep-latest-one",
    "action": { "type": "Keep" },
    "mostRecentVersions": { "keepCount": 1 }
  }
]
```

```bash
gcloud artifacts repositories set-cleanup-policies cloud-run-source-deploy \
  --project="$PROJ_ID" \
  --location="$REGION" \
  --policy="$POLICY_FILE" \
  --no-dry-run \
  --quiet
# Delete $POLICY_FILE immediately
```

### Cloud Logging exclusion (prevents token URL logging & log overage)
Cloud Run platform `run.googleapis.com/requests` logs include full request URLs (which contain `SUB_TOKEN`) and can incur logging fees if scanned heavily. Exclude routine `vpn-sub` request logs on the `_Default` sink using `--flags-file` JSON (works identically on macOS, Linux, and Windows PowerShell with zero `%2F` or quote-escaping issues):

```json
{
  "--add-exclusion": {
    "name": "exclude-vpn-sub-requests",
    "description": "Drop Cloud Run subscription request logs containing token URLs and 404 scans",
    "filter": "resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"vpn-sub\" AND logName=\"projects/<PROJ_ID>/logs/run.googleapis.com%2Frequests\""
  }
}
```

```bash
gcloud logging sinks update _Default \
  --project="$PROJ_ID" \
  --flags-file="$SINK_FLAGS_FILE" \
  --quiet
# Delete $SINK_FLAGS_FILE immediately
```

*(Note: `--allow-unauthenticated` with `max-instances=1` caps concurrent instances, not total monthly request count; L4 log exclusion plus L2 net-spend auto-unlink serve as the backstop against scanning traffic.)*

---

## 7. Clash / Mihomo Split-Routing & DNS Design Notes

- **Dual-vendor encrypted CN DoH (`223.5.5.5` + `doh.pub`)**: `assets/clash-profile.template.yaml` pairs AliDNS IP DoH (`https://223.5.5.5/dns-query`, zero hostname bootstrap) with DNSPod's official domain (`https://doh.pub/dns-query`, bootstrapped via encrypted IP DoH `223.5.5.5` / `223.6.6.6` in `default-nameserver`, with `119.29.29.29` as fallback). This avoids single-vendor rate limits on shared-egress campus networks and keeps domestic `DIRECT` resolution working on corporate/campus Wi-Fi that blocks outbound UDP 53. Top-of-file `IP-CIDR` / `DOMAIN` DIRECT rules keep CN DoH direct even before `geoip.dat` loads.
- **Private & captive-portal domains via `system`**: `"geosite:private"` and OS captive-portal probes (`captive.apple.com`, `connectivitycheck.gstatic.com`, `detectportal.firefox.com`, `msftconnecttest.com`, `msftncsi.com`) use `system` DNS (and explicit `DIRECT` rules) so routers/NAS and hotel/campus login portals keep working without putting `system` into `default-nameserver` (which can loop on Linux `systemd-resolved` + TUN).
- **IPv4 requirement & `ipv6: false`**: Both top-level and `dns` set `ipv6: false` to avoid IPv6 blackhole timeouts on campus networks. The node itself uses a static IPv4 address, so an IPv4-reachable network (or NAT64/CLAT) is required.
- **Geodata mirror**: `geox-url` points to `testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/...` for Mainland China updates. Clients like Clash Verge Rev ship with bundled `geosite.dat`/`geoip.dat`; bare Mihomo or clients without bundled data fetch them directly on first boot.
- **Why `GEOIP,CN,DIRECT` before `MATCH,Proxy` (and privacy tradeoff)**: Known CN sites, CN CDNs, Apple/Microsoft/Game updates, domestic video/cloud drives, and common P2P downloaders hit `DIRECT` first; unknown domains query CN DoH and Proxy DoH concurrently so unknown domestic IPs still hit `GEOIP,CN,DIRECT` without burning GCP egress, while unknown overseas sites work via `MATCH,Proxy`. (Tradeoff: unknown non-listed overseas domains are still queried against CN DoH during classification; known overseas domains in `geosite:geolocation-!cn` go exclusively to Proxy DoH.)
- **Why QUIC (UDP 443) is rejected only for proxied traffic**: VLESS+Reality runs over TCP 443. Tunneling HTTP/3 QUIC over a TCP tunnel causes head-of-line blocking and wastes `e2-micro` CPU/egress. Rejecting UDP 443 *after* all `DIRECT` rules forces proxied browsers to cleanly fall back to HTTP/2 over TCP while leaving domestic QUIC untouched (note: UDP-only apps without TCP fallback on port 443 will be blocked if proxied).
