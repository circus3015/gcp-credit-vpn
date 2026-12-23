# L2 / L3 / L4 Anti-Overcharge Setup, Split-Privilege Cloud Run & Pricing Reference

This reference holds the exact `gcloud` commands, IAM bindings, cost-admission rules, and policy templates referenced from `SKILL.md`. All commands pass `--project="$PROJ_ID"` explicitly without modifying global `gcloud` defaults.

---

## 1. Cost Admission, Pricing & Billing Currency Verification

Before provisioning any VM or static IP:
1. Verify current rates on `https://cloud.google.com/vpc/network-pricing` and `https://cloud.google.com/products/compute/pricing/general-purpose`:
   - **Standard Tier free egress**: **200 GiB/month** shared **per billing account across all regions** (`~$0.085/GiB` overage up to 10 TiB in `asia-east2`, `asia-northeast1`, `asia-east1`, `asia-southeast1`, and `us-west1`).
   - **Premium Tier egress (optional on `$100/mo`+ or high-balance trials)**: **no** 200 GiB free allowance; verify destination-specific rates (e.g., `$0.23/GiB` to mainland China excl. Hong Kong for 0–1,024 GiB). Keep `us-west1` backup on `STANDARD` Always Free when using Premium on Asia node(s).
   - **Always Free `e2-micro` + 30 GB `pd-standard`**: **1 instance-month total across eligible US regions** (`us-west1`, `us-central1`, `us-east1`), shared per billing account.
   - **In-use External IPv4**: `$0.005/hour` (~`$3.72` per 31-day month). **Unattached static IPv4**: `$0.01/hour` — always delete unattached reservations promptly.
   - **31-day baseline fixed estimate (VM + IPv4, before disk/egress/ancillary SKUs)**:
     - Single `us-west1` (Always Free available): `~$3.72` (if Always Free is already taken: `~$9.95` -> **do not deploy on `$10/mo`**).
     - Dual-region Standard (Asia primary + `us-west1` Always Free backup): `asia-east1` TW `~$14.66`, `asia-northeast1` JP `~$15.43`, `asia-east2` HK `~$16.16` (add `~$0.40–$0.80` for non-free disk, and `~$6.23` if `us-west1` Always Free is already consumed by another project).
2. Read the billing account's currency (budget amounts **must** match the billing account currency):
   ```bash
   CURRENCY=$(gcloud billing accounts describe "$BILLING_ACCOUNT_ID" --format="value(currencyCode)")
   CURRENCY=${CURRENCY:-USD}
   ```
3. Check sibling projects and worst-case overshoot:
   - Under a 60-second L1 sampling window, `50 / 150 / 200 Mbps` `tc` limits can overshoot by up to `~0.35 / 1.05 / 1.40 GiB` per VM before cutoff.
   - For dual-region VMs, pre-split `LIMIT_GIB` so `fixed_cost + worst_case_egress(primary + backup + overshoot) + ancillary_buffer <= GROSS_BUDGET`. When sibling projects exist and free allowance cannot be guaranteed, assume **0 free VM** and **0 free egress** (e.g., on `$40/mo`, tighten to `80 GiB` primary + `20 GiB` backup ≈ `$34.50 < $36`, or downgrade to single VM).

---

## 2. Split-Privilege Service Accounts (Strict Separation)

Never combine public subscription serving with billing-unlink permissions in the same service or service account:
1. `vpn-sub-reader` (runtime SA for public `vpn-sub`): **ONLY** `roles/storage.objectViewer` on `gs://$BUCKET`. Zero billing permissions, zero Compute permissions.
2. `vpn-guard-sa` (runtime SA for private `vpn-guard`): **ONLY** project-scoped `roles/billing.projectManager` (`resourcemanager.projects.deleteBillingAssignment`). Zero GCS permissions, zero `SUB_TOKEN`.
3. `vpn-guard-invoker` (OIDC caller SA): used exclusively by Pub/Sub push and Cloud Scheduler to invoke private `vpn-guard` (`roles/run.invoker` on `vpn-guard` only).

```bash
gcloud iam service-accounts create vpn-sub-reader --project="$PROJ_ID" \
  --display-name="VPN Subscription Read-Only" --quiet
gcloud iam service-accounts create vpn-guard-sa --project="$PROJ_ID" \
  --display-name="VPN Private Billing Guard Runtime" --quiet
gcloud iam service-accounts create vpn-guard-invoker --project="$PROJ_ID" \
  --display-name="VPN Guard OIDC Invoker" --quiet

# 1. Read-only bucket access for public vpn-sub
gcloud storage buckets add-iam-policy-binding "gs://$BUCKET" \
  --member="serviceAccount:vpn-sub-reader@${PROJ_ID}.iam.gserviceaccount.com" \
  --role="roles/storage.objectViewer" \
  --quiet

# 2. Project-scoped billing unlink ONLY for private vpn-guard
gcloud projects add-iam-policy-binding "$PROJ_ID" \
  --member="serviceAccount:vpn-guard-sa@${PROJ_ID}.iam.gserviceaccount.com" \
  --role="roles/billing.projectManager" \
  --condition=None \
  --quiet
```

### Cloud Build SA & Default Compute SA Hardening
If `gcloud run deploy --source` fails with a Cloud Build / Artifact Registry permission error on a newly created project, grant `roles/run.builder` to the default Compute Engine SA:
```bash
PROJ_NUM=$(gcloud projects describe "$PROJ_ID" --format='value(projectNumber)')
gcloud projects add-iam-policy-binding "$PROJ_ID" \
  --member="serviceAccount:${PROJ_NUM}-compute@developer.gserviceaccount.com" \
  --role="roles/run.builder" \
  --condition=None \
  --quiet
```
Because new GCP projects automatically assign broad `roles/editor` to `${PROJ_NUM}-compute@developer.gserviceaccount.com`, remove that legacy `roles/editor` binding after both Cloud Run services are deployed (our VMs attach `vpn-node-writer`, never the default Compute SA; `roles/run.builder` alone is sufficient for future source rebuilds):
```bash
gcloud projects remove-iam-policy-binding "$PROJ_ID" \
  --member="serviceAccount:${PROJ_NUM}-compute@developer.gserviceaccount.com" \
  --role="roles/editor" \
  --quiet || true
```

---

## 3. Deploy Public Read-Only `vpn-sub` (No Shell-History Token Leaks)

Write the temporary `0600` YAML file via Python (UTF-8, LF), pass via `--env-vars-file`, and delete immediately after deploy:

```yaml
# Temporary sub-env.yaml written by Python
SUB_TOKEN: "<64-hex-token>"
GCS_BUCKET: "<BUCKET>"
PROFILE_FILE: "<PROFILE_FILE>"
PROVIDERS_FILE: "providers.yaml"
DOWNLOAD_FILENAME: "<PROFILE_FILE>"
LIMIT_GIB: "<TOTAL_LIMIT_GIB>"
STATE_OBJECTS: "<state-primary.json,state-backup.json OR state.json>"
CACHE_TTL_SEC: "60"
```

```bash
# Gen1 supports --memory=128Mi; if switching to Gen2, set --memory=512Mi.
gcloud run deploy vpn-sub \
  --project="$PROJ_ID" \
  --region="$PRIMARY_REGION" \
  --source="<path-to-assets/cloudrun-sub>" \
  --service-account="vpn-sub-reader@${PROJ_ID}.iam.gserviceaccount.com" \
  --env-vars-file="$SUB_ENV_FILE" \
  --execution-environment=gen1 \
  --allow-unauthenticated \
  --min-instances=0 \
  --max-instances=1 \
  --memory=128Mi \
  --cpu=1 \
  --quiet
# Immediately delete $SUB_ENV_FILE via Python Path.unlink()
# When updating env vars containing commas (e.g., STATE_OBJECTS), use --env-vars-file or a custom delimiter (^|^).

SUB_URL=$(gcloud run services describe vpn-sub \
  --project="$PROJ_ID" --region="$PRIMARY_REGION" --format='value(status.url)')
```

---

## 4. L2 Budgets + Private `vpn-guard` (`--no-allow-unauthenticated`)

Create the Pub/Sub topic and both budgets **first** so their exact `NET_BUDGET_ID` and `GROSS_BUDGET_ID` are passed into `vpn-guard` (avoiding fragile display-name matching):

```bash
PROJ_NUM=$(gcloud projects describe "$PROJ_ID" --format='value(projectNumber)')

# 1. Create Pub/Sub topic and grant token-creator permission to Pub/Sub service agent
gcloud pubsub topics create vpn-billing-alerts --project="$PROJ_ID" --quiet

gcloud iam service-accounts add-iam-policy-binding \
  "vpn-guard-invoker@${PROJ_ID}.iam.gserviceaccount.com" \
  --project="$PROJ_ID" \
  --member="serviceAccount:service-${PROJ_NUM}@gcp-sa-pubsub.iam.gserviceaccount.com" \
  --role="roles/iam.serviceAccountTokenCreator" \
  --condition=None \
  --quiet

# 2. Net-spend budget (include-all-credits, e.g. NET_BUDGET="1USD") -> Pub/Sub
# Always pass --billing-project="$PROJ_ID" so gcloud never prompts to enable billingbudgets on an unrelated default project.
NET_BUDGET_ID=$(gcloud billing budgets create \
  --billing-account="$BILLING_ACCOUNT_ID" \
  --billing-project="$PROJ_ID" \
  --display-name="vpn-net-spend-guard" \
  --budget-amount="${NET_BUDGET}" \
  --credit-types-treatment=include-all-credits \
  --filter-projects="projects/${PROJ_ID}" \
  --threshold-rule=percent=1.00 \
  --notifications-rule-pubsub-topic="projects/${PROJ_ID}/topics/vpn-billing-alerts" \
  --format="value(name.basename())" \
  --quiet)

# 3. Gross-spend budget (exclude-all-credits, e.g. GROSS_BUDGET="36USD")
GROSS_BUDGET_ID=$(gcloud billing budgets create \
  --billing-account="$BILLING_ACCOUNT_ID" \
  --billing-project="$PROJ_ID" \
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

*(Record `NET_BUDGET_ID` and `GROSS_BUDGET_ID` in `deploy-state.json` immediately so teardown always removes them.)*

Write `guard-env.yaml` via Python (deleted immediately after deploy):
```yaml
GCP_PROJECT_ID: "<PROJ_ID>"
GUARD_INVOKER_SA: "vpn-guard-invoker@<PROJ_ID>.iam.gserviceaccount.com"
EXPECTED_BILLING_ACCOUNT_ID: "<BILLING_ACCOUNT_ID>"
NET_BUDGET_ID: "<NET_BUDGET_ID>"
GROSS_BUDGET_ID: "<GROSS_BUDGET_ID>"
GROSS_KILL_THRESHOLD: "1.0"
REQUIRE_COST_INTERVAL: "true"
CREDIT_EXPIRE_DATE: "<YYYY-MM-DD-or-empty>"
EXPIRY_BUFFER_DAYS: "2"
```

Deploy **private** `vpn-guard` (`--no-allow-unauthenticated`), bind `roles/run.invoker` exclusively to `vpn-guard-invoker`, set `GUARD_AUDIENCE`, and create the Pub/Sub OIDC push subscription:
```bash
gcloud run deploy vpn-guard \
  --project="$PROJ_ID" \
  --region="$PRIMARY_REGION" \
  --source="<path-to-assets/cloudrun-guard>" \
  --service-account="vpn-guard-sa@${PROJ_ID}.iam.gserviceaccount.com" \
  --env-vars-file="$GUARD_ENV_FILE" \
  --execution-environment=gen1 \
  --no-allow-unauthenticated \
  --min-instances=0 \
  --max-instances=1 \
  --memory=128Mi \
  --cpu=1 \
  --quiet
# Immediately delete $GUARD_ENV_FILE

GUARD_URL=$(gcloud run services describe vpn-guard \
  --project="$PROJ_ID" --region="$PRIMARY_REGION" --format='value(status.url)')

gcloud run services update vpn-guard \
  --project="$PROJ_ID" --region="$PRIMARY_REGION" \
  --update-env-vars="GUARD_AUDIENCE=${GUARD_URL}" \
  --quiet

gcloud run services add-iam-policy-binding vpn-guard \
  --project="$PROJ_ID" --region="$PRIMARY_REGION" \
  --member="serviceAccount:vpn-guard-invoker@${PROJ_ID}.iam.gserviceaccount.com" \
  --role="roles/run.invoker" \
  --quiet

gcloud pubsub subscriptions create vpn-billing-guard-sub \
  --project="$PROJ_ID" \
  --topic=vpn-billing-alerts \
  --ack-deadline=60 \
  --push-endpoint="${GUARD_URL}/_internal/billing-guard" \
  --push-auth-service-account="vpn-guard-invoker@${PROJ_ID}.iam.gserviceaccount.com" \
  --push-auth-token-audience="${GUARD_URL}" \
  --quiet
```

### Positive L2 OIDC End-to-End Self-Test (Safe No-Op)
Publish one harmless `costAmount: 0.0` message carrying `billingAccountId`, `budgetId`, and current `costIntervalStart` via `--flags-file` JSON:
```json
{
  "--attribute": "billingAccountId=<BILLING_ACCOUNT_ID>,budgetId=<NET_BUDGET_ID>",
  "--message": "{\"budgetDisplayName\":\"vpn-net-spend-guard\",\"costAmount\":0.0,\"budgetAmount\":1.0,\"costIntervalStart\":\"<YYYY-MM-01T08:00:00Z>\"}"
}
```
```bash
gcloud pubsub topics publish vpn-billing-alerts --project="$PROJ_ID" \
  --flags-file="$PUBSUB_FLAGS_FILE" --quiet
# Wait ~6s, then verify "billing-guard noop" in vpn-guard logs:
gcloud logging read \
  'resource.type="cloud_run_revision" AND resource.labels.service_name="vpn-guard" AND textPayload:"billing-guard noop"' \
  --project="$PROJ_ID" --limit=3 --format="value(timestamp,textPayload)"
```

---

## 5. L3: Credit Expiration Daily Check (Cloud Scheduler)

Configure whenever the user has a known expiration date (mandatory for `$300` 90-day trial credits; recommended for fixed-term promotional credits). Cloud Scheduler provides **3 free jobs per billing account** (`$0.10/job/mo` beyond 3); check sibling usage first.

```bash
gcloud scheduler jobs create http vpn-credit-expiry-check \
  --project="$PROJ_ID" \
  --location="$PRIMARY_REGION" \
  --schedule="0 1 * * *" \
  --time-zone="America/Los_Angeles" \
  --uri="${GUARD_URL}/_internal/expiry-check" \
  --http-method=POST \
  --oidc-service-account-email="vpn-guard-invoker@${PROJ_ID}.iam.gserviceaccount.com" \
  --oidc-token-audience="${GUARD_URL}" \
  --quiet

# Positive OIDC test (only when CREDIT_EXPIRE_DATE is >2 days away -> expect HTTP 200 noop)
gcloud scheduler jobs run vpn-credit-expiry-check \
  --project="$PROJ_ID" --location="$PRIMARY_REGION" --quiet
```

When extending `CREDIT_EXPIRE_DATE`, update **both** `vpn-guard` and `/etc/xray-traffic-guard/config.env` on every VM so the local L1 expiry gate stays in sync.

---

## 6. L4: Artifact Registry Cleanup & Cloud Logging Exclusions

### Artifact Registry cleanup policy (keep storage well below 0.5 GB free tier)
Write the JSON policy via Python to a temp file and attach it to `cloud-run-source-deploy`:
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
  --location="$PRIMARY_REGION" \
  --policy="$POLICY_FILE" \
  --no-dry-run \
  --quiet
# Delete $POLICY_FILE immediately
```

### Cloud Logging exclusion (prevents token URL logging & log overage)
Exclude routine `vpn-sub` request logs (which contain `SUB_TOKEN`) on `_Default` via `--flags-file` JSON while keeping `vpn-guard` audit logs intact:
```json
{
  "--add-exclusion": {
    "name": "exclude-vpn-sub-requests",
    "description": "Drop public Cloud Run subscription request logs containing token URLs and 404 scans",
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

---

## 7. Clash / Mihomo Group, Subscription & DNS Design Notes

- **Why the primary subscription URL is self-contained by default (avoiding cross-network `proxy-providers` deadlocks)**: Cloud Run (`*.a.run.app`) is frequently TLS-reset (`tls handshake eof`) on residential ISPs even when directly reachable on other networks. Splitting nodes into `proxy-providers` (`proxy: DIRECT`) and adding `- DOMAIN,<SUB_HOST>,DIRECT` causes a fresh device on a restricted network to fail fetching `providers/gcp-nodes.yaml` (leaving `Proxy` empty with zero nodes) and also blocks proxy-assisted subscription updates—even when bootstrapping through the offline YAML. Embedding `proxies:` directly inside `${PROFILE_FILE}` (served by `vpn-sub` with `Profile-Update-Interval: 1` and `ETag/304`) and omitting `DOMAIN,<SUB_HOST>,DIRECT` makes every subscription import work out of the box across devices and networks, while allowing Clash Verge Rev / Mihomo clients to update via proxy fallback whenever direct access to `*.a.run.app` is blocked. (`providers.yaml` and `--use-providers` remain available for opt-in use.)
- **Flat `Proxy` (`select`) group with visible `auto` (`url-test`)**: `assets/render_clash.py` exposes `Proxy` (`type: select`) and keeps its backing `auto` (`type: url-test`, `interval: 60`, `timeout: 3500`, `tolerance: 60`, `lazy: true`, `expected-status: 204`, `max-failed-times: 2`, testing `https://www.gstatic.com/generate_204`) **visible** (omitting `hidden: true`). A `3500ms` timeout and `60ms` tolerance absorb transient cross-border jitter and TCP retransmits without premature `timeout` flips or route flapping, while still failing over cleanly to the cross-Pacific backup when the primary suffers sustained loss. Keeping `auto` visible lets users see which node `url-test` selected and click the unpin button directly in Clash Verge Rev / Mihomo UIs if they accidentally pin a node inside `auto` from a home-screen dropdown. `Proxy`'s first entry is `"auto"`, letting users click any individual node (including optional opt-in Hysteria 2) in the same list at any time. In default self-contained mode it appends `REJECT` at the end without `DIRECT` so overseas traffic never silently leaks unencrypted; in opt-in `--use-providers` mode `Proxy` pairs `proxies: ["auto"]` with `use: [gcp-nodes]`. If explicit `Auto-Failover` (`type: fallback`) + `Manual-Select` groups are desired, `--enable-failover` (or `"enable_failover": true`) remains supported.
- **Dual-vendor encrypted CN DoH (`223.5.5.5` + `doh.pub`)**: Keeps domestic `DIRECT` resolution working on corporate/campus Wi-Fi blocking UDP 53 while resolving `geosite:private` and OS captive-portal probes via `system` DNS.
- **Proxied QUIC (UDP 443) reject**: Applied *after* all `DIRECT` rules (and bypassed for VM IPs at the top of `rules`), preventing QUIC-over-TCP head-of-line blocking on VLESS nodes while leaving domestic QUIC and optional single-port Hysteria 2 untouched.
