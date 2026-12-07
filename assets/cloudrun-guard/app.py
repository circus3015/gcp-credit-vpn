#!/usr/bin/env python3
"""Private OIDC-only Cloud Run L2/L3 billing guard.

Deployed with `--no-allow-unauthenticated` and a dedicated runtime service
account holding ONLY project-scoped `roles/billing.projectManager`
(`resourcemanager.projects.deleteBillingAssignment`). Holds zero subscription
tokens and zero GCS/Compute permissions.

Internal routes (Cloud Run IAM + Google OIDC Bearer token verified):
  POST /_internal/billing-guard  (L2: Pub/Sub budget push -> unlink billing)
  POST /_internal/expiry-check   (L3: Cloud Scheduler daily -> unlink before expiry)

Uses Python 3 stdlib only.
"""
import base64
import datetime
import hmac
import http.server
import json
import os
import signal
import socketserver
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from zoneinfo import ZoneInfo

PORT = int(os.environ.get("PORT", "8080"))
GCP_PROJECT_ID = os.environ.get("GCP_PROJECT_ID", "").strip()

# OIDC verification (fail-closed when unset)
GUARD_INVOKER_SA = os.environ.get("GUARD_INVOKER_SA", "").strip()
GUARD_AUDIENCE = os.environ.get("GUARD_AUDIENCE", "").strip().rstrip("/")

# Exact budget identification (preferred over display name matching)
EXPECTED_BILLING_ACCOUNT_ID = os.environ.get("EXPECTED_BILLING_ACCOUNT_ID", "").strip()
NET_BUDGET_ID = os.environ.get("NET_BUDGET_ID", "").strip()
GROSS_BUDGET_ID = os.environ.get("GROSS_BUDGET_ID", "").strip()
NET_BUDGET_NAME = os.environ.get("NET_BUDGET_NAME", "vpn-net-spend-guard").strip()
GROSS_KILL_THRESHOLD = float(os.environ.get("GROSS_KILL_THRESHOLD", "1.0"))
REQUIRE_COST_INTERVAL = os.environ.get("REQUIRE_COST_INTERVAL", "true").strip().lower() != "false"

# L3 credit expiration guard (YYYY-MM-DD in America/Los_Angeles)
CREDIT_EXPIRE_DATE = os.environ.get("CREDIT_EXPIRE_DATE", "").strip()
EXPIRY_BUFFER_DAYS = int(os.environ.get("EXPIRY_BUFFER_DAYS", "2"))

BILLING_TZ = ZoneInfo("America/Los_Angeles")
MAX_BODY_BYTES = 65536
METADATA_BASE = "http://metadata.google.internal/computeMetadata/v1"
TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"


def log_err(msg: str) -> None:
    print(f"[vpn-guard] {msg}", file=sys.stderr, flush=True)


def get_metadata(path: str) -> str:
    req = urllib.request.Request(
        f"{METADATA_BASE}/{path.lstrip('/')}",
        headers={"Metadata-Flavor": "Google"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.read().decode("utf-8").strip()


def get_metadata_token() -> str:
    return json.loads(get_metadata("instance/service-accounts/default/token"))["access_token"]


def resolve_project_id() -> str:
    if GCP_PROJECT_ID:
        return GCP_PROJECT_ID
    return get_metadata("project/project-id")


def verify_google_oidc(auth_header: str) -> tuple[bool, str]:
    """Verify Google-signed OIDC Bearer token using Google's tokeninfo endpoint.

    Fails closed if GUARD_INVOKER_SA or GUARD_AUDIENCE is not configured.
    """
    if not GUARD_INVOKER_SA or not GUARD_AUDIENCE:
        return False, "guard OIDC env not configured"
    if not auth_header or not auth_header.startswith("Bearer "):
        return False, "missing bearer token"
    id_token = auth_header[len("Bearer "):].strip()
    if not id_token:
        return False, "empty bearer token"

    qs = urllib.parse.urlencode({"id_token": id_token})
    req = urllib.request.Request(f"{TOKENINFO_URL}?{qs}", method="GET")
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            claims = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        return False, f"tokeninfo validation failed: {type(exc).__name__}"

    iss = str(claims.get("iss", ""))
    if iss not in ("https://accounts.google.com", "accounts.google.com"):
        return False, "invalid issuer"

    aud = str(claims.get("aud", "")).rstrip("/")
    if not hmac.compare_digest(aud, GUARD_AUDIENCE.rstrip("/")):
        return False, "audience mismatch"

    email = str(claims.get("email", ""))
    email_verified = str(claims.get("email_verified", "")).lower() == "true"
    if not email_verified or not hmac.compare_digest(email, GUARD_INVOKER_SA):
        return False, "invoker service account mismatch"

    try:
        if int(claims.get("exp", "0")) <= int(time.time()):
            return False, "token expired"
    except (TypeError, ValueError):
        return False, "invalid exp claim"

    return True, "ok"


def disable_project_billing(project_id: str, reason: str) -> dict:
    """Idempotently unlink billing on project_id via Cloud Billing API."""
    token = get_metadata_token()
    url = f"https://cloudbilling.googleapis.com/v1/projects/{project_id}/billingInfo"
    body = json.dumps({"billingAccountName": ""}).encode("utf-8")
    put_req = urllib.request.Request(
        url,
        data=body,
        method="PUT",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(put_req, timeout=10) as resp:
        result = json.loads(resp.read().decode("utf-8"))

    log_err(
        f"UNLINKED BILLING for {project_id}: reason={reason}, "
        f"billingEnabled={result.get('billingEnabled')}"
    )
    return {
        "action": "unlinked",
        "project": project_id,
        "reason": reason,
        "billingEnabled": bool(result.get("billingEnabled", False)),
    }


def parse_pubsub_budget_envelope(raw_body: bytes) -> tuple[dict, dict]:
    """Parse Pub/Sub push envelope into (payload_dict, attributes_dict)."""
    envelope = json.loads(raw_body.decode("utf-8"))
    if isinstance(envelope, dict) and "message" in envelope and isinstance(envelope["message"], dict):
        msg = envelope["message"]
        attrs = msg.get("attributes") or {}
        if not isinstance(attrs, dict):
            attrs = {}
        data_b64 = msg.get("data", "")
        if not data_b64:
            raise ValueError("empty Pub/Sub message.data")
        decoded = base64.b64decode(data_b64).decode("utf-8")
        return json.loads(decoded), {str(k): str(v) for k, v in attrs.items()}
    if isinstance(envelope, dict) and "costAmount" in envelope:
        return envelope, {}
    raise ValueError("unrecognized budget notification payload")


def _parse_interval_month(cost_interval_start: str):
    raw = str(cost_interval_start or "").strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(BILLING_TZ).strftime("%Y-%m")


def evaluate_budget_action(
    payload: dict,
    attributes: dict = None,
    now: datetime.datetime = None,
) -> tuple[bool, str]:
    """Decide whether a budget notification requires unlinking billing.

    Verifies billingAccountId, budgetId, and billing cycle when configured, and
    ignores stale prior-month alerts so month-rollover replays cannot trigger
    unexpected unlinks.
    """
    attrs = attributes or {}
    billing_acct = str(attrs.get("billingAccountId", "")).strip()
    budget_id = str(attrs.get("budgetId", "")).strip()

    if EXPECTED_BILLING_ACCOUNT_ID and billing_acct:
        if not hmac.compare_digest(billing_acct, EXPECTED_BILLING_ACCOUNT_ID):
            return False, f"billing_account_mismatch ({billing_acct})"
    elif EXPECTED_BILLING_ACCOUNT_ID and not billing_acct:
        return False, "missing_billing_account_id_attribute"

    display_name = str(payload.get("budgetDisplayName", ""))
    cost_amount = float(payload.get("costAmount", 0.0))
    budget_amount = float(payload.get("budgetAmount", 0.0))
    threshold_raw = payload.get("alertThresholdExceeded")
    threshold = float(threshold_raw) if threshold_raw is not None else 0.0

    dt = now if now is not None else datetime.datetime.now(BILLING_TZ)
    now_month = dt.strftime("%Y-%m")
    interval_month = _parse_interval_month(payload.get("costIntervalStart", ""))
    if interval_month is None:
        if REQUIRE_COST_INTERVAL:
            return False, f"missing_cost_interval_start ({display_name or budget_id})"
    elif interval_month < now_month:
        return False, f"stale_billing_interval ({display_name or budget_id}: {interval_month} < {now_month})"

    if NET_BUDGET_ID or GROSS_BUDGET_ID:
        if not budget_id:
            return False, "missing_budget_id_attribute"
        if NET_BUDGET_ID and hmac.compare_digest(budget_id, NET_BUDGET_ID):
            budget_kind = "net"
        elif GROSS_BUDGET_ID and hmac.compare_digest(budget_id, GROSS_BUDGET_ID):
            budget_kind = "gross"
        else:
            return False, f"unrecognized_budget_id ({budget_id})"
    else:
        if NET_BUDGET_NAME and hmac.compare_digest(display_name, NET_BUDGET_NAME):
            budget_kind = "net"
        else:
            budget_kind = "gross"

    label = budget_id or display_name
    if budget_kind == "net":
        if budget_amount > 0.0:
            if cost_amount >= budget_amount or threshold >= 1.0:
                return True, f"net_spend_reached ({label}: cost={cost_amount}/{budget_amount})"
            return False, f"net_spend_below_budget ({label}: cost={cost_amount}/{budget_amount})"
        if cost_amount > 0.0:
            return True, f"net_spend_positive ({label}: cost={cost_amount})"
        return False, f"net_spend_zero ({label}: cost={cost_amount})"

    ratio = (cost_amount / budget_amount) if budget_amount > 0.0 else 0.0
    if threshold >= GROSS_KILL_THRESHOLD or ratio >= GROSS_KILL_THRESHOLD:
        return (
            True,
            f"gross_budget_exceeded ({label}: cost={cost_amount}/{budget_amount}, threshold={threshold})",
        )
    return False, f"gross_budget_below_kill ({label}: cost={cost_amount}/{budget_amount})"


def evaluate_expiry_action(today: datetime.date = None) -> tuple[bool, dict]:
    """Decide whether credit expiration is within EXPIRY_BUFFER_DAYS."""
    if not CREDIT_EXPIRE_DATE:
        return False, {"action": "noop", "reason": "no_expire_date_configured"}

    expire_date = datetime.date.fromisoformat(CREDIT_EXPIRE_DATE)
    cur_date = today if today is not None else datetime.datetime.now(BILLING_TZ).date()
    cutoff_date = expire_date - datetime.timedelta(days=EXPIRY_BUFFER_DAYS)
    days_remaining = (expire_date - cur_date).days

    if cur_date >= cutoff_date:
        return True, {
            "expire_date": CREDIT_EXPIRE_DATE,
            "days_remaining": days_remaining,
            "buffer_days": EXPIRY_BUFFER_DAYS,
            "reason": f"credit_expiring_in_{days_remaining}_days",
        }
    return False, {
        "action": "noop",
        "expire_date": CREDIT_EXPIRE_DATE,
        "days_remaining": days_remaining,
        "buffer_days": EXPIRY_BUFFER_DAYS,
    }


class GuardHandler(http.server.BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _send_empty(self, code: int) -> None:
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _require_oidc(self) -> bool:
        ok, reason = verify_google_oidc(self.headers.get("Authorization", ""))
        if not ok:
            log_err(f"rejected internal call to {self.path}: {reason}")
            self._send_json(403, {"error": "forbidden", "reason": reason})
            return False
        return True

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0 or length > MAX_BODY_BYTES:
            raise ValueError(f"invalid Content-Length: {length}")
        return self.rfile.read(length) if length > 0 else b""

    def do_GET(self):
        self._send_empty(404)

    def do_HEAD(self):
        self._send_empty(404)

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        if path not in ("/_internal/billing-guard", "/_internal/expiry-check"):
            self._send_empty(404)
            return

        if not self._require_oidc():
            return

        if path == "/_internal/billing-guard":
            try:
                raw_body = self._read_body()
                payload, attrs = parse_pubsub_budget_envelope(raw_body)
                should_unlink, reason = evaluate_budget_action(payload, attributes=attrs)
            except Exception as exc:
                log_err(f"billing-guard bad payload: {exc}")
                self._send_json(400, {"error": "bad_request", "detail": str(exc)})
                return

            if not should_unlink:
                log_err(f"billing-guard noop: {reason}")
                self._send_json(200, {"action": "noop", "reason": reason})
                return

            try:
                proj = resolve_project_id()
                result = disable_project_billing(proj, reason=reason)
                self._send_json(200, result)
            except Exception as exc:
                log_err(f"billing-guard unlink failed: {exc}")
                self._send_json(500, {"error": "unlink_failed", "detail": type(exc).__name__})
            return

        if path == "/_internal/expiry-check":
            try:
                should_unlink, details = evaluate_expiry_action()
            except Exception as exc:
                log_err(f"expiry-check config error: {exc}")
                self._send_json(500, {"error": "config_error", "detail": str(exc)})
                return

            if not should_unlink:
                self._send_json(200, details)
                return

            try:
                proj = resolve_project_id()
                result = disable_project_billing(proj, reason=details["reason"])
                result.update(
                    {
                        "expire_date": details["expire_date"],
                        "days_remaining": details["days_remaining"],
                    }
                )
                self._send_json(200, result)
            except Exception as exc:
                log_err(f"expiry-check unlink failed: {exc}")
                self._send_json(500, {"error": "unlink_failed", "detail": type(exc).__name__})
            return

    def log_message(self, format, *args):
        return


class ReusableTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    if CREDIT_EXPIRE_DATE:
        datetime.date.fromisoformat(CREDIT_EXPIRE_DATE)
    httpd = ReusableTCPServer(("0.0.0.0", PORT), GuardHandler)

    def _handle_signal(signum, _frame):
        log_err(f"received signal {signum}, shutting down gracefully")
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
