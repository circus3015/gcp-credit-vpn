#!/usr/bin/env python3
"""Minimal zero-dependency Cloud Run subscription server + L2/L3 billing guard.

Public route (token-gated):
  GET/HEAD /<SUB_TOKEN>/<PROFILE_FILE>
    Serves the Clash/Mihomo YAML from a private GCS bucket with a live
    `Subscription-Userinfo` header when `state.json` is readable. Never
    fabricates `download=0` if `state.json` is unavailable.

Internal routes (Google OIDC Bearer token verified):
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
SUB_TOKEN = os.environ.get("SUB_TOKEN", "").strip()
GCS_BUCKET = os.environ.get("GCS_BUCKET", "").strip()
PROFILE_FILE = os.environ.get("PROFILE_FILE", "gcp-vpn.yaml").lstrip("/")
DOWNLOAD_FILENAME = os.environ.get("DOWNLOAD_FILENAME", PROFILE_FILE)
ENV_LIMIT_GIB = os.environ.get("LIMIT_GIB", "").strip()
GCP_PROJECT_ID = os.environ.get("GCP_PROJECT_ID", "").strip()

# L2/L3 OIDC verification (fail-closed when unset)
GUARD_INVOKER_SA = os.environ.get("GUARD_INVOKER_SA", "").strip()
GUARD_AUDIENCE = os.environ.get("GUARD_AUDIENCE", "").strip().rstrip("/")
NET_BUDGET_NAME = os.environ.get("NET_BUDGET_NAME", "vpn-net-spend-guard").strip()
GROSS_KILL_THRESHOLD = float(os.environ.get("GROSS_KILL_THRESHOLD", "1.0"))

# L3 credit expiration guard (YYYY-MM-DD in America/Los_Angeles)
CREDIT_EXPIRE_DATE = os.environ.get("CREDIT_EXPIRE_DATE", "").strip()
EXPIRY_BUFFER_DAYS = int(os.environ.get("EXPIRY_BUFFER_DAYS", "2"))

BILLING_TZ = ZoneInfo("America/Los_Angeles")
MAX_BODY_BYTES = 65536
METADATA_BASE = "http://metadata.google.internal/computeMetadata/v1"
TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"


def log_err(msg: str) -> None:
    print(f"[vpn-sub] {msg}", file=sys.stderr, flush=True)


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


def fetch_gcs_object(object_name: str, token: str) -> bytes:
    enc = urllib.parse.quote(object_name, safe="")
    url = f"https://storage.googleapis.com/storage/v1/b/{GCS_BUCKET}/o/{enc}?alt=media"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=8) as resp:
        return resp.read()


def next_billing_reset_ts(now: datetime.datetime = None) -> int:
    dt = now if now is not None else datetime.datetime.now(BILLING_TZ)
    if dt.month == 12:
        nxt = datetime.datetime(dt.year + 1, 1, 1, 0, 0, 0, tzinfo=BILLING_TZ)
    else:
        nxt = datetime.datetime(dt.year, dt.month + 1, 1, 0, 0, 0, tzinfo=BILLING_TZ)
    return int(nxt.timestamp())


def build_userinfo_header(state_bytes: bytes, now: datetime.datetime = None):
    """Build Subscription-Userinfo header from valid state.json, or raise."""
    state = json.loads(state_bytes.decode("utf-8"))
    if not isinstance(state, dict) or "month" not in state or "monthly_tx_bytes" not in state:
        raise ValueError("state.json missing required fields")

    dt = now if now is not None else datetime.datetime.now(BILLING_TZ)
    now_month = dt.strftime("%Y-%m")
    state_month = str(state["month"])

    if state_month == now_month:
        download = int(state["monthly_tx_bytes"])
    elif state_month < now_month:
        # Month just rolled over before the VM guard ticked in the new month.
        download = 0
    else:
        raise ValueError(f"unexpected future state month: {state_month}")

    raw_limit = state.get("limit_gib")
    if raw_limit is not None and int(raw_limit) > 0:
        limit_gib = int(raw_limit)
    elif ENV_LIMIT_GIB and int(ENV_LIMIT_GIB) > 0:
        limit_gib = int(ENV_LIMIT_GIB)
    else:
        raise ValueError("limit_gib missing in both state.json and LIMIT_GIB env")

    total = limit_gib * (1024 ** 3)
    expire = next_billing_reset_ts(dt)
    return f"upload=0; download={download}; total={total}; expire={expire}"


def verify_google_oidc(auth_header: str):
    """Verify Google-signed OIDC Bearer token using Google's tokeninfo endpoint.

    Returns (ok: bool, reason: str). Fails closed if GUARD_INVOKER_SA or
    GUARD_AUDIENCE is not configured.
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
    """Idempotently unlink billing on project_id via Cloud Billing API.

    Calls PUT directly without a preceding GET so the runtime service account
    only needs project-scoped `roles/billing.projectManager`
    (`resourcemanager.projects.deleteBillingAssignment`) and zero
    billing-account-level permissions.
    """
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


def parse_pubsub_budget_payload(raw_body: bytes) -> dict:
    envelope = json.loads(raw_body.decode("utf-8"))
    if isinstance(envelope, dict) and "message" in envelope and isinstance(envelope["message"], dict):
        data_b64 = envelope["message"].get("data", "")
        if not data_b64:
            raise ValueError("empty Pub/Sub message.data")
        decoded = base64.b64decode(data_b64).decode("utf-8")
        return json.loads(decoded)
    if isinstance(envelope, dict) and "costAmount" in envelope:
        return envelope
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


def evaluate_budget_action(payload: dict, now: datetime.datetime = None):
    """Decide whether a budget notification requires unlinking billing.

    Returns (should_unlink: bool, reason: str).
    Ignores stale notifications from previous billing months so delayed or
    replayed alerts cannot trigger an unexpected unlink after a month rollover.
    """
    display_name = str(payload.get("budgetDisplayName", ""))
    cost_amount = float(payload.get("costAmount", 0.0))
    budget_amount = float(payload.get("budgetAmount", 0.0))
    threshold_raw = payload.get("alertThresholdExceeded")
    threshold = float(threshold_raw) if threshold_raw is not None else 0.0

    dt = now if now is not None else datetime.datetime.now(BILLING_TZ)
    now_month = dt.strftime("%Y-%m")
    interval_month = _parse_interval_month(payload.get("costIntervalStart", ""))
    if interval_month is not None and interval_month < now_month:
        return False, f"stale_billing_interval ({display_name}: {interval_month} < {now_month})"

    is_net_budget = (
        (NET_BUDGET_NAME and display_name == NET_BUDGET_NAME)
        or ("net-spend" in display_name.lower())
        or ("include-all-credits" in display_name.lower())
    )

    if is_net_budget:
        if budget_amount > 0.0:
            if cost_amount >= budget_amount or threshold >= 1.0:
                return (
                    True,
                    f"net_spend_reached ({display_name}: cost={cost_amount}/{budget_amount})",
                )
            return (
                False,
                f"net_spend_below_budget ({display_name}: cost={cost_amount}/{budget_amount})",
            )
        if cost_amount > 0.0:
            return True, f"net_spend_positive ({display_name}: cost={cost_amount})"
        return False, f"net_spend_zero ({display_name}: cost={cost_amount})"

    ratio = (cost_amount / budget_amount) if budget_amount > 0.0 else 0.0
    if threshold >= GROSS_KILL_THRESHOLD or ratio >= GROSS_KILL_THRESHOLD:
        return (
            True,
            f"gross_budget_exceeded ({display_name}: cost={cost_amount}/{budget_amount}, threshold={threshold})",
        )
    return False, f"gross_budget_below_kill ({display_name}: cost={cost_amount}/{budget_amount})"


def evaluate_expiry_action(today: datetime.date = None):
    """Decide whether credit expiration is within EXPIRY_BUFFER_DAYS.

    Returns (should_unlink: bool, details: dict).
    """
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


class SubHandler(http.server.BaseHTTPRequestHandler):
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

    def _handle_sub(self, send_body: bool) -> None:
        if not SUB_TOKEN or not GCS_BUCKET:
            self._send_empty(500)
            return
        path = urllib.parse.urlsplit(self.path).path
        expected = f"/{SUB_TOKEN}/{PROFILE_FILE}"
        if not hmac.compare_digest(path, expected):
            self._send_empty(404)
            return

        try:
            token = get_metadata_token()
            body = fetch_gcs_object(PROFILE_FILE, token)

            userinfo = None
            try:
                state_bytes = fetch_gcs_object("state.json", token)
                userinfo = build_userinfo_header(state_bytes)
            except Exception as exc:
                # Never fabricate 0 usage if state.json is missing or corrupt.
                log_err(f"state.json unavailable; omitting Subscription-Userinfo: {exc}")

            self.send_response(200)
            self.send_header("Content-Type", "text/yaml; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if userinfo:
                self.send_header("Subscription-Userinfo", userinfo)
            self.send_header("Profile-Update-Interval", "1")
            self.send_header("Cache-Control", "no-store")
            safe_name = DOWNLOAD_FILENAME.replace('"', "")
            self.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
            self.end_headers()
            if send_body:
                self.wfile.write(body)
        except Exception as exc:
            log_err(f"subscription error: {exc}")
            msg = f"internal error: {type(exc).__name__}".encode("utf-8")
            self.send_response(500)
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            if send_body:
                self.wfile.write(msg)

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
        self._handle_sub(send_body=True)

    def do_HEAD(self):
        self._handle_sub(send_body=False)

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
                payload = parse_pubsub_budget_payload(raw_body)
                should_unlink, reason = evaluate_budget_action(payload)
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
    if not SUB_TOKEN or not GCS_BUCKET:
        raise RuntimeError("SUB_TOKEN and GCS_BUCKET environment variables are required")
    if CREDIT_EXPIRE_DATE:
        datetime.date.fromisoformat(CREDIT_EXPIRE_DATE)
    httpd = ReusableTCPServer(("0.0.0.0", PORT), SubHandler)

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
