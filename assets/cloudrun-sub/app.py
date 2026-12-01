#!/usr/bin/env python3
"""Minimal zero-dependency Cloud Run subscription & proxy-provider server.

Strictly read-only (zero Compute or Cloud Billing permissions):
  GET/HEAD /<SUB_TOKEN>/<PROFILE_FILE>
    Serves the base Mihomo profile YAML from a private GCS bucket with an
    aggregated `Subscription-Userinfo` header and ETag/304 support.
  GET/HEAD /<SUB_TOKEN>/<PROVIDERS_FILE>
    Serves the Mihomo proxy-providers node list YAML with GCS generation ETag
    and 304 Not Modified support.

Never fabricates `download=0` if any configured state object is unavailable.
Uses Python 3 stdlib only.
"""
import datetime
import hashlib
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
PROVIDERS_FILE = os.environ.get("PROVIDERS_FILE", "providers.yaml").lstrip("/")
DOWNLOAD_FILENAME = os.environ.get("DOWNLOAD_FILENAME", PROFILE_FILE)
ENV_LIMIT_GIB = os.environ.get("LIMIT_GIB", "").strip()
STATE_OBJECTS = [
    item.strip().lstrip("/")
    for item in os.environ.get("STATE_OBJECTS", "state.json").split(",")
    if item.strip()
] or ["state.json"]
CACHE_TTL_SEC = max(0, int(os.environ.get("CACHE_TTL_SEC", "60")))

BILLING_TZ = ZoneInfo("America/Los_Angeles")
METADATA_BASE = "http://metadata.google.internal/computeMetadata/v1"

_cache_lock = threading.Lock()
_token_cache = {"token": "", "expires_at": 0.0}
_object_cache: dict[str, dict] = {}


def log_err(msg: str) -> None:
    print(f"[vpn-sub] {msg}", file=sys.stderr, flush=True)


def get_metadata(path: str) -> str:
    req = urllib.request.Request(
        f"{METADATA_BASE}/{path.lstrip('/')}",
        headers={"Metadata-Flavor": "Google"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.read().decode("utf-8").strip()


def get_metadata_token(now_mono: float = None) -> str:
    now = time.monotonic() if now_mono is None else now_mono
    with _cache_lock:
        if _token_cache["token"] and now < _token_cache["expires_at"]:
            return _token_cache["token"]
    raw = json.loads(get_metadata("instance/service-accounts/default/token"))
    token = raw["access_token"]
    ttl = max(30, int(raw.get("expires_in", 300)) - 60)
    with _cache_lock:
        _token_cache["token"] = token
        _token_cache["expires_at"] = now + ttl
    return token


def fetch_gcs_object_with_meta(object_name: str, token: str) -> tuple[bytes, str]:
    """Fetch GCS object bytes and its generation string."""
    enc = urllib.parse.quote(object_name, safe="")
    meta_url = f"https://storage.googleapis.com/storage/v1/b/{GCS_BUCKET}/o/{enc}?fields=generation"
    meta_req = urllib.request.Request(meta_url, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(meta_req, timeout=8) as resp:
        generation = str(json.loads(resp.read().decode("utf-8")).get("generation", ""))

    media_url = f"https://storage.googleapis.com/storage/v1/b/{GCS_BUCKET}/o/{enc}?alt=media"
    media_req = urllib.request.Request(media_url, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(media_req, timeout=8) as resp:
        body = resp.read()
    return body, generation


def get_cached_gcs_object(object_name: str, now_mono: float = None) -> tuple[bytes, str]:
    now = time.monotonic() if now_mono is None else now_mono
    if CACHE_TTL_SEC > 0:
        with _cache_lock:
            entry = _object_cache.get(object_name)
            if entry is not None and now < entry["expires_at"]:
                return entry["body"], entry["generation"]

    token = get_metadata_token(now_mono=now)
    body, generation = fetch_gcs_object_with_meta(object_name, token)
    if CACHE_TTL_SEC > 0:
        with _cache_lock:
            _object_cache[object_name] = {
                "body": body,
                "generation": generation,
                "expires_at": now + CACHE_TTL_SEC,
            }
    return body, generation


def next_billing_reset_ts(now: datetime.datetime = None) -> int:
    dt = now if now is not None else datetime.datetime.now(BILLING_TZ)
    if dt.month == 12:
        nxt = datetime.datetime(dt.year + 1, 1, 1, 0, 0, 0, tzinfo=BILLING_TZ)
    else:
        nxt = datetime.datetime(dt.year, dt.month + 1, 1, 0, 0, 0, tzinfo=BILLING_TZ)
    return int(nxt.timestamp())


def parse_single_state(state_bytes: bytes, now: datetime.datetime = None) -> tuple[int, int]:
    """Return (download_bytes, limit_gib) from one state JSON or raise."""
    state = json.loads(state_bytes.decode("utf-8"))
    if not isinstance(state, dict) or "month" not in state or "monthly_tx_bytes" not in state:
        raise ValueError("state.json missing required fields")

    dt = now if now is not None else datetime.datetime.now(BILLING_TZ)
    now_month = dt.strftime("%Y-%m")
    state_month = str(state["month"])

    if state_month == now_month:
        download = int(state["monthly_tx_bytes"])
    elif state_month < now_month:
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

    return download, limit_gib


def build_aggregated_userinfo_header(
    state_payloads: list[bytes],
    now: datetime.datetime = None,
) -> str:
    """Aggregate Subscription-Userinfo across one or more node state files."""
    if not state_payloads:
        raise ValueError("no state payloads provided")
    dt = now if now is not None else datetime.datetime.now(BILLING_TZ)
    total_download = 0
    total_limit_gib = 0
    for payload in state_payloads:
        dl, limit_gib = parse_single_state(payload, now=dt)
        total_download += dl
        total_limit_gib += limit_gib
    total_bytes = total_limit_gib * (1024 ** 3)
    expire = next_billing_reset_ts(dt)
    return f"upload=0; download={total_download}; total={total_bytes}; expire={expire}"


def build_etag(object_name: str, generation: str, body: bytes) -> str:
    if generation:
        digest = hashlib.sha256(f"{object_name}:{generation}".encode("utf-8")).hexdigest()[:24]
    else:
        digest = hashlib.sha256(body).hexdigest()[:24]
    return f'"{digest}"'


def etag_matches(if_none_match: str, etag: str) -> bool:
    if not if_none_match:
        return False
    target = etag.strip()
    for part in if_none_match.split(","):
        candidate = part.strip()
        if candidate == "*":
            return True
        if candidate.startswith("W/"):
            candidate = candidate[2:].strip()
        if hmac.compare_digest(candidate, target):
            return True
    return False


class SubHandler(http.server.BaseHTTPRequestHandler):
    def _send_empty(self, code: int, extra_headers: dict = None) -> None:
        self.send_response(code)
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _resolve_requested_object(self, path: str):
        expected_profile = f"/{SUB_TOKEN}/{PROFILE_FILE}"
        if hmac.compare_digest(path, expected_profile):
            return PROFILE_FILE, DOWNLOAD_FILENAME, True
        if PROVIDERS_FILE:
            expected_providers = f"/{SUB_TOKEN}/{PROVIDERS_FILE}"
            if hmac.compare_digest(path, expected_providers):
                return PROVIDERS_FILE, PROVIDERS_FILE, False
        return None, None, False

    def _collect_userinfo(self):
        try:
            payloads = [get_cached_gcs_object(obj)[0] for obj in STATE_OBJECTS]
            return build_aggregated_userinfo_header(payloads)
        except Exception as exc:
            # Never fabricate 0 usage if any configured state object is missing or corrupt.
            log_err(f"state object unavailable; omitting Subscription-Userinfo: {exc}")
            return None

    def _handle_sub(self, send_body: bool) -> None:
        if not SUB_TOKEN or not GCS_BUCKET:
            self._send_empty(500)
            return
        path = urllib.parse.urlsplit(self.path).path
        object_name, download_name, is_profile = self._resolve_requested_object(path)
        if not object_name:
            self._send_empty(404)
            return

        try:
            body, generation = get_cached_gcs_object(object_name)
            etag = build_etag(object_name, generation, body)
            userinfo = self._collect_userinfo()

            if etag_matches(self.headers.get("If-None-Match", ""), etag):
                headers = {
                    "ETag": etag,
                    "Cache-Control": "no-cache",
                }
                if userinfo:
                    headers["Subscription-Userinfo"] = userinfo
                self._send_empty(304, headers)
                return

            self.send_response(200)
            self.send_header("Content-Type", "text/yaml; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("ETag", etag)
            if userinfo:
                self.send_header("Subscription-Userinfo", userinfo)
            if is_profile:
                self.send_header("Profile-Update-Interval", "1")
            self.send_header("Cache-Control", "no-cache")
            safe_name = download_name.replace('"', "")
            self.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
            self.end_headers()
            if send_body:
                self.wfile.write(body)
        except Exception as exc:
            log_err(f"subscription error ({object_name}): {exc}")
            msg = f"internal error: {type(exc).__name__}".encode("utf-8")
            self.send_response(500)
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            if send_body:
                self.wfile.write(msg)

    def do_GET(self):
        self._handle_sub(send_body=True)

    def do_HEAD(self):
        self._handle_sub(send_body=False)

    def do_POST(self):
        self._send_empty(404)

    def log_message(self, format, *args):
        return


class ReusableTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    if not SUB_TOKEN or not GCS_BUCKET:
        raise RuntimeError("SUB_TOKEN and GCS_BUCKET environment variables are required")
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
