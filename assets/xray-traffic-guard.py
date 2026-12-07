#!/usr/bin/env python3
"""Server-side L1 monthly outbound TX guard, tc rate limiter & GCS state sync.

Reads runtime configuration from /etc/xray-traffic-guard/config.env (no need to
edit this script when changing LIMIT_GIB, RATE_LIMIT_MBPS, ports, or expiry).

Security & anti-overcharge properties:
- Fail-closed startup gate (--boot-gate): runs before proxy services start.
- Fail-closed tc check: if RATE_LIMIT_MBPS > 0 and tc fails, caps proxy.
- Fail-closed state check: distinguishes clean first boot (no INIT_MARKER) from
  missing or corrupted state.json on an already-initialized host.
- Local credit-expiry enforcement: stops proxies when within EXPIRY_BUFFER_DAYS
  of CREDIT_EXPIRE_DATE (even if Cloud Scheduler L3 fails; note stopping proxies
  does not stop VM/disk/IP billing, so L3 unlink/deletion remains required).
- Unified port & service cutoff: disables/stops all configured proxy services,
  installs high-priority nftables drop rules for all configured TCP and UDP
  ports (before established-connection rules), and flushes matching UDP
  conntrack entries when conntrack is available.

Uses Python 3 stdlib only (compatible with Debian 12 Python 3.11+).
Authenticates to GCS using the VM's attached service account via the GCE
Metadata Server (no static JSON private key file required).
Aligns monthly reset to America/Los_Angeles (GCP Cloud Billing calendar month).
"""
import argparse
import datetime
import fcntl
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from zoneinfo import ZoneInfo

DEFAULT_CONFIG_FILE = "/etc/xray-traffic-guard/config.env"
DEFAULT_STATE_FILE = "/var/lib/xray-traffic-guard/state.json"
DEFAULT_INIT_MARKER = "/var/lib/xray-traffic-guard/.initialized"
DEFAULT_LOCK_FILE = "/run/xray-traffic-guard.lock"
DEFAULT_GCS_SYNC_INTERVAL_SEC = 300
BILLING_TZ = ZoneInfo("America/Los_Angeles")
NFT_TABLE_NAME = "xray_traffic_guard"
METADATA_TOKEN_URL = (
    "http://metadata.google.internal/computeMetadata/v1/"
    "instance/service-accounts/default/token"
)


def find_bin(name: str, fallback: str) -> str:
    return shutil.which(name) or fallback


def parse_port_list(raw: str) -> list:
    """Parse comma-separated ports and/or start-end ranges into normalized specs."""
    ports: list = []
    seen: set = set()
    for item in (raw or "").split(","):
        token = item.strip()
        if not token:
            continue
        if "-" in token:
            parts = token.split("-", 1)
            start = int(parts[0].strip())
            end = int(parts[1].strip())
            if start < 1 or end > 65535 or start > end:
                raise ValueError(f"invalid port range: {token}")
            spec = start if start == end else f"{start}-{end}"
        else:
            port = int(token)
            if port < 1 or port > 65535:
                raise ValueError(f"invalid port number: {port}")
            spec = port
        if spec not in seen:
            seen.add(spec)
            ports.append(spec)
    return ports


def parse_service_list(raw: str) -> list[str]:
    services: list[str] = []
    seen: set[str] = set()
    for item in (raw or "").split(","):
        svc = item.strip()
        if not svc:
            continue
        if svc not in seen:
            seen.add(svc)
            services.append(svc)
    return services or ["xray"]


def load_config(path: str) -> dict:
    cfg = {
        "NODE_ROLE": "primary",
        "IFACE": "ens4",
        "GCS_BUCKET": "",
        "STATE_OBJECT": "state.json",
        "LIMIT_GIB": "100",
        "RATE_LIMIT_MBPS": "150",
        "TCP_PORTS": "443",
        "UDP_PORTS": "",
        "PROXY_SERVICES": "xray",
        "CREDIT_EXPIRE_DATE": "",
        "EXPIRY_BUFFER_DAYS": "2",
        "GCS_SYNC_INTERVAL_SEC": str(DEFAULT_GCS_SYNC_INTERVAL_SEC),
        "STATE_FILE": DEFAULT_STATE_FILE,
        "INIT_MARKER": DEFAULT_INIT_MARKER,
        "LOCK_FILE": DEFAULT_LOCK_FILE,
    }
    if not os.path.exists(path):
        raise FileNotFoundError(f"Config file not found: {path}")
    with open(path, "r", encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            if key:
                cfg[key] = val

    limit_gib = int(cfg["LIMIT_GIB"])
    if limit_gib <= 0:
        raise ValueError(f"LIMIT_GIB must be > 0, got {limit_gib}")
    rate_limit_mbps = int(cfg.get("RATE_LIMIT_MBPS", "0"))
    if rate_limit_mbps < 0:
        raise ValueError(f"RATE_LIMIT_MBPS must be >= 0, got {rate_limit_mbps}")
    sync_interval = int(cfg.get("GCS_SYNC_INTERVAL_SEC", str(DEFAULT_GCS_SYNC_INTERVAL_SEC)))
    if sync_interval < 0:
        raise ValueError(f"GCS_SYNC_INTERVAL_SEC must be >= 0, got {sync_interval}")
    expiry_buffer_days = int(cfg.get("EXPIRY_BUFFER_DAYS", "2"))
    if expiry_buffer_days < 0:
        raise ValueError(f"EXPIRY_BUFFER_DAYS must be >= 0, got {expiry_buffer_days}")

    expire_date_str = cfg.get("CREDIT_EXPIRE_DATE", "").strip()
    if expire_date_str:
        datetime.date.fromisoformat(expire_date_str)

    tcp_ports = parse_port_list(cfg.get("TCP_PORTS", "443"))
    udp_ports = parse_port_list(cfg.get("UDP_PORTS", ""))
    if not tcp_ports and not udp_ports:
        raise ValueError("at least one TCP_PORTS or UDP_PORTS entry is required")

    state_object = cfg.get("STATE_OBJECT", "state.json").strip().lstrip("/")
    if not state_object:
        state_object = "state.json"

    return {
        "node_role": cfg.get("NODE_ROLE", "primary").strip() or "primary",
        "iface": cfg["IFACE"],
        "gcs_bucket": cfg["GCS_BUCKET"],
        "state_object": state_object,
        "limit_gib": limit_gib,
        "limit_bytes": limit_gib * (1024 ** 3),
        "rate_limit_mbps": rate_limit_mbps,
        "tcp_ports": tcp_ports,
        "udp_ports": udp_ports,
        "proxy_services": parse_service_list(cfg.get("PROXY_SERVICES", "xray")),
        "credit_expire_date": expire_date_str,
        "expiry_buffer_days": expiry_buffer_days,
        "gcs_sync_interval_sec": sync_interval,
        "state_file": cfg["STATE_FILE"],
        "init_marker": cfg["INIT_MARKER"],
        "lock_file": cfg["LOCK_FILE"],
    }


def get_metadata_token() -> str:
    req = urllib.request.Request(
        METADATA_TOKEN_URL,
        headers={"Metadata-Flavor": "Google"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))["access_token"]


def upload_state_to_gcs(bucket: str, object_name: str, state: dict) -> bool:
    if not bucket:
        return False
    try:
        access_token = get_metadata_token()
        payload = json.dumps(state, indent=2, sort_keys=True).encode("utf-8")
        enc_name = urllib.parse.quote(object_name, safe="")
        upload_url = (
            f"https://storage.googleapis.com/upload/storage/v1/b/{bucket}/o"
            f"?uploadType=media&name={enc_name}"
        )
        up_req = urllib.request.Request(
            upload_url,
            data=payload,
            method="POST",
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(up_req, timeout=8) as resp:
            return 200 <= resp.status < 300
    except Exception as exc:
        print(f"[xray-traffic-guard] GCS upload warning: {exc}", file=sys.stderr)
        return False


def read_tx_bytes(iface: str) -> int:
    with open(f"/sys/class/net/{iface}/statistics/tx_bytes", "r", encoding="utf-8") as f:
        return int(f.read().strip())


def current_billing_now(now: datetime.datetime = None) -> datetime.datetime:
    return now if now is not None else datetime.datetime.now(BILLING_TZ)


def current_billing_month(now: datetime.datetime = None) -> str:
    return current_billing_now(now).strftime("%Y-%m")


def is_credit_expired(
    expire_date_str: str,
    buffer_days: int,
    now: datetime.datetime = None,
) -> tuple[bool, str]:
    if not expire_date_str:
        return False, ""
    expire_date = datetime.date.fromisoformat(expire_date_str)
    today = current_billing_now(now).date()
    cutoff = expire_date - datetime.timedelta(days=buffer_days)
    days_remaining = (expire_date - today).days
    if today >= cutoff:
        return True, f"credit_expiring_in_{days_remaining}_days"
    return False, ""


def validate_state(data) -> dict:
    if not isinstance(data, dict):
        raise ValueError("state root must be a JSON object")
    month = data["month"]
    if not isinstance(month, str) or len(month) != 7 or month[4] != "-":
        raise ValueError(f"invalid month field: {month!r}")
    last_counter = int(data["last_counter"])
    monthly_tx_bytes = int(data["monthly_tx_bytes"])
    if last_counter < 0 or monthly_tx_bytes < 0:
        raise ValueError("negative traffic counters in state")
    return {
        "node_role": str(data.get("node_role", "primary")),
        "month": month,
        "last_counter": last_counter,
        "monthly_tx_bytes": monthly_tx_bytes,
        "capped": bool(data.get("capped", False)),
        "cap_reason": str(data.get("cap_reason", "")),
        "limit_gib": int(data.get("limit_gib", 0)),
        "updated_at_ts": int(data.get("updated_at_ts", 0)),
        "last_gcs_sync_ts": int(data.get("last_gcs_sync_ts", 0)),
        "corrupt_recovery": bool(data.get("corrupt_recovery", False)),
    }


def load_state(state_file: str):
    """Returns (state_dict_or_None, corrupt_error_or_None).

    Missing file -> (None, None).
    Existing file that cannot be read or fails validation -> (None, exc).
    """
    if not os.path.exists(state_file):
        return None, None
    try:
        with open(state_file, "r", encoding="utf-8") as f:
            raw = json.load(f)
        return validate_state(raw), None
    except Exception as exc:
        return None, exc


def backup_corrupt_state(state_file: str, now_ts: int) -> str:
    backup_path = f"{state_file}.corrupt.{now_ts}"
    try:
        os.replace(state_file, backup_path)
        return backup_path
    except OSError:
        return ""


def touch_init_marker(marker_path: str) -> None:
    if not marker_path or os.path.exists(marker_path):
        return
    marker_dir = os.path.dirname(os.path.abspath(marker_path))
    os.makedirs(marker_dir, exist_ok=True)
    with open(marker_path, "w", encoding="utf-8") as f:
        f.write(f"initialized_at={int(time.time())}\n")
        f.flush()
        os.fsync(f.fileno())


def save_state(state_file: str, state: dict) -> None:
    state_dir = os.path.dirname(os.path.abspath(state_file))
    os.makedirs(state_dir, exist_ok=True)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=state_dir,
            prefix=".state.",
            suffix=".tmp",
            delete=False,
        ) as f:
            tmp_path = f.name
            json.dump(state, f, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, state_file)
        tmp_path = None
        try:
            dir_fd = os.open(state_dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def is_service_active(service: str) -> bool:
    systemctl = find_bin("systemctl", "/usr/bin/systemctl")
    return subprocess.run([systemctl, "is-active", "--quiet", service], check=False).returncode == 0


def is_service_enabled(service: str) -> bool:
    systemctl = find_bin("systemctl", "/usr/bin/systemctl")
    res = subprocess.run(
        [systemctl, "is-enabled", service],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.stdout.strip() == "enabled"


def build_nft_ruleset(tcp_ports: list, udp_ports: list) -> str:
    # Priority -150 runs before standard filter/established rules so active flows drop immediately.
    lines = [
        f"add table inet {NFT_TABLE_NAME}",
        f"flush table inet {NFT_TABLE_NAME}",
        f"add chain inet {NFT_TABLE_NAME} input {{ type filter hook input priority -150; policy accept; }}",
        f"add chain inet {NFT_TABLE_NAME} output {{ type filter hook output priority -150; policy accept; }}",
    ]
    for port in tcp_ports:
        lines.append(f"add rule inet {NFT_TABLE_NAME} input tcp dport {port} drop")
        lines.append(f"add rule inet {NFT_TABLE_NAME} output tcp sport {port} drop")
    for port in udp_ports:
        lines.append(f"add rule inet {NFT_TABLE_NAME} input udp dport {port} drop")
        lines.append(f"add rule inet {NFT_TABLE_NAME} output udp sport {port} drop")
    return "\n".join(lines) + "\n"


def is_nft_blocking(tcp_ports: list, udp_ports: list) -> bool:
    nft = find_bin("nft", "/usr/sbin/nft")
    if not os.path.exists(nft):
        return False
    res = subprocess.run(
        [nft, "list", "table", "inet", NFT_TABLE_NAME],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return False
    body = res.stdout
    for port in tcp_ports:
        if (f"tcp dport {port} drop" not in body) or (f"tcp sport {port} drop" not in body):
            return False
    for port in udp_ports:
        if (f"udp dport {port} drop" not in body) or (f"udp sport {port} drop" not in body):
            return False
    return True


def _expand_ports_for_conntrack(port_specs: list, max_range_expand: int = 256) -> tuple[list[int], bool]:
    ports: list[int] = []
    for spec in port_specs:
        if isinstance(spec, int):
            ports.append(spec)
        elif isinstance(spec, str) and "-" in spec:
            start_s, end_s = spec.split("-", 1)
            start, end = int(start_s), int(end_s)
            if (end - start + 1) > max_range_expand:
                return [], True
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(spec))
    return ports, False


def flush_udp_conntrack(udp_ports: list) -> None:
    if not udp_ports:
        return
    conntrack = find_bin("conntrack", "/usr/sbin/conntrack")
    if not os.path.exists(conntrack):
        return
    expanded, too_wide = _expand_ports_for_conntrack(udp_ports)
    if too_wide:
        subprocess.run(
            [conntrack, "-D", "-p", "udp"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return
    for port in expanded:
        for flag in ("--dport", "--sport"):
            subprocess.run(
                [conntrack, "-D", "-p", "udp", flag, str(port)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )


def _tc_rate_matches(qdisc_output: str, rate_limit_mbps: int) -> bool:
    """Check whether tc qdisc output already enforces the exact rate with CAKE or TBF+FQ."""
    lower = (qdisc_output or "").lower()
    target_mbit = f"{rate_limit_mbps}mbit"
    target_kbit = f"{rate_limit_mbps * 1000}kbit"
    has_cake = "qdisc cake " in lower and (
        f"bandwidth {target_mbit}" in lower or f"bandwidth {target_kbit}" in lower
    )
    if has_cake:
        return True
    has_tbf = "qdisc tbf " in lower and (
        f"rate {target_mbit}" in lower or f"rate {target_kbit}" in lower
    )
    has_fq_child = "qdisc fq " in lower and "parent 1:1" in lower
    return has_tbf and has_fq_child


def ensure_tc_rate_limit(iface: str, rate_limit_mbps: int) -> bool:
    """Enforce outbound rate limit using CAKE (or TBF+FQ fallback) without 60s queue flushes.

    Skips `tc qdisc replace` when the expected qdisc and rate are already attached so
    the 60s guard timer never flushes in-flight packets or resets AQM/BBR pacing state.
    """
    if rate_limit_mbps <= 0:
        return True
    tc = find_bin("tc", "/usr/sbin/tc")
    if not os.path.exists(tc):
        print("[xray-traffic-guard] warning: tc binary not found", file=sys.stderr)
        return False

    show_res = subprocess.run(
        [tc, "qdisc", "show", "dev", iface],
        capture_output=True,
        text=True,
        check=False,
    )
    if show_res.returncode == 0 and _tc_rate_matches(show_res.stdout, rate_limit_mbps):
        return True

    # Prefer CAKE: exact bandwidth cap + CoDel AQM + per-flow fair queuing + ACK filtering
    # (prevents Brutal UDP / bulk downloads from starving interactive TLS/TCP handshakes).
    cake_res = subprocess.run(
        [
            tc,
            "qdisc",
            "replace",
            "dev",
            iface,
            "root",
            "cake",
            "bandwidth",
            f"{rate_limit_mbps}mbit",
            "besteffort",
            "flows",
            "ack-filter",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if cake_res.returncode == 0:
        return True

    # Fallback when sch_cake is unavailable: TBF rate cap with FQ child qdisc so BBR pacing stays active.
    tbf_res = subprocess.run(
        [
            tc,
            "qdisc",
            "replace",
            "dev",
            iface,
            "root",
            "handle",
            "1:",
            "tbf",
            "rate",
            f"{rate_limit_mbps}mbit",
            "burst",
            "256kb",
            "latency",
            "50ms",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if tbf_res.returncode != 0:
        print(
            f"[xray-traffic-guard] tc warning (cake: {cake_res.stderr.strip()}; tbf: {tbf_res.stderr.strip()})",
            file=sys.stderr,
        )
        return False

    fq_res = subprocess.run(
        [tc, "qdisc", "replace", "dev", iface, "parent", "1:1", "handle", "10:", "fq"],
        capture_output=True,
        text=True,
        check=False,
    )
    if fq_res.returncode != 0:
        print(f"[xray-traffic-guard] tc fq child warning: {fq_res.stderr.strip()}", file=sys.stderr)
    return True


def enforce_cap(services: list[str], tcp_ports: list[int], udp_ports: list[int]) -> bool:
    """Hard-block all configured proxy services and ports with strict verification.

    Uses `systemctl disable --now` (not `mask`) because XTLS/Xray-install places
    regular unit files under /etc/systemd/system/.
    Returns True only when all proxy services are stopped/disabled AND nftables
    blocks every configured port (or logs exact failure details).
    """
    systemctl = find_bin("systemctl", "/usr/bin/systemctl")
    all_stopped = True
    for svc in services:
        sc_res = subprocess.run(
            [systemctl, "disable", "--now", svc],
            capture_output=True,
            text=True,
            check=False,
        )
        if sc_res.returncode != 0:
            print(
                f"[xray-traffic-guard] systemctl disable --now {svc} failed: {sc_res.stderr.strip()}",
                file=sys.stderr,
            )
        if is_service_active(svc) or is_service_enabled(svc):
            all_stopped = False

    nft_ok = False
    nft = find_bin("nft", "/usr/sbin/nft")
    if not os.path.exists(nft):
        print("[xray-traffic-guard] warning: nft binary not found", file=sys.stderr)
    else:
        ruleset = build_nft_ruleset(tcp_ports, udp_ports)
        nft_res = subprocess.run(
            [nft, "-f", "-"],
            input=ruleset,
            text=True,
            capture_output=True,
            check=False,
        )
        if nft_res.returncode != 0:
            print(f"[xray-traffic-guard] nft error: {nft_res.stderr.strip()}", file=sys.stderr)
        flush_udp_conntrack(udp_ports)
        nft_ok = is_nft_blocking(tcp_ports, udp_ports)

    if not all_stopped or not nft_ok:
        print(
            f"[xray-traffic-guard] cap enforcement incomplete: "
            f"all_services_stopped_and_disabled={all_stopped}, nft_blocking={nft_ok}",
            file=sys.stderr,
        )
    return all_stopped and nft_ok


def release_cap(services: list[str], tcp_ports: list[int], udp_ports: list[int]) -> bool:
    """Remove nftables block table and re-enable/start all configured proxy services."""
    nft = find_bin("nft", "/usr/sbin/nft")
    if os.path.exists(nft):
        subprocess.run(
            [nft, "delete", "table", "inet", NFT_TABLE_NAME],
            stderr=subprocess.DEVNULL,
            check=False,
        )
    systemctl = find_bin("systemctl", "/usr/bin/systemctl")
    all_running = True
    for svc in services:
        res = subprocess.run(
            [systemctl, "enable", "--now", svc],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            print(
                f"[xray-traffic-guard] systemctl enable --now {svc} failed: {res.stderr.strip()}",
                file=sys.stderr,
            )
        if (not is_service_active(svc)) or (not is_service_enabled(svc)):
            all_running = False
    return all_running and (not is_nft_blocking(tcp_ports, udp_ports))


def acquire_lock(lock_file: str, state_file: str):
    candidates = [lock_file, os.path.join(os.path.dirname(os.path.abspath(state_file)), ".guard.lock")]
    last_exc = None
    for path in candidates:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            fd = open(path, "a+", encoding="utf-8")
            fcntl.flock(fd.fileno(), fcntl.LOCK_EX)
            return fd
        except OSError as exc:
            last_exc = exc
    raise last_exc


def format_service_status(services: list[str]) -> str:
    parts = [
        f"{svc}(active={is_service_active(svc)},enabled={is_service_enabled(svc)})"
        for svc in services
    ]
    return ", ".join(parts)


def print_status(cfg: dict, state: dict, gcs_ok, checked_only: bool, tc_ok=None) -> None:
    used_gib = state["monthly_tx_bytes"] / (1024 ** 3)
    print(f"Node Role: {cfg['node_role']} (GCS object: {cfg['state_object']})")
    print(f"Billing Month (America/Los_Angeles): {state['month']}")
    tc_note = "" if tc_ok is None else f", applied={tc_ok}"
    print(f"Interface: {cfg['iface']} (tc limit: {cfg['rate_limit_mbps']} Mbps{tc_note})")
    print(f"Monthly TX: {used_gib:.4f} GiB / {cfg['limit_gib']} GiB")
    print(
        f"Capped: {state['capped']} "
        f"(reason: {state.get('cap_reason') or 'none'}, "
        f"corrupt_recovery: {state.get('corrupt_recovery', False)})"
    )
    print(f"Services: {format_service_status(cfg['proxy_services'])}")
    print(
        f"nftables Blocked (TCP={cfg['tcp_ports']}, UDP={cfg['udp_ports']}): "
        f"{is_nft_blocking(cfg['tcp_ports'], cfg['udp_ports'])}"
    )
    if cfg["credit_expire_date"]:
        print(
            f"Local Expiry Gate: {cfg['credit_expire_date']} "
            f"(buffer: {cfg['expiry_buffer_days']}d)"
        )
    if checked_only:
        print("GCS Sync OK: skipped (--check-only)")
    elif gcs_ok is None:
        print("GCS Sync OK: deferred (within sync interval)")
    else:
        print(f"GCS Sync OK: {gcs_ok}")


def run_check_only(cfg: dict) -> int:
    state, corrupt_err = load_state(cfg["state_file"])
    if corrupt_err is not None:
        print(f"[xray-traffic-guard] ERROR: state.json is corrupted: {corrupt_err}", file=sys.stderr)
        print(f"Services: {format_service_status(cfg['proxy_services'])}")
        print(
            f"nftables Blocked: {is_nft_blocking(cfg['tcp_ports'], cfg['udp_ports'])}"
        )
        return 2
    if state is None:
        if os.path.exists(cfg["init_marker"]):
            print(
                "[xray-traffic-guard] ERROR: state.json missing on an already-initialized host!",
                file=sys.stderr,
            )
            return 2
        print("State file not initialized yet.")
        print(f"Services: {format_service_status(cfg['proxy_services'])}")
        print(
            f"nftables Blocked: {is_nft_blocking(cfg['tcp_ports'], cfg['udp_ports'])}"
        )
        return 0
    print_status(cfg, state, gcs_ok=None, checked_only=True)
    return 0


def run_guard(
    cfg: dict,
    force_sync: bool = False,
    show_status: bool = False,
    boot_gate: bool = False,
    now: datetime.datetime = None,
) -> int:
    lock_fd = acquire_lock(cfg["lock_file"], cfg["state_file"])
    try:
        dt = current_billing_now(now)
        now_ts = int(dt.timestamp())
        month = current_billing_month(dt)
        cur_tx = read_tx_bytes(cfg["iface"])
        tc_ok = ensure_tc_rate_limit(cfg["iface"], cfg["rate_limit_mbps"])

        state, corrupt_err = load_state(cfg["state_file"])
        state_changed = False
        enforcement_failed = False
        fail_closed_reason = ""

        if corrupt_err is not None:
            backup = backup_corrupt_state(cfg["state_file"], now_ts)
            print(
                f"[xray-traffic-guard] CORRUPT state.json ({corrupt_err}); "
                f"backed up to '{backup}' and failing CLOSED.",
                file=sys.stderr,
            )
            state = {
                "node_role": cfg["node_role"],
                "month": month,
                "last_counter": cur_tx,
                "monthly_tx_bytes": cfg["limit_bytes"],
                "capped": True,
                "cap_reason": "corrupt_state",
                "limit_gib": cfg["limit_gib"],
                "updated_at_ts": now_ts,
                "last_gcs_sync_ts": 0,
                "corrupt_recovery": True,
            }
            fail_closed_reason = "corrupt_state"
            state_changed = True
        elif state is None:
            if os.path.exists(cfg["init_marker"]):
                print(
                    "[xray-traffic-guard] MISSING state.json on already-initialized host; "
                    "failing CLOSED.",
                    file=sys.stderr,
                )
                state = {
                    "node_role": cfg["node_role"],
                    "month": month,
                    "last_counter": cur_tx,
                    "monthly_tx_bytes": cfg["limit_bytes"],
                    "capped": True,
                    "cap_reason": "missing_state",
                    "limit_gib": cfg["limit_gib"],
                    "updated_at_ts": now_ts,
                    "last_gcs_sync_ts": 0,
                    "corrupt_recovery": True,
                }
                fail_closed_reason = "missing_state"
            else:
                state = {
                    "node_role": cfg["node_role"],
                    "month": month,
                    "last_counter": cur_tx,
                    "monthly_tx_bytes": cur_tx,
                    "capped": False,
                    "cap_reason": "",
                    "limit_gib": cfg["limit_gib"],
                    "updated_at_ts": now_ts,
                    "last_gcs_sync_ts": 0,
                    "corrupt_recovery": False,
                }
                touch_init_marker(cfg["init_marker"])
            state_changed = True
        else:
            touch_init_marker(cfg["init_marker"])
            prev_limit = int(state["limit_gib"])
            last_counter = int(state["last_counter"])
            delta = cur_tx - last_counter if cur_tx >= last_counter else cur_tx

            if state["month"] != month:
                state = {
                    "node_role": cfg["node_role"],
                    "month": month,
                    "last_counter": cur_tx,
                    "monthly_tx_bytes": delta,
                    "capped": False,
                    "cap_reason": "",
                    "limit_gib": cfg["limit_gib"],
                    "updated_at_ts": now_ts,
                    "last_gcs_sync_ts": int(state.get("last_gcs_sync_ts", 0)),
                    "corrupt_recovery": False,
                }
                state_changed = True
            else:
                state["node_role"] = cfg["node_role"]
                state["last_counter"] = cur_tx
                state["monthly_tx_bytes"] = int(state["monthly_tx_bytes"]) + delta
                state["limit_gib"] = cfg["limit_gib"]
                state["updated_at_ts"] = now_ts
                if prev_limit != cfg["limit_gib"]:
                    state_changed = True

        expired, expiry_reason = is_credit_expired(
            cfg["credit_expire_date"], cfg["expiry_buffer_days"], now=dt
        )
        if not fail_closed_reason:
            if not tc_ok and cfg["rate_limit_mbps"] > 0:
                fail_closed_reason = "tc_failed"
            elif expired:
                fail_closed_reason = expiry_reason
            elif state["monthly_tx_bytes"] >= cfg["limit_bytes"]:
                fail_closed_reason = "monthly_limit_reached"

        used_gib = state["monthly_tx_bytes"] / (1024 ** 3)
        if fail_closed_reason:
            if (not state["capped"]) or (state.get("cap_reason") != fail_closed_reason):
                state_changed = True
                print(
                    f"[xray-traffic-guard] CAPPING proxies (reason={fail_closed_reason}, "
                    f"usage={used_gib:.2f}/{cfg['limit_gib']} GiB in {month})"
                )
            state["capped"] = True
            state["cap_reason"] = fail_closed_reason
            if not enforce_cap(cfg["proxy_services"], cfg["tcp_ports"], cfg["udp_ports"]):
                enforcement_failed = True
        else:
            any_disabled = any(not is_service_enabled(svc) for svc in cfg["proxy_services"])
            nft_blocked = is_nft_blocking(cfg["tcp_ports"], cfg["udp_ports"])
            if state["capped"] or any_disabled or nft_blocked:
                state["capped"] = False
                state["cap_reason"] = ""
                state["corrupt_recovery"] = False
                state_changed = True
                if not boot_gate:
                    release_cap(cfg["proxy_services"], cfg["tcp_ports"], cfg["udp_ports"])
                    print(
                        f"[xray-traffic-guard] Usage ({used_gib:.2f} GiB) below limit "
                        f"({cfg['limit_gib']} GiB): re-enabled and resumed proxies"
                    )
                else:
                    # Boot gate removes any stale nft block table; systemd starts proxy units next.
                    nft = find_bin("nft", "/usr/sbin/nft")
                    if os.path.exists(nft):
                        subprocess.run(
                            [nft, "delete", "table", "inet", NFT_TABLE_NAME],
                            stderr=subprocess.DEVNULL,
                            check=False,
                        )

        # Persist state durably before any network call so counters and cap state
        # are never lost if GCS upload times out or the process is interrupted.
        state["updated_at_ts"] = now_ts
        save_state(cfg["state_file"], state)

        last_sync = int(state.get("last_gcs_sync_ts", 0))
        due_sync = (now_ts - last_sync) >= cfg["gcs_sync_interval_sec"]
        should_upload = force_sync or state_changed or due_sync

        gcs_ok = None
        if should_upload:
            gcs_ok = upload_state_to_gcs(cfg["gcs_bucket"], cfg["state_object"], state)
            if gcs_ok:
                state["last_gcs_sync_ts"] = now_ts
                save_state(cfg["state_file"], state)

        if show_status:
            print_status(cfg, state, gcs_ok=gcs_ok, checked_only=False, tc_ok=tc_ok)
        if enforcement_failed:
            print(
                "[xray-traffic-guard] CRITICAL: failed to verify traffic cutoff!",
                file=sys.stderr,
            )
            return 1
        if boot_gate and state["capped"]:
            print(
                f"[xray-traffic-guard] boot-gate blocked proxy startup (reason={state['cap_reason']})",
                file=sys.stderr,
            )
            return 1
        return 0
    finally:
        try:
            fcntl.flock(lock_fd.fileno(), fcntl.LOCK_UN)
        finally:
            lock_fd.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="VPN L1 monthly outbound TX guard")
    parser.add_argument("--config", default=DEFAULT_CONFIG_FILE, help="Path to config.env")
    parser.add_argument(
        "--status",
        action="store_true",
        help="Run a guard check with forced GCS sync and print status",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Read-only status display (no counter mutation, no service/nft/tc changes, no GCS sync)",
    )
    parser.add_argument(
        "--force-sync",
        action="store_true",
        help="Force an immediate GCS state upload regardless of sync interval",
    )
    parser.add_argument(
        "--boot-gate",
        action="store_true",
        help="Run as systemd pre-start gate; exits non-zero when capped so proxy units do not start",
    )
    args = parser.parse_args()

    cfg = load_config(args.config)
    if args.check_only:
        return run_check_only(cfg)
    return run_guard(
        cfg,
        force_sync=(args.force_sync or args.status),
        show_status=args.status,
        boot_gate=args.boot_gate,
    )


if __name__ == "__main__":
    sys.exit(main())
