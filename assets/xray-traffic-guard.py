#!/usr/bin/env python3
"""Server-side L1 monthly outbound TX guard, tc rate limiter & GCS state sync.

Reads runtime configuration from /etc/xray-traffic-guard/config.env (no need to
edit this script when changing LIMIT_GIB or RATE_LIMIT_MBPS).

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
import urllib.request
from zoneinfo import ZoneInfo

DEFAULT_CONFIG_FILE = "/etc/xray-traffic-guard/config.env"
DEFAULT_STATE_FILE = "/var/lib/xray-traffic-guard/state.json"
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


def load_config(path: str) -> dict:
    cfg = {
        "IFACE": "ens4",
        "GCS_BUCKET": "",
        "LIMIT_GIB": "100",
        "RATE_LIMIT_MBPS": "150",
        "GCS_SYNC_INTERVAL_SEC": str(DEFAULT_GCS_SYNC_INTERVAL_SEC),
        "STATE_FILE": DEFAULT_STATE_FILE,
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

    return {
        "iface": cfg["IFACE"],
        "gcs_bucket": cfg["GCS_BUCKET"],
        "limit_gib": limit_gib,
        "limit_bytes": limit_gib * (1024 ** 3),
        "rate_limit_mbps": rate_limit_mbps,
        "gcs_sync_interval_sec": sync_interval,
        "state_file": cfg["STATE_FILE"],
        "lock_file": cfg["LOCK_FILE"],
    }


def get_metadata_token() -> str:
    req = urllib.request.Request(
        METADATA_TOKEN_URL,
        headers={"Metadata-Flavor": "Google"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))["access_token"]


def upload_state_to_gcs(bucket: str, state: dict) -> bool:
    if not bucket:
        return False
    try:
        access_token = get_metadata_token()
        payload = json.dumps(state, indent=2, sort_keys=True).encode("utf-8")
        upload_url = (
            f"https://storage.googleapis.com/upload/storage/v1/b/{bucket}/o"
            f"?uploadType=media&name=state.json"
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


def current_billing_month(now: datetime.datetime = None) -> str:
    dt = now if now is not None else datetime.datetime.now(BILLING_TZ)
    return dt.strftime("%Y-%m")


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
    capped = bool(data.get("capped", False))
    limit_gib = int(data.get("limit_gib", 0))
    last_gcs_sync_ts = int(data.get("last_gcs_sync_ts", 0))
    corrupt_recovery = bool(data.get("corrupt_recovery", False))
    return {
        "month": month,
        "last_counter": last_counter,
        "monthly_tx_bytes": monthly_tx_bytes,
        "capped": capped,
        "limit_gib": limit_gib,
        "last_gcs_sync_ts": last_gcs_sync_ts,
        "corrupt_recovery": corrupt_recovery,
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


def is_xray_active() -> bool:
    systemctl = find_bin("systemctl", "/usr/bin/systemctl")
    return subprocess.run([systemctl, "is-active", "--quiet", "xray"], check=False).returncode == 0


def is_xray_enabled() -> bool:
    systemctl = find_bin("systemctl", "/usr/bin/systemctl")
    res = subprocess.run(
        [systemctl, "is-enabled", "xray"],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.stdout.strip() == "enabled"


def is_nft_blocking() -> bool:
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
    return ("tcp dport 443 drop" in body) and ("tcp sport 443 drop" in body)


def ensure_tc_rate_limit(iface: str, rate_limit_mbps: int) -> bool:
    if rate_limit_mbps <= 0:
        return True
    tc = find_bin("tc", "/usr/sbin/tc")
    if not os.path.exists(tc):
        print("[xray-traffic-guard] warning: tc binary not found", file=sys.stderr)
        return False
    res = subprocess.run(
        [
            tc,
            "qdisc",
            "replace",
            "dev",
            iface,
            "root",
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
    if res.returncode != 0:
        print(f"[xray-traffic-guard] tc warning: {res.stderr.strip()}", file=sys.stderr)
        return False
    return True


def enforce_cap() -> bool:
    """Hard-block proxy traffic: disable+stop xray and drop tcp:443 via nftables.

    Uses `systemctl disable --now` (not `mask`) because XTLS/Xray-install places
    xray.service as a regular unit file under /etc/systemd/system/xray.service,
    where `systemctl mask` refuses to overwrite the existing file.

    Returns True if both mechanisms succeeded (or at least one hard block is
    verified active; logs errors for any failed mechanism).
    """
    systemctl = find_bin("systemctl", "/usr/bin/systemctl")
    sc_res = subprocess.run(
        [systemctl, "disable", "--now", "xray"],
        capture_output=True,
        text=True,
        check=False,
    )
    if sc_res.returncode != 0:
        print(
            f"[xray-traffic-guard] systemctl disable --now xray failed: {sc_res.stderr.strip()}",
            file=sys.stderr,
        )

    xray_stopped = (not is_xray_active()) and (not is_xray_enabled())

    nft_ok = False
    nft = find_bin("nft", "/usr/sbin/nft")
    if not os.path.exists(nft):
        print("[xray-traffic-guard] warning: nft binary not found; relying on systemd disable", file=sys.stderr)
    else:
        ruleset = (
            f"add table inet {NFT_TABLE_NAME}\n"
            f"flush table inet {NFT_TABLE_NAME}\n"
            f"add chain inet {NFT_TABLE_NAME} input {{ type filter hook input priority 0; policy accept; }}\n"
            f"add rule inet {NFT_TABLE_NAME} input tcp dport 443 drop\n"
            f"add chain inet {NFT_TABLE_NAME} output {{ type filter hook output priority 0; policy accept; }}\n"
            f"add rule inet {NFT_TABLE_NAME} output tcp sport 443 drop\n"
        )
        nft_res = subprocess.run(
            [nft, "-f", "-"],
            input=ruleset,
            text=True,
            capture_output=True,
            check=False,
        )
        if nft_res.returncode != 0:
            print(f"[xray-traffic-guard] nft error: {nft_res.stderr.strip()}", file=sys.stderr)
        nft_ok = is_nft_blocking()

    if not xray_stopped or not nft_ok:
        print(
            f"[xray-traffic-guard] cap enforcement incomplete: "
            f"xray_stopped_and_disabled={xray_stopped}, nft_blocking={nft_ok}",
            file=sys.stderr,
        )
    return xray_stopped or nft_ok


def release_cap() -> bool:
    """Remove nftables tcp:443 block and re-enable/start xray."""
    nft = find_bin("nft", "/usr/sbin/nft")
    if os.path.exists(nft):
        subprocess.run(
            [nft, "delete", "table", "inet", NFT_TABLE_NAME],
            stderr=subprocess.DEVNULL,
            check=False,
        )
    systemctl = find_bin("systemctl", "/usr/bin/systemctl")
    res = subprocess.run(
        [systemctl, "enable", "--now", "xray"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        print(
            f"[xray-traffic-guard] systemctl enable --now xray failed: {res.stderr.strip()}",
            file=sys.stderr,
        )
    return is_xray_active() and is_xray_enabled() and (not is_nft_blocking())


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


def print_status(cfg: dict, state: dict, gcs_ok, checked_only: bool, tc_ok=None) -> None:
    used_gib = state["monthly_tx_bytes"] / (1024 ** 3)
    print(f"Billing Month (America/Los_Angeles): {state['month']}")
    tc_note = "" if tc_ok is None else f", applied={tc_ok}"
    print(f"Interface: {cfg['iface']} (tc limit: {cfg['rate_limit_mbps']} Mbps{tc_note})")
    print(f"Monthly TX: {used_gib:.4f} GiB / {cfg['limit_gib']} GiB")
    print(f"Capped: {state['capped']} (corrupt_recovery: {state.get('corrupt_recovery', False)})")
    print(f"Xray Active: {is_xray_active()} (Enabled: {is_xray_enabled()})")
    print(f"nftables TCP 443 Blocked: {is_nft_blocking()}")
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
        print(f"Xray Active: {is_xray_active()} (Enabled: {is_xray_enabled()})")
        print(f"nftables TCP 443 Blocked: {is_nft_blocking()}")
        return 2
    if state is None:
        print("State file not initialized yet.")
        print(f"Xray Active: {is_xray_active()} (Enabled: {is_xray_enabled()})")
        print(f"nftables TCP 443 Blocked: {is_nft_blocking()}")
        return 0
    print_status(cfg, state, gcs_ok=None, checked_only=True)
    return 0


def run_guard(cfg: dict, force_sync: bool = False, show_status: bool = False) -> int:
    lock_fd = acquire_lock(cfg["lock_file"], cfg["state_file"])
    try:
        now_ts = int(time.time())
        month = current_billing_month()
        cur_tx = read_tx_bytes(cfg["iface"])
        tc_ok = ensure_tc_rate_limit(cfg["iface"], cfg["rate_limit_mbps"])

        state, corrupt_err = load_state(cfg["state_file"])
        state_changed = False
        enforcement_failed = False

        if corrupt_err is not None:
            backup = backup_corrupt_state(cfg["state_file"], now_ts)
            print(
                f"[xray-traffic-guard] CORRUPT state.json ({corrupt_err}); "
                f"backed up to '{backup}' and failing CLOSED (capping xray).",
                file=sys.stderr,
            )
            state = {
                "month": month,
                "last_counter": cur_tx,
                "monthly_tx_bytes": cfg["limit_bytes"],
                "capped": True,
                "limit_gib": cfg["limit_gib"],
                "last_gcs_sync_ts": 0,
                "corrupt_recovery": True,
            }
            state_changed = True
        elif state is None:
            state = {
                "month": month,
                "last_counter": cur_tx,
                "monthly_tx_bytes": cur_tx,
                "capped": False,
                "limit_gib": cfg["limit_gib"],
                "last_gcs_sync_ts": 0,
                "corrupt_recovery": False,
            }
            state_changed = True
        else:
            prev_capped = bool(state["capped"])
            prev_limit = int(state["limit_gib"])
            last_counter = int(state["last_counter"])
            delta = cur_tx - last_counter if cur_tx >= last_counter else cur_tx

            if state["month"] != month:
                state = {
                    "month": month,
                    "last_counter": cur_tx,
                    "monthly_tx_bytes": delta,
                    "capped": False,
                    "limit_gib": cfg["limit_gib"],
                    "last_gcs_sync_ts": int(state.get("last_gcs_sync_ts", 0)),
                    "corrupt_recovery": False,
                }
                state_changed = True
                if prev_capped or (not is_xray_enabled()) or is_nft_blocking():
                    if state["monthly_tx_bytes"] < cfg["limit_bytes"]:
                        release_cap()
                        print(f"[xray-traffic-guard] New billing month {month}: re-enabled and resumed xray")
            else:
                state["last_counter"] = cur_tx
                state["monthly_tx_bytes"] = int(state["monthly_tx_bytes"]) + delta
                state["limit_gib"] = cfg["limit_gib"]
                if prev_limit != cfg["limit_gib"]:
                    state_changed = True

        used_gib = state["monthly_tx_bytes"] / (1024 ** 3)
        if state["monthly_tx_bytes"] >= cfg["limit_bytes"]:
            if not state["capped"]:
                state_changed = True
                print(
                    f"[xray-traffic-guard] LIMIT REACHED ({used_gib:.2f}/{cfg['limit_gib']} GiB "
                    f"in {month}): disabling xray and blocking tcp:443"
                )
            state["capped"] = True
            if not enforce_cap():
                enforcement_failed = True
        else:
            # Automatically uncap if user raised LIMIT_GIB above current monthly usage
            if state["capped"] or (not is_xray_enabled()) or is_nft_blocking():
                state["capped"] = False
                state["corrupt_recovery"] = False
                state_changed = True
                release_cap()
                print(
                    f"[xray-traffic-guard] Usage ({used_gib:.2f} GiB) below limit "
                    f"({cfg['limit_gib']} GiB): re-enabled and resumed xray"
                )

        # Persist state durably before any network call so counters and cap state
        # are never lost if GCS upload times out or the process is interrupted.
        save_state(cfg["state_file"], state)

        last_sync = int(state.get("last_gcs_sync_ts", 0))
        due_sync = (now_ts - last_sync) >= cfg["gcs_sync_interval_sec"]
        should_upload = force_sync or state_changed or due_sync

        gcs_ok = None
        if should_upload:
            gcs_ok = upload_state_to_gcs(cfg["gcs_bucket"], state)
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
        return 0
    finally:
        try:
            fcntl.flock(lock_fd.fileno(), fcntl.LOCK_UN)
        finally:
            lock_fd.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Xray monthly outbound TX guard")
    parser.add_argument("--config", default=DEFAULT_CONFIG_FILE, help="Path to config.env")
    parser.add_argument(
        "--status",
        action="store_true",
        help="Run a guard check with forced GCS sync and print status",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Read-only status display (no counter mutation, no xray/nft/tc changes, no GCS sync)",
    )
    parser.add_argument(
        "--force-sync",
        action="store_true",
        help="Force an immediate GCS state.json upload regardless of sync interval",
    )
    args = parser.parse_args()

    cfg = load_config(args.config)
    if args.check_only:
        return run_check_only(cfg)
    return run_guard(cfg, force_sync=(args.force_sync or args.status), show_status=args.status)


if __name__ == "__main__":
    sys.exit(main())
