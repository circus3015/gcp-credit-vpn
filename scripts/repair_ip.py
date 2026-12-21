#!/usr/bin/env python3
"""Blue-Green IP repair helper for gcp-credit-vpn (Google Cloud auth only).

Reads ~/.config/gcp-credit-vpn/deploy-state.json, reserves a fresh static IP on
each node's configured network tier (STANDARD or PREMIUM) before swapping,
verifies end-to-end proxy reachability from the user's direct network, updates
GCS profile & providers.yaml (with generation precondition) and local offline
YAML, releases the old IP (zero unattached IPv4 billing), and rolls back
automatically if all candidates fail.

Uses Python 3 stdlib + gcloud CLI only (macOS, Linux, and Windows compatible).
"""
import argparse
import datetime
import json
import os
import pathlib
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
ASSETS_DIR = REPO_ROOT / "assets"
if str(ASSETS_DIR) not in sys.path:
    sys.path.insert(0, str(ASSETS_DIR))

import render_clash  # noqa: E402

DEFAULT_STATE_FILE = pathlib.Path.home() / ".config" / "gcp-credit-vpn" / "deploy-state.json"
COMMON_PROXY_PORTS = (7890, 7897, 10808, 1087)
PROXY_ENV_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")


def derive_providers_url(state: dict) -> str:
    if state.get("providers_url"):
        return str(state["providers_url"])
    sub_url = str(state.get("sub_url", "")).strip()
    if not sub_url:
        raise ValueError("deploy-state.json missing both providers_url and sub_url")
    if sub_url.endswith("/providers.yaml"):
        return sub_url
    if "/" in sub_url.split("://", 1)[-1]:
        return sub_url.rsplit("/", 1)[0] + "/providers.yaml"
    return sub_url.rstrip("/") + "/providers.yaml"


def build_clash_nodes_from_state(state: dict) -> list[dict]:
    """Convert deploy-state.json nodes[] into render_clash.py node manifests."""
    clash_nodes: list[dict] = []
    for node in state.get("nodes", []):
        role = str(node.get("role", "primary"))
        label_prefix = "GCP-Primary" if role == "primary" else f"GCP-{role.capitalize()}"
        region = node.get("region", "")
        vless_name = node.get("vless_name") or (
            f"{label_prefix}-{region}-Reality" if region else f"{label_prefix}-Reality"
        )
        ip = str(node["observed_ip"]).strip()
        clash_nodes.append(
            {
                "name": vless_name,
                "type": "vless",
                "server": ip,
                "port": int(node.get("vless_port", 443)),
                "uuid": node["uuid"],
                "servername": node["servername"],
                "public_key": node["public_key"],
                "short_id": node["short_id"],
                "client_fingerprint": node.get("client_fingerprint", "chrome"),
            }
        )
        if node.get("hy2_port") and node.get("hy2_password") and node.get("hy2_fingerprint"):
            hy2_name = node.get("hy2_name") or (
                f"{label_prefix}-{region}-HY2" if region else f"{label_prefix}-HY2"
            )
            hy2_entry = {
                "name": hy2_name,
                "type": "hysteria2",
                "server": ip,
                "port": int(node["hy2_port"]),
                "password": node["hy2_password"],
                "obfs_password": node.get("hy2_obfs_password", ""),
                "sni": node.get("hy2_sni", ip),
                "fingerprint": node["hy2_fingerprint"],
            }
            clash_nodes.append(hy2_entry)
    return clash_nodes


def find_mihomo_binary(explicit_path: str = "") -> str:
    if explicit_path:
        return explicit_path if os.path.exists(explicit_path) else ""
    for candidate in ("mihomo", "verge-mihomo"):
        found = shutil.which(candidate)
        if found:
            return found
    mac_candidates = (
        "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo",
        "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha",
    )
    for path in mac_candidates:
        if os.path.exists(path):
            return path
    return ""


def _can_reach_google_api(proxy_url: str = "", timeout: float = 4.0) -> bool:
    handlers = [urllib.request.ProxyHandler({"https": proxy_url, "http": proxy_url} if proxy_url else {})]
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request("https://www.googleapis.com/discovery/v1/apis", method="HEAD")
    try:
        with opener.open(req, timeout=timeout) as resp:
            return 200 <= resp.status < 500
    except Exception:
        return False


def detect_gcloud_env(explicit_proxy: str = "") -> dict[str, str]:
    env = dict(os.environ)
    if explicit_proxy:
        env["HTTPS_PROXY"] = explicit_proxy
        env["HTTP_PROXY"] = explicit_proxy
        return env
    if _can_reach_google_api(""):
        return env
    for port in COMMON_PROXY_PORTS:
        proxy = f"http://127.0.0.1:{port}"
        if _can_reach_google_api(proxy):
            env["HTTPS_PROXY"] = proxy
            env["HTTP_PROXY"] = proxy
            return env
    return env


def _direct_env() -> dict[str, str]:
    env = dict(os.environ)
    for key in PROXY_ENV_KEYS:
        env.pop(key, None)
    return env


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def evaluate_probe_samples(
    rtts_ms: list[float],
    total_samples: int,
    max_loss_pct: float = 20.0,
    max_median_ms: float = 1500.0,
) -> tuple[bool, str]:
    """Evaluate multi-probe latency and loss quality for a candidate IP."""
    if total_samples <= 0 or not rtts_ms:
        return False, f"0/{total_samples} probes succeeded (loss=100.0%)"
    loss_pct = ((total_samples - len(rtts_ms)) / total_samples) * 100.0
    median_ms = statistics.median(rtts_ms)
    summary = f"{len(rtts_ms)}/{total_samples} ok (loss={loss_pct:.1f}%, median={median_ms:.0f}ms)"
    if loss_pct > max_loss_pct:
        return False, f"high probe loss: {summary}"
    if median_ms > max_median_ms:
        return False, f"high median latency: {summary}"
    return True, summary


def normalize_network_tier(raw_tier: str | None) -> str:
    tier = str(raw_tier or "STANDARD").strip().upper()
    if tier not in ("STANDARD", "PREMIUM"):
        raise ValueError(f"unsupported network_tier: {raw_tier!r} (expected STANDARD or PREMIUM)")
    return tier


def verify_candidate_ip_direct(
    candidate_ip: str,
    node_state: dict,
    mihomo_bin: str = "",
    timeout_sec: float = 12.0,
    samples: int = 5,
    max_loss_pct: float = 20.0,
    max_median_ms: float = 1500.0,
) -> tuple[bool, str]:
    """Verify reachability, loss, and latency of candidate_ip from the user's direct network."""
    if mihomo_bin:
        test_port = _pick_free_port()
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            vless_node = {
                "name": "Verify-Candidate",
                "type": "vless",
                "server": candidate_ip,
                "port": int(node_state.get("vless_port", 443)),
                "uuid": node_state["uuid"],
                "servername": node_state["servername"],
                "public_key": node_state["public_key"],
                "short_id": node_state["short_id"],
                "client_fingerprint": node_state.get("client_fingerprint", "chrome"),
            }
            proxies_yaml = render_clash.render_proxies_yaml_lines([vless_node])
            cfg = (
                f"mixed-port: {test_port}\n"
                "mode: rule\n"
                "ipv6: false\n"
                f"proxies:\n{proxies_yaml}\n"
                "proxy-groups:\n"
                '  - name: "Proxy"\n'
                "    type: select\n"
                "    proxies:\n"
                '      - "Verify-Candidate"\n'
                "rules:\n"
                "  - MATCH,Proxy\n"
            )
            cfg_path = d / "verify.yaml"
            cfg_path.write_text(cfg, encoding="utf-8")
            proc = subprocess.Popen(
                [mihomo_bin, "-d", str(d), "-f", str(cfg_path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=_direct_env(),
            )
            try:
                deadline = time.monotonic() + timeout_sec
                opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler(
                        {"http": f"http://127.0.0.1:{test_port}", "https": f"http://127.0.0.1:{test_port}"}
                    )
                )
                last_err = "mihomo startup timeout"
                # Wait for Mihomo listener & first warm-up 204
                ready = False
                while time.monotonic() < deadline:
                    try:
                        with opener.open("https://www.google.com/generate_204", timeout=4.0) as resp:
                            if resp.status == 204:
                                ready = True
                                break
                            last_err = f"unexpected HTTP status {resp.status}"
                    except Exception as exc:
                        last_err = str(exc)
                    time.sleep(0.4)
                if not ready:
                    return False, last_err

                # Run steady-state multi-sample quality probe to reject lossy/degraded IPs
                rtts_ms: list[float] = []
                for _ in range(samples):
                    t0 = time.perf_counter()
                    try:
                        with opener.open("https://www.google.com/generate_204", timeout=3.0) as resp:
                            if resp.status == 204:
                                rtts_ms.append((time.perf_counter() - t0) * 1000.0)
                    except Exception:
                        pass
                ok, detail = evaluate_probe_samples(
                    rtts_ms, samples, max_loss_pct=max_loss_pct, max_median_ms=max_median_ms
                )
                return ok, f"mihomo generate_204 {detail}"
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()

    # Fallback when no local Mihomo binary is installed: multi-sample direct TCP + TLS 1.3 handshake
    port = int(node_state.get("vless_port", 443))
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    rtts_ms: list[float] = []
    last_exc = ""
    per_probe_timeout = min(4.0, timeout_sec)
    for _ in range(samples):
        t0 = time.perf_counter()
        try:
            with socket.create_connection((candidate_ip, port), timeout=per_probe_timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=node_state["servername"]):
                    rtts_ms.append((time.perf_counter() - t0) * 1000.0)
        except Exception as exc:
            last_exc = str(exc)
    if not rtts_ms:
        return False, f"direct TLS 1.3 probe failed: {last_exc}"
    ok, detail = evaluate_probe_samples(
        rtts_ms, samples, max_loss_pct=max_loss_pct, max_median_ms=max_median_ms
    )
    if ok and statistics.median(rtts_ms) < 5.0:
        detail = f"{detail} (suspiciously low RTT; host TUN/fake-IP may be intercepting direct probes)"
    return ok, f"TLS 1.3 handshake {detail}"


def _run_gcloud(args: list[str], env: dict[str, str]) -> str:
    gcloud_bin = shutil.which("gcloud") or "gcloud"
    res = subprocess.run(
        [gcloud_bin] + args,
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"gcloud {' '.join(args[:4])} failed (rc={res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
        )
    return res.stdout.strip()


def _atomic_write(path: pathlib.Path, content: str, chmod_600: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as f:
            tmp_path = pathlib.Path(f.name)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        if chmod_600 and os.name != "nt":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def _select_target_node(state: dict, role: str, vm_name: str) -> dict:
    nodes = state.get("nodes", [])
    if not nodes:
        raise ValueError("no nodes recorded in deploy-state.json")
    for node in nodes:
        if vm_name and node.get("vm_name") == vm_name:
            return node
        if not vm_name and node.get("role") == role:
            return node
    raise ValueError(f"matching node not found (role={role!r}, vm_name={vm_name!r})")


def repair_node_ip(
    state_path: pathlib.Path,
    role: str = "primary",
    vm_name: str = "",
    max_attempts: int = 3,
    explicit_proxy: str = "",
    mihomo_bin: str = "",
    dry_run: bool = False,
    run_gcloud_fn=_run_gcloud,
    verify_fn=verify_candidate_ip_direct,
) -> dict:
    state = json.loads(state_path.read_text(encoding="utf-8"))
    target = _select_target_node(state, role=role, vm_name=vm_name)

    proj_id = state["project_id"]
    bucket = state["bucket"]
    profile_file = state["profile_file"]
    offline_file = pathlib.Path(state["offline_profile_file"]).expanduser()
    providers_url = derive_providers_url(state) if (state.get("providers_url") or state.get("sub_url")) else ""
    enable_failover = bool(state.get("enable_failover", False))
    use_providers = bool(state.get("use_providers", False))
    provider_proxy = str(state.get("provider_proxy", "DIRECT"))

    region = target["region"]
    zone = target["zone"]
    vm = target["vm_name"]
    old_ip_name = target["static_ip_name"]
    old_ip = target["observed_ip"]
    network_tier = normalize_network_tier(target.get("network_tier"))

    if dry_run:
        return {
            "dry_run": True,
            "project_id": proj_id,
            "vm_name": vm,
            "region": region,
            "zone": zone,
            "network_tier": network_tier,
            "old_ip_name": old_ip_name,
            "old_ip": old_ip,
            "max_attempts": max_attempts,
        }

    gcloud_env = detect_gcloud_env(explicit_proxy=explicit_proxy)
    resolved_mihomo = find_mihomo_binary(mihomo_bin)

    access_cfg = run_gcloud_fn(
        [
            "compute", "instances", "describe", vm,
            f"--project={proj_id}",
            f"--zone={zone}",
            "--format=value(networkInterfaces[0].accessConfigs[0].name)",
        ],
        gcloud_env,
    ) or "External NAT"

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%y%m%d%H%M%S")
    created_ip_names: list[str] = []
    failed_ip_names: list[str] = []
    chosen_ip_name = ""
    chosen_ip = ""
    verify_detail = ""
    committed = False
    swapped_to_candidate = False

    def _restore_old_ip() -> None:
        try:
            run_gcloud_fn(
                [
                    "compute", "instances", "delete-access-config", vm,
                    f"--project={proj_id}",
                    f"--zone={zone}",
                    f"--access-config-name={access_cfg}",
                    "--quiet",
                ],
                gcloud_env,
            )
        except Exception:
            pass
        run_gcloud_fn(
            [
                "compute", "instances", "add-access-config", vm,
                f"--project={proj_id}",
                f"--zone={zone}",
                f"--access-config-name={access_cfg}",
                f"--address={old_ip}",
                f"--network-tier={network_tier}",
                "--quiet",
            ],
            gcloud_env,
        )

    def _delete_ip_best_effort(ip_name: str) -> None:
        try:
            run_gcloud_fn(
                [
                    "compute", "addresses", "delete", ip_name,
                    f"--project={proj_id}",
                    f"--region={region}",
                    "--quiet",
                ],
                gcloud_env,
            )
        except Exception as exc:
            print(f"[repair_ip] warning: failed to delete address {ip_name}: {exc}", file=sys.stderr)

    try:
        for attempt in range(1, max_attempts + 1):
            cand_name = f"{vm}-ip-{stamp}-{attempt}"
            run_gcloud_fn(
                [
                    "compute", "addresses", "create", cand_name,
                    f"--project={proj_id}",
                    f"--region={region}",
                    f"--network-tier={network_tier}",
                    "--quiet",
                ],
                gcloud_env,
            )
            created_ip_names.append(cand_name)
            cand_ip = run_gcloud_fn(
                [
                    "compute", "addresses", "describe", cand_name,
                    f"--project={proj_id}",
                    f"--region={region}",
                    "--format=value(address)",
                ],
                gcloud_env,
            )
            run_gcloud_fn(
                [
                    "compute", "instances", "delete-access-config", vm,
                    f"--project={proj_id}",
                    f"--zone={zone}",
                    f"--access-config-name={access_cfg}",
                    "--quiet",
                ],
                gcloud_env,
            )
            swapped_to_candidate = True
            run_gcloud_fn(
                [
                    "compute", "instances", "add-access-config", vm,
                    f"--project={proj_id}",
                    f"--zone={zone}",
                    f"--access-config-name={access_cfg}",
                    f"--address={cand_ip}",
                    f"--network-tier={network_tier}",
                    "--quiet",
                ],
                gcloud_env,
            )

            ok, detail = verify_fn(cand_ip, target, resolved_mihomo)
            if ok:
                chosen_ip_name = cand_name
                chosen_ip = cand_ip
                verify_detail = detail
                break
            failed_ip_names.append(cand_name)

        if not chosen_ip:
            raise RuntimeError(
                f"all {max_attempts} candidate IPs failed direct verification; rolled back to {old_ip}"
            )

        # Update target node state & render updated Clash configs
        target["static_ip_name"] = chosen_ip_name
        target["observed_ip"] = chosen_ip
        if target.get("hy2_sni") == old_ip:
            target["hy2_sni"] = chosen_ip

        profile_tmpl = (ASSETS_DIR / "clash-profile.template.yaml").read_text(encoding="utf-8")
        providers_tmpl = (ASSETS_DIR / "clash-providers.template.yaml").read_text(encoding="utf-8")
        clash_nodes = build_clash_nodes_from_state(state)
        providers_yaml, remote_yaml, offline_yaml = render_clash.render_all(
            profile_template=profile_tmpl,
            providers_template=providers_tmpl,
            nodes=clash_nodes,
            providers_url=providers_url,
            provider_proxy=provider_proxy,
            enable_failover=enable_failover,
            use_providers=use_providers,
        )

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            p_file = td_path / "providers.yaml"
            r_file = td_path / profile_file
            p_file.write_text(providers_yaml, encoding="utf-8", newline="\n")
            r_file.write_text(remote_yaml, encoding="utf-8", newline="\n")

            gen = run_gcloud_fn(
                [
                    "storage", "objects", "describe", f"gs://{bucket}/providers.yaml",
                    f"--project={proj_id}",
                    "--format=value(generation)",
                ],
                gcloud_env,
            )
            cp_args = [
                "storage", "cp", str(p_file), f"gs://{bucket}/providers.yaml",
                f"--project={proj_id}",
                "--quiet",
            ]
            if gen:
                cp_args.append(f"--if-generation-match={gen}")
            run_gcloud_fn(cp_args, gcloud_env)
            run_gcloud_fn(
                [
                    "storage", "cp", str(r_file), f"gs://{bucket}/{profile_file}",
                    f"--project={proj_id}",
                    "--quiet",
                ],
                gcloud_env,
            )

        _atomic_write(offline_file, offline_yaml, chmod_600=True)
        _atomic_write(state_path, json.dumps(state, indent=2) + "\n", chmod_600=True)
        committed = True
    finally:
        if not committed:
            if swapped_to_candidate:
                try:
                    _restore_old_ip()
                except Exception as exc:
                    print(f"[repair_ip] warning: rollback to {old_ip} failed: {exc}", file=sys.stderr)
            for cand_name in created_ip_names:
                _delete_ip_best_effort(cand_name)

    for stale_name in [old_ip_name] + failed_ip_names:
        run_gcloud_fn(
            [
                "compute", "addresses", "delete", stale_name,
                f"--project={proj_id}",
                f"--region={region}",
                "--quiet",
            ],
            gcloud_env,
        )

    reserved_left = run_gcloud_fn(
        [
            "compute", "addresses", "list",
            f"--project={proj_id}",
            "--filter=status=RESERVED",
            "--format=value(name)",
        ],
        gcloud_env,
    )

    return {
        "dry_run": False,
        "project_id": proj_id,
        "vm_name": vm,
        "network_tier": network_tier,
        "old_ip": old_ip,
        "new_ip": chosen_ip,
        "new_ip_name": chosen_ip_name,
        "verify_detail": verify_detail,
        "unattached_reserved": [x for x in reserved_left.splitlines() if x.strip()],
        "offline_profile_file": str(offline_file),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Blue-Green IP repair helper for gcp-credit-vpn")
    parser.add_argument("--state-file", default=str(DEFAULT_STATE_FILE))
    parser.add_argument("--role", default="primary", help="Node role to repair (default: primary)")
    parser.add_argument("--vm", default="", help="Specific VM name to repair (overrides --role)")
    parser.add_argument("--max-attempts", type=int, default=3)
    parser.add_argument("--proxy", default="", help="Optional HTTP proxy URL for gcloud calls only")
    parser.add_argument("--mihomo-bin", default="", help="Optional path to mihomo / verge-mihomo")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    result = repair_node_ip(
        state_path=pathlib.Path(args.state_file).expanduser(),
        role=args.role,
        vm_name=args.vm,
        max_attempts=args.max_attempts,
        explicit_proxy=args.proxy,
        mihomo_bin=args.mihomo_bin,
        dry_run=args.dry_run,
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
