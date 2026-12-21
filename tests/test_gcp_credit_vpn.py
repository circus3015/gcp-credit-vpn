#!/usr/bin/env python3
"""Unit tests for gcp-credit-vpn L1 guard, split Cloud Run services, and Clash rendering."""
import base64
import datetime
import importlib.util
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock
from zoneinfo import ZoneInfo

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
BILLING_TZ = ZoneInfo("America/Los_Angeles")


def load_module(name: str, rel_path: str):
    path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


guard_l1 = load_module("xray_traffic_guard", "assets/xray-traffic-guard.py")
sub_app = load_module("cloudrun_sub_app", "assets/cloudrun-sub/app.py")
guard_app = load_module("cloudrun_guard_app", "assets/cloudrun-guard/app.py")
render_clash = load_module("render_clash", "assets/render_clash.py")
repair_ip = load_module("repair_ip", "scripts/repair_ip.py")
probe_regions = load_module("probe_regions", "scripts/probe_regions.py")


class TestL1TrafficGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _make_cfg(self, **overrides):
        cfg = {
            "node_role": "primary",
            "iface": "ens4",
            "gcs_bucket": "test-bucket",
            "state_object": "state-primary.json",
            "limit_gib": 100,
            "limit_bytes": 100 * (1024 ** 3),
            "rate_limit_mbps": 150,
            "tcp_ports": [443],
            "udp_ports": [8443],
            "proxy_services": ["xray", "hysteria-server"],
            "credit_expire_date": "2027-12-31",
            "expiry_buffer_days": 2,
            "gcs_sync_interval_sec": 300,
            "state_file": str(self.root / "state.json"),
            "init_marker": str(self.root / ".initialized"),
            "lock_file": str(self.root / "guard.lock"),
        }
        cfg.update(overrides)
        return cfg

    def test_build_nft_ruleset_covers_tcp_and_udp_before_established(self):
        rules = guard_l1.build_nft_ruleset([443, 24443], [8443, "20000-20049"])
        self.assertIn("priority -150", rules)
        self.assertIn("tcp dport 443 drop", rules)
        self.assertIn("tcp sport 443 drop", rules)
        self.assertIn("tcp dport 24443 drop", rules)
        self.assertIn("udp dport 8443 drop", rules)
        self.assertIn("udp sport 8443 drop", rules)
        self.assertIn("udp dport 20000-20049 drop", rules)
        self.assertIn("udp sport 20000-20049 drop", rules)

    def test_parse_port_list_supports_ranges_and_rejects_invalid(self):
        self.assertEqual(guard_l1.parse_port_list("8443, 20000-20049, 20000-20049"), [8443, "20000-20049"])
        self.assertEqual(guard_l1.parse_port_list("8443-8443"), [8443])
        with self.assertRaises(ValueError):
            guard_l1.parse_port_list("20050-20000")
        expanded, too_wide = guard_l1._expand_ports_for_conntrack([8443, "20000-20049"])
        self.assertFalse(too_wide)
        self.assertEqual(len(expanded), 51)
        self.assertEqual(expanded[0], 8443)
        self.assertEqual(expanded[-1], 20049)

    def test_first_boot_initializes_marker_and_state(self):
        cfg = self._make_cfg()
        now = datetime.datetime(2026, 12, 1, 10, 0, tzinfo=BILLING_TZ)
        with (
            mock.patch.object(guard_l1, "read_tx_bytes", return_value=1024),
            mock.patch.object(guard_l1, "ensure_tc_rate_limit", return_value=True),
            mock.patch.object(guard_l1, "is_service_enabled", return_value=True),
            mock.patch.object(guard_l1, "is_nft_blocking", return_value=False),
            mock.patch.object(guard_l1, "upload_state_to_gcs", return_value=True),
        ):
            rc = guard_l1.run_guard(cfg, boot_gate=True, now=now)
        self.assertEqual(rc, 0)
        self.assertTrue(pathlib.Path(cfg["init_marker"]).exists())
        state = json.loads(pathlib.Path(cfg["state_file"]).read_text(encoding="utf-8"))
        self.assertFalse(state["capped"])
        self.assertEqual(state["monthly_tx_bytes"], 1024)
        self.assertEqual(state["updated_at_ts"], int(now.timestamp()))

    def test_missing_state_on_initialized_host_fails_closed(self):
        cfg = self._make_cfg()
        pathlib.Path(cfg["init_marker"]).write_text("initialized_at=1\n", encoding="utf-8")
        now = datetime.datetime(2026, 12, 1, 10, 0, tzinfo=BILLING_TZ)
        with (
            mock.patch.object(guard_l1, "read_tx_bytes", return_value=2048),
            mock.patch.object(guard_l1, "ensure_tc_rate_limit", return_value=True),
            mock.patch.object(guard_l1, "enforce_cap", return_value=True) as cap_mock,
            mock.patch.object(guard_l1, "upload_state_to_gcs", return_value=True),
        ):
            rc = guard_l1.run_guard(cfg, boot_gate=True, now=now)
        self.assertEqual(rc, 1)
        cap_mock.assert_called_once_with(["xray", "hysteria-server"], [443], [8443])
        state = json.loads(pathlib.Path(cfg["state_file"]).read_text(encoding="utf-8"))
        self.assertTrue(state["capped"])
        self.assertEqual(state["cap_reason"], "missing_state")

    def test_tc_failure_fails_closed(self):
        cfg = self._make_cfg()
        now = datetime.datetime(2026, 12, 1, 10, 0, tzinfo=BILLING_TZ)
        with (
            mock.patch.object(guard_l1, "read_tx_bytes", return_value=1024),
            mock.patch.object(guard_l1, "ensure_tc_rate_limit", return_value=False),
            mock.patch.object(guard_l1, "enforce_cap", return_value=True) as cap_mock,
            mock.patch.object(guard_l1, "upload_state_to_gcs", return_value=True),
        ):
            rc = guard_l1.run_guard(cfg, boot_gate=True, now=now)
        self.assertEqual(rc, 1)
        cap_mock.assert_called_once()
        state = json.loads(pathlib.Path(cfg["state_file"]).read_text(encoding="utf-8"))
        self.assertTrue(state["capped"])
        self.assertEqual(state["cap_reason"], "tc_failed")

    def test_local_expiry_gate_fails_closed(self):
        cfg = self._make_cfg(credit_expire_date="2026-12-03", expiry_buffer_days=2)
        now = datetime.datetime(2026, 12, 1, 10, 0, tzinfo=BILLING_TZ)
        with (
            mock.patch.object(guard_l1, "read_tx_bytes", return_value=500),
            mock.patch.object(guard_l1, "ensure_tc_rate_limit", return_value=True),
            mock.patch.object(guard_l1, "enforce_cap", return_value=True) as cap_mock,
            mock.patch.object(guard_l1, "upload_state_to_gcs", return_value=True),
        ):
            rc = guard_l1.run_guard(cfg, boot_gate=True, now=now)
        self.assertEqual(rc, 1)
        cap_mock.assert_called_once()
        state = json.loads(pathlib.Path(cfg["state_file"]).read_text(encoding="utf-8"))
        self.assertTrue(state["capped"])
        self.assertIn("credit_expiring", state["cap_reason"])

    def test_corrupt_state_backed_up_and_fails_closed(self):
        cfg = self._make_cfg()
        pathlib.Path(cfg["state_file"]).write_text("{broken json", encoding="utf-8")
        now = datetime.datetime(2026, 12, 1, 10, 0, tzinfo=BILLING_TZ)
        with (
            mock.patch.object(guard_l1, "read_tx_bytes", return_value=500),
            mock.patch.object(guard_l1, "ensure_tc_rate_limit", return_value=True),
            mock.patch.object(guard_l1, "enforce_cap", return_value=True),
            mock.patch.object(guard_l1, "upload_state_to_gcs", return_value=True),
        ):
            rc = guard_l1.run_guard(cfg, now=now)
        self.assertEqual(rc, 0)
        backups = list(self.root.glob("state.json.corrupt.*"))
        self.assertEqual(len(backups), 1)
        state = json.loads(pathlib.Path(cfg["state_file"]).read_text(encoding="utf-8"))
        self.assertTrue(state["capped"])
        self.assertTrue(state["corrupt_recovery"])

    def test_tc_rate_matches_and_skips_redundant_replace(self):
        cake_out = "qdisc cake 8001: root refcnt 2 bandwidth 150Mbit besteffort flows ack-filter\n"
        tbf_fq_out = (
            "qdisc tbf 1: root refcnt 2 rate 150Mbit burst 256Kb lat 50ms\n"
            "qdisc fq 10: parent 1:1 limit 10000p\n"
        )
        bare_tbf_out = "qdisc tbf 1: root refcnt 2 rate 150Mbit burst 256Kb lat 50ms\n"

        self.assertTrue(guard_l1._tc_rate_matches(cake_out, 150))
        self.assertFalse(guard_l1._tc_rate_matches(cake_out, 80))
        self.assertTrue(guard_l1._tc_rate_matches(tbf_fq_out, 150))
        self.assertFalse(guard_l1._tc_rate_matches(bare_tbf_out, 150))

        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            return mock.Mock(returncode=0, stdout=cake_out, stderr="")

        with (
            mock.patch.object(guard_l1, "find_bin", return_value="/usr/sbin/tc"),
            mock.patch.object(guard_l1.os.path, "exists", return_value=True),
            mock.patch.object(guard_l1.subprocess, "run", side_effect=fake_run),
        ):
            self.assertTrue(guard_l1.ensure_tc_rate_limit("ens4", 150))
        # Only `tc qdisc show` should run; no destructive `replace` flush!
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1:3], ["qdisc", "show"])

    def test_tc_falls_back_to_tbf_plus_fq_when_cake_unavailable(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            if cmd[1:3] == ["qdisc", "show"]:
                return mock.Mock(returncode=0, stdout="qdisc fq 0: root\n", stderr="")
            if "cake" in cmd:
                return mock.Mock(returncode=2, stdout="", stderr="RTNETLINK answers: No such file or directory")
            return mock.Mock(returncode=0, stdout="", stderr="")

        with (
            mock.patch.object(guard_l1, "find_bin", return_value="/usr/sbin/tc"),
            mock.patch.object(guard_l1.os.path, "exists", return_value=True),
            mock.patch.object(guard_l1.subprocess, "run", side_effect=fake_run),
        ):
            self.assertTrue(guard_l1.ensure_tc_rate_limit("ens4", 150))
        self.assertEqual(len(calls), 4)
        self.assertIn("cake", calls[1])
        self.assertIn("tbf", calls[2])
        self.assertIn("fq", calls[3])


class TestCloudRunSub(unittest.TestCase):
    def test_aggregated_userinfo_sums_dual_nodes(self):
        now = datetime.datetime(2026, 12, 10, 12, 0, tzinfo=BILLING_TZ)
        s1 = json.dumps({"month": "2026-12", "monthly_tx_bytes": 1000, "limit_gib": 180}).encode()
        s2 = json.dumps({"month": "2026-12", "monthly_tx_bytes": 250, "limit_gib": 60}).encode()
        header = sub_app.build_aggregated_userinfo_header([s1, s2], now=now)
        self.assertIn("download=1250;", header)
        self.assertIn(f"total={240 * (1024 ** 3)};", header)

    def test_aggregated_userinfo_resets_prior_month(self):
        now = datetime.datetime(2026, 12, 1, 0, 5, tzinfo=BILLING_TZ)
        s1 = json.dumps({"month": "2026-11", "monthly_tx_bytes": 999999, "limit_gib": 100}).encode()
        header = sub_app.build_aggregated_userinfo_header([s1], now=now)
        self.assertIn("download=0;", header)

    def test_etag_matching(self):
        etag = sub_app.build_etag("providers.yaml", "1733000000", b"proxies: []")
        self.assertTrue(sub_app.etag_matches(etag, etag))
        self.assertTrue(sub_app.etag_matches(f"W/{etag}", etag))
        self.assertTrue(sub_app.etag_matches("*", etag))
        self.assertFalse(sub_app.etag_matches('"other"', etag))


class TestCloudRunGuard(unittest.TestCase):
    def setUp(self):
        self.orig = (
            guard_app.EXPECTED_BILLING_ACCOUNT_ID,
            guard_app.NET_BUDGET_ID,
            guard_app.GROSS_BUDGET_ID,
            guard_app.REQUIRE_COST_INTERVAL,
            guard_app.CREDIT_EXPIRE_DATE,
            guard_app.EXPIRY_BUFFER_DAYS,
        )
        guard_app.EXPECTED_BILLING_ACCOUNT_ID = "000000-111111-222222"
        guard_app.NET_BUDGET_ID = "net-budget-uuid"
        guard_app.GROSS_BUDGET_ID = "gross-budget-uuid"
        guard_app.REQUIRE_COST_INTERVAL = True
        guard_app.CREDIT_EXPIRE_DATE = "2027-01-15"
        guard_app.EXPIRY_BUFFER_DAYS = 2

    def tearDown(self):
        (
            guard_app.EXPECTED_BILLING_ACCOUNT_ID,
            guard_app.NET_BUDGET_ID,
            guard_app.GROSS_BUDGET_ID,
            guard_app.REQUIRE_COST_INTERVAL,
            guard_app.CREDIT_EXPIRE_DATE,
            guard_app.EXPIRY_BUFFER_DAYS,
        ) = self.orig

    def test_parse_pubsub_envelope_with_attributes(self):
        inner = {"costAmount": 0.0, "budgetAmount": 1.0, "costIntervalStart": "2026-12-01T08:00:00Z"}
        env = {
            "message": {
                "attributes": {
                    "billingAccountId": "000000-111111-222222",
                    "budgetId": "net-budget-uuid",
                },
                "data": base64.b64encode(json.dumps(inner).encode()).decode(),
            }
        }
        payload, attrs = guard_app.parse_pubsub_budget_envelope(json.dumps(env).encode())
        self.assertEqual(payload["costAmount"], 0.0)
        self.assertEqual(attrs["budgetId"], "net-budget-uuid")

    def test_rejects_mismatched_billing_account_and_missing_interval(self):
        now = datetime.datetime(2026, 12, 10, 12, 0, tzinfo=BILLING_TZ)
        should, reason = guard_app.evaluate_budget_action(
            {"costAmount": 5.0, "budgetAmount": 1.0, "costIntervalStart": "2026-12-01T08:00:00Z"},
            attributes={"billingAccountId": "WRONG-ACCT", "budgetId": "net-budget-uuid"},
            now=now,
        )
        self.assertFalse(should)
        self.assertIn("billing_account_mismatch", reason)

        should2, reason2 = guard_app.evaluate_budget_action(
            {"costAmount": 5.0, "budgetAmount": 1.0},
            attributes={"billingAccountId": "000000-111111-222222", "budgetId": "net-budget-uuid"},
            now=now,
        )
        self.assertFalse(should2)
        self.assertIn("missing_cost_interval_start", reason2)

    def test_triggers_on_exact_net_and_gross_budget_ids_and_ignores_stale(self):
        now = datetime.datetime(2026, 12, 10, 12, 0, tzinfo=BILLING_TZ)
        attrs_net = {"billingAccountId": "000000-111111-222222", "budgetId": "net-budget-uuid"}
        attrs_gross = {"billingAccountId": "000000-111111-222222", "budgetId": "gross-budget-uuid"}

        # Stale previous month ignored
        should, reason = guard_app.evaluate_budget_action(
            {"costAmount": 2.0, "budgetAmount": 1.0, "costIntervalStart": "2026-11-01T07:00:00Z"},
            attributes=attrs_net,
            now=now,
        )
        self.assertFalse(should)
        self.assertIn("stale_billing_interval", reason)

        # Current month net reached -> unlink
        should, _ = guard_app.evaluate_budget_action(
            {"costAmount": 1.0, "budgetAmount": 1.0, "costIntervalStart": "2026-12-01T08:00:00Z"},
            attributes=attrs_net,
            now=now,
        )
        self.assertTrue(should)

        # Current month gross 80% -> noop; 100% -> unlink
        should_80, _ = guard_app.evaluate_budget_action(
            {"costAmount": 28.8, "budgetAmount": 36.0, "alertThresholdExceeded": 0.8, "costIntervalStart": "2026-12-01T08:00:00Z"},
            attributes=attrs_gross,
            now=now,
        )
        self.assertFalse(should_80)

        should_100, _ = guard_app.evaluate_budget_action(
            {"costAmount": 36.0, "budgetAmount": 36.0, "alertThresholdExceeded": 1.0, "costIntervalStart": "2026-12-01T08:00:00Z"},
            attributes=attrs_gross,
            now=now,
        )
        self.assertTrue(should_100)

    def test_expiry_action_respects_buffer(self):
        should, _ = guard_app.evaluate_expiry_action(today=datetime.date(2027, 1, 12))
        self.assertFalse(should)
        should, details = guard_app.evaluate_expiry_action(today=datetime.date(2027, 1, 13))
        self.assertTrue(should)
        self.assertEqual(details["days_remaining"], 2)


class TestRenderClash(unittest.TestCase):
    def test_render_dual_region_plus_optional_hy2(self):
        profile_tmpl = (REPO_ROOT / "assets/clash-profile.template.yaml").read_text(encoding="utf-8")
        providers_tmpl = (REPO_ROOT / "assets/clash-providers.template.yaml").read_text(encoding="utf-8")
        nodes = [
            {
                "name": "GCP-Primary-Reality",
                "type": "vless",
                "server": "198.51.100.10",
                "port": 443,
                "uuid": "11111111-1111-1111-1111-111111111111",
                "servername": "target-a.example.com",
                "public_key": "PUBKEY_A",
                "short_id": "0123abcd4567ef89",
            },
            {
                "name": "GCP-Primary-HY2",
                "type": "hysteria2",
                "server": "198.51.100.10",
                "port": 8443,
                "ports": "20000-20049",
                "hop_interval": 30,
                "up": "80 mbps",
                "down": "80 mbps",
                "password": "secret-hy2-password",
                "obfs_password": "secret-obfs-password",
                "sni": "198.51.100.10",
                "fingerprint": "a" * 64,
            },
            {
                "name": "GCP-Backup-US-Reality",
                "type": "vless",
                "server": "203.0.113.20",
                "port": 443,
                "uuid": "22222222-2222-2222-2222-222222222222",
                "servername": "target-b.example.net",
                "public_key": "PUBKEY_B",
                "short_id": "00001234e5678900",
            },
        ]
        providers_yaml, remote_yaml, offline_yaml = render_clash.render_all(
            profile_template=profile_tmpl,
            providers_template=providers_tmpl,
            nodes=nodes,
            providers_url="https://vpn-sub-example.a.run.app/tok/providers.yaml",
        )
        for text in (providers_yaml, remote_yaml, offline_yaml):
            self.assertNotIn("__", text)

        self.assertIn('short-id: "00001234e5678900"', providers_yaml)
        self.assertIn("support-x25519mlkem768: true", providers_yaml)
        self.assertIn("skip-cert-verify: false", providers_yaml)
        # Never emit Brutal CC rates or UDP port hopping on GCP (prevents UDP flood DoS false positives)
        self.assertNotIn("ports:", providers_yaml)
        self.assertNotIn("hop-interval:", providers_yaml)
        self.assertNotIn("up:", providers_yaml)
        self.assertNotIn("down:", providers_yaml)
        self.assertIn(f'fingerprint: "{"a" * 64}"', providers_yaml)

        self.assertIn("tfo: true", providers_yaml)
        self.assertIn("fast-open: true", providers_yaml)
        self.assertIn("disable-mtu-discovery: false", providers_yaml)
        self.assertIn("unified-delay: true", remote_yaml)
        self.assertIn("tcp-concurrent: true", remote_yaml)
        self.assertIn("keep-alive-idle: 15", remote_yaml)
        self.assertIn("store-fake-ip: true", remote_yaml)
        self.assertIn("cache-algorithm: arc", remote_yaml)
        self.assertIn("direct-nameserver-follow-policy: true", remote_yaml)
        # Keep sniffer disabled by default so fake-ip-filter, Tailscale, LAN & split-horizon DNS never break
        self.assertNotIn("sniffer:", remote_yaml)

        # Default mode: self-contained remote profile (no proxy-providers deadlock) + single visible Proxy group
        self.assertNotIn("proxy-providers:", remote_yaml)
        self.assertNotIn("DOMAIN,vpn-sub-example.a.run.app,DIRECT", remote_yaml)
        self.assertNotIn("DOMAIN,vpn-sub-example.a.run.app,DIRECT", offline_yaml)
        self.assertIn("IP-CIDR,198.51.100.10/32,DIRECT,no-resolve", remote_yaml)
        self.assertIn("IP-CIDR,203.0.113.20/32,DIRECT,no-resolve", remote_yaml)
        self.assertNotIn("Auto-Failover", remote_yaml)
        self.assertNotIn("Manual-Select", remote_yaml)
        self.assertNotIn("type: fallback", remote_yaml)
        expected_self_contained_groups = (
            'proxy-groups:\n  - name: "Proxy"\n    type: select\n    proxies:\n      - "auto"\n      - "GCP-Primary-Reality"\n      - "GCP-Primary-HY2"\n      - "GCP-Backup-US-Reality"\n      - REJECT\n\n  - name: "auto"\n    type: url-test\n    hidden: true\n    url: "https://www.gstatic.com/generate_204"\n    interval: 60\n    timeout: 2000\n    tolerance: 30\n    expected-status: 204\n    max-failed-times: 2\n    lazy: true\n    proxies:\n      - "GCP-Primary-Reality"\n      - "GCP-Backup-US-Reality"'
        )
        self.assertIn(f"{expected_self_contained_groups}\n\nrules:", remote_yaml)
        self.assertIn("GEOSITE,geolocation-!cn,Proxy", remote_yaml)
        self.assertIn("MATCH,Proxy", remote_yaml)

        self.assertNotIn("proxy-providers:", offline_yaml)
        self.assertNotIn("Auto-Failover", offline_yaml)
        self.assertNotIn("Manual-Select", offline_yaml)
        self.assertIn("GCP-Primary-Reality", offline_yaml)
        self.assertIn("GCP-Backup-US-Reality", offline_yaml)
        self.assertIn(expected_self_contained_groups, offline_yaml)

    def test_render_opt_in_proxy_providers_mode(self):
        profile_tmpl = (REPO_ROOT / "assets/clash-profile.template.yaml").read_text(encoding="utf-8")
        providers_tmpl = (REPO_ROOT / "assets/clash-providers.template.yaml").read_text(encoding="utf-8")
        nodes = [
            {
                "name": "GCP-Primary-Reality",
                "type": "vless",
                "server": "198.51.100.10",
                "port": 443,
                "uuid": "11111111-1111-1111-1111-111111111111",
                "servername": "target-a.example.com",
                "public_key": "PUBKEY_A",
                "short_id": "0123abcd4567ef89",
            },
        ]
        _, remote_yaml, offline_yaml = render_clash.render_all(
            profile_template=profile_tmpl,
            providers_template=providers_tmpl,
            nodes=nodes,
            providers_url="https://vpn-sub-example.a.run.app/tok/providers.yaml",
            use_providers=True,
        )
        self.assertIn("proxy-providers:", remote_yaml)
        self.assertIn("proxy: DIRECT", remote_yaml)
        self.assertIn("expected-status: 204", remote_yaml)
        self.assertIn("interval: 60", remote_yaml)
        self.assertIn("timeout: 2000", remote_yaml)
        self.assertIn("max-failed-times: 2", remote_yaml)
        self.assertNotIn("DOMAIN,vpn-sub-example.a.run.app,DIRECT", remote_yaml)
        self.assertIn(
            'proxy-groups:\n  - name: "Proxy"\n    type: select\n    proxies:\n      - "auto"\n    use:\n      - gcp-nodes\n\n  - name: "auto"\n    type: url-test\n    hidden: true\n    url: "https://www.gstatic.com/generate_204"\n    interval: 60\n    timeout: 2000\n    tolerance: 30\n    expected-status: 204\n    max-failed-times: 2\n    lazy: true\n    use:\n      - gcp-nodes\n\nrules:',
            remote_yaml,
        )
        self.assertNotIn("proxy-providers:", offline_yaml)
        with self.assertRaises(ValueError):
            render_clash.render_all(
                profile_template=profile_tmpl,
                providers_template=providers_tmpl,
                nodes=nodes,
                providers_url="",
                use_providers=True,
            )

    def test_render_opt_in_failover_groups(self):
        profile_tmpl = (REPO_ROOT / "assets/clash-profile.template.yaml").read_text(encoding="utf-8")
        providers_tmpl = (REPO_ROOT / "assets/clash-providers.template.yaml").read_text(encoding="utf-8")
        nodes = [
            {
                "name": "GCP-Primary-Reality",
                "type": "vless",
                "server": "198.51.100.10",
                "port": 443,
                "uuid": "11111111-1111-1111-1111-111111111111",
                "servername": "target-a.example.com",
                "public_key": "PUBKEY_A",
                "short_id": "0123abcd4567ef89",
            },
            {
                "name": "GCP-Backup-US-Reality",
                "type": "vless",
                "server": "203.0.113.20",
                "port": 443,
                "uuid": "22222222-2222-2222-2222-222222222222",
                "servername": "target-b.example.net",
                "public_key": "PUBKEY_B",
                "short_id": "00001234e5678900",
            },
        ]
        _, remote_yaml, offline_yaml = render_clash.render_all(
            profile_template=profile_tmpl,
            providers_template=providers_tmpl,
            nodes=nodes,
            providers_url="https://vpn-sub-example.a.run.app/tok/providers.yaml",
            enable_failover=True,
        )
        for text in (remote_yaml, offline_yaml):
            self.assertNotIn("__", text)
            self.assertIn('- "Auto-Failover"', text)
            self.assertIn('- "Manual-Select"', text)
            self.assertIn("type: fallback", text)
            self.assertIn("- REJECT", text)

    def test_ssrf_and_metadata_blocking_in_server_templates(self):
        xray_cfg = json.loads((REPO_ROOT / "assets/xray-config.template.json").read_text(encoding="utf-8"))
        rules = xray_cfg["routing"]["rules"]
        blocked_ips = set()
        blocked_domains = set()
        blocked_net_ports = []
        for rule in rules:
            if rule.get("outboundTag") == "block":
                blocked_ips.update(rule.get("ip", []))
                blocked_domains.update(rule.get("domain", []))
                if rule.get("network") and rule.get("port"):
                    blocked_net_ports.append((rule["network"], str(rule["port"])))
        for expected_ip in ("geoip:private", "100.64.0.0/10", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"):
            self.assertIn(expected_ip, blocked_ips)
        for expected_dom in ("full:metadata", "full:metadata.google.internal", "domain:google.internal", "domain:internal"):
            self.assertIn(expected_dom, blocked_domains)
        self.assertIn(("tcp", "25"), blocked_net_ports)
        self.assertTrue(
            any(net == "udp" and "1900" in ports and "11211" in ports for net, ports in blocked_net_ports),
            f"expected UDP amplification ports blocked, got {blocked_net_ports}",
        )

        hy2_text = (REPO_ROOT / "assets/hysteria2-config.template.yaml").read_text(encoding="utf-8")
        self.assertIn("ignoreClientBandwidth: true", hy2_text)
        self.assertNotIn("ignoreClientBandwidth: false", hy2_text)
        self.assertFalse((REPO_ROOT / "assets/hysteria-porthop.nft.template").exists())
        for needle in (
            "reject(100.64.0.0/10)",
            "reject(169.254.0.0/16)",
            "reject(::1/128)",
            "reject(fe80::/10)",
            "reject(metadata)",
            "reject(suffix:google.internal)",
            "disablePathMTUDiscovery: false",
            "mode: 4",
        ):
            self.assertIn(needle, hy2_text)

        # Verify server-side Xray & kernel sysctl performance tuning
        self.assertEqual(xray_cfg["outbounds"][0]["streamSettings"]["sockopt"]["domainStrategy"], "UseIPv4")
        self.assertTrue(xray_cfg["inbounds"][0]["streamSettings"]["sockopt"]["tcpFastOpen"])
        self.assertTrue(xray_cfg["inbounds"][0]["streamSettings"]["sockopt"]["tcpNoDelay"])
        self.assertEqual(xray_cfg["inbounds"][0]["streamSettings"]["sockopt"]["tcpCongestion"], "bbr")
        self.assertEqual(xray_cfg["inbounds"][0]["streamSettings"]["realitySettings"]["maxTimeDiff"], 60000)
        self.assertIn("levels", xray_cfg["policy"])

        sysctl_text = (REPO_ROOT / "assets/99-vpn-net.conf").read_text(encoding="utf-8")
        for needle in (
            "net.core.default_qdisc = fq",
            "net.ipv4.tcp_congestion_control = bbr",
            "net.ipv4.tcp_slow_start_after_idle = 0",
            "net.ipv4.tcp_fastopen = 3",
            "net.ipv4.tcp_mtu_probing = 1",
            "net.ipv4.tcp_notsent_lowat = 16384",
            "net.ipv4.tcp_rmem =",
            "net.ipv4.tcp_wmem =",
        ):
            self.assertIn(needle, sysctl_text)


class TestRepairIp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.state_path = self.root / "deploy-state.json"
        self.offline_path = self.root / "offline-vpn.yaml"
        self.state = {
            "project_id": "personal-vpn-test123",
            "bucket": "vpn-bucket-test123",
            "profile_file": "vpn-test.yaml",
            "offline_profile_file": str(self.offline_path),
            "sub_url": "https://vpn-sub-test.a.run.app/tok123/vpn-test.yaml",
            "providers_url": "https://vpn-sub-test.a.run.app/tok123/providers.yaml",
            "enable_failover": False,
            "nodes": [
                {
                    "role": "primary",
                    "vm_name": "vpn-primary",
                    "region": "asia-east2",
                    "zone": "asia-east2-a",
                    "static_ip_name": "vpn-primary-ip-old",
                    "observed_ip": "198.51.100.10",
                    "vless_port": 443,
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "servername": "target-a.example.com",
                    "public_key": "PUBKEY_A",
                    "short_id": "0123abcd4567ef89",
                    "hy2_port": 8443,
                    "hy2_hop_range": "20000-20049",
                    "hy2_hop_interval": 30,
                    "hy2_max_mbps": 80,
                    "hy2_password": "hy2-pass",
                    "hy2_obfs_password": "hy2-obfs",
                    "hy2_sni": "198.51.100.10",
                    "hy2_fingerprint": "a" * 64,
                },
                {
                    "role": "backup",
                    "vm_name": "vpn-backup",
                    "region": "us-west1",
                    "zone": "us-west1-a",
                    "static_ip_name": "vpn-backup-ip",
                    "observed_ip": "203.0.113.20",
                    "vless_port": 443,
                    "uuid": "22222222-2222-2222-2222-222222222222",
                    "servername": "target-b.example.net",
                    "public_key": "PUBKEY_B",
                    "short_id": "00001234e5678900",
                },
            ],
        }
        self.state_path.write_text(json.dumps(self.state), encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_blue_green_repair_retries_verifies_updates_and_cleans_old_ips(self):
        calls = []
        created_ips = iter(["198.51.100.88", "198.51.100.99"])

        def fake_gcloud(args, env):
            calls.append(args)
            if args[:3] == ["compute", "instances", "describe"]:
                return "External NAT"
            if args[:3] == ["compute", "addresses", "describe"]:
                return next(created_ips)
            if args[:3] == ["storage", "objects", "describe"]:
                return "42"
            if args[:3] == ["compute", "addresses", "list"]:
                return ""
            return ""

        verify_attempts = []

        def fake_verify(cand_ip, target, mihomo_bin):
            verify_attempts.append(cand_ip)
            return (cand_ip == "198.51.100.99", "ok" if cand_ip == "198.51.100.99" else "blocked")

        with mock.patch.object(repair_ip, "detect_gcloud_env", return_value={}):
            res = repair_ip.repair_node_ip(
                state_path=self.state_path,
                role="primary",
                max_attempts=3,
                run_gcloud_fn=fake_gcloud,
                verify_fn=fake_verify,
            )

        self.assertEqual(verify_attempts, ["198.51.100.88", "198.51.100.99"])
        self.assertEqual(res["old_ip"], "198.51.100.10")
        self.assertEqual(res["new_ip"], "198.51.100.99")
        self.assertEqual(res["unattached_reserved"], [])

        # Every address create & add-access-config MUST stay on STANDARD tier
        for cmd in calls:
            if cmd[:3] in (["compute", "addresses", "create"], ["compute", "instances", "add-access-config"]):
                self.assertIn("--network-tier=STANDARD", cmd)

        # Conditional GCS upload used generation 42
        cp_cmds = [c for c in calls if c[:2] == ["storage", "cp"] and "providers.yaml" in c[3]]
        self.assertEqual(len(cp_cmds), 1)
        self.assertIn("--if-generation-match=42", cp_cmds[0])

        # Both old IP and failed candidate 1 were deleted
        deleted_names = [c[3] for c in calls if c[:3] == ["compute", "addresses", "delete"]]
        self.assertIn("vpn-primary-ip-old", deleted_names)
        self.assertEqual(len(deleted_names), 2)

        # Updated offline profile, uploaded remote profile & persisted state reflect new IP
        offline_text = self.offline_path.read_text(encoding="utf-8")
        self.assertIn("198.51.100.99", offline_text)
        self.assertNotIn("198.51.100.10", offline_text)
        self.assertNotIn("proxy-providers:", offline_text)
        self.assertNotIn("ports:", offline_text)
        self.assertNotIn("hop-interval:", offline_text)
        self.assertNotIn("up:", offline_text)

        remote_cp = [c for c in calls if c[:2] == ["storage", "cp"] and "vpn-test.yaml" in c[3]]
        self.assertEqual(len(remote_cp), 1)

        updated_state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(updated_state["nodes"][0]["observed_ip"], "198.51.100.99")
        self.assertEqual(updated_state["nodes"][0]["hy2_sni"], "198.51.100.99")

    def test_blue_green_repair_rolls_back_and_cleans_up_when_all_attempts_fail(self):
        calls = []
        created_ips = iter(["198.51.100.71", "198.51.100.72"])

        def fake_gcloud(args, env):
            calls.append(args)
            if args[:3] == ["compute", "instances", "describe"]:
                return "External NAT"
            if args[:3] == ["compute", "addresses", "describe"]:
                return next(created_ips)
            return ""

        with mock.patch.object(repair_ip, "detect_gcloud_env", return_value={}):
            with self.assertRaises(RuntimeError):
                repair_ip.repair_node_ip(
                    state_path=self.state_path,
                    role="primary",
                    max_attempts=2,
                    run_gcloud_fn=fake_gcloud,
                    verify_fn=lambda ip, t, m: (False, "blocked"),
                )

        add_cmds = [c for c in calls if c[:3] == ["compute", "instances", "add-access-config"]]
        self.assertIn("--address=198.51.100.10", add_cmds[-1])
        self.assertIn("--network-tier=STANDARD", add_cmds[-1])

        deleted_names = [c[3] for c in calls if c[:3] == ["compute", "addresses", "delete"]]
        self.assertEqual(len(deleted_names), 2)
        self.assertNotIn("vpn-primary-ip-old", deleted_names)
        unchanged = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(unchanged["nodes"][0]["observed_ip"], "198.51.100.10")

    def test_blue_green_repair_cleans_candidate_ip_on_gcs_upload_failure(self):
        calls = []

        def fake_gcloud(args, env):
            calls.append(args)
            if args[:3] == ["compute", "instances", "describe"]:
                return "External NAT"
            if args[:3] == ["compute", "addresses", "describe"]:
                return "198.51.100.99"
            if args[:2] == ["storage", "cp"]:
                raise RuntimeError("transient GCS error")
            return ""

        with mock.patch.object(repair_ip, "detect_gcloud_env", return_value={}):
            with self.assertRaises(RuntimeError):
                repair_ip.repair_node_ip(
                    state_path=self.state_path,
                    role="primary",
                    max_attempts=1,
                    run_gcloud_fn=fake_gcloud,
                    verify_fn=lambda ip, t, m: (True, "ok"),
                )

        add_cmds = [c for c in calls if c[:3] == ["compute", "instances", "add-access-config"]]
        self.assertIn("--address=198.51.100.10", add_cmds[-1])
        deleted_names = [c[3] for c in calls if c[:3] == ["compute", "addresses", "delete"]]
        self.assertEqual(len(deleted_names), 1)
        self.assertNotIn("vpn-primary-ip-old", deleted_names)

    def test_evaluate_probe_samples_rejects_high_loss_and_high_latency(self):
        ok, detail = repair_ip.evaluate_probe_samples([45.0, 50.0, 52.0, 48.0, 49.0], 5)
        self.assertTrue(ok)
        self.assertIn("loss=0.0%", detail)

        # 40% loss -> rejected
        ok_loss, detail_loss = repair_ip.evaluate_probe_samples([50.0, 55.0, 52.0], 5, max_loss_pct=20.0)
        self.assertFalse(ok_loss)
        self.assertIn("high probe loss", detail_loss)

        # High median latency -> rejected
        ok_lat, detail_lat = repair_ip.evaluate_probe_samples([1800.0, 1900.0, 1850.0, 1820.0, 1810.0], 5)
        self.assertFalse(ok_lat)
        self.assertIn("high median latency", detail_lat)

    def test_blue_green_repair_preserves_premium_tier_and_rejects_invalid_tier(self):
        self.state["nodes"][0]["network_tier"] = "PREMIUM"
        self.state_path.write_text(json.dumps(self.state), encoding="utf-8")
        calls = []

        def fake_gcloud(args, env):
            calls.append(args)
            if args[:3] == ["compute", "instances", "describe"]:
                return "External NAT"
            if args[:3] == ["compute", "addresses", "describe"]:
                return "198.51.100.77"
            if args[:3] == ["storage", "objects", "describe"]:
                return "7"
            if args[:3] == ["compute", "addresses", "list"]:
                return ""
            return ""

        with mock.patch.object(repair_ip, "detect_gcloud_env", return_value={}):
            res = repair_ip.repair_node_ip(
                state_path=self.state_path,
                role="primary",
                max_attempts=1,
                run_gcloud_fn=fake_gcloud,
                verify_fn=lambda ip, t, m: (True, "ok"),
            )

        self.assertEqual(res["network_tier"], "PREMIUM")
        for cmd in calls:
            if cmd[:3] in (["compute", "addresses", "create"], ["compute", "instances", "add-access-config"]):
                self.assertIn("--network-tier=PREMIUM", cmd)

        self.state["nodes"][0]["network_tier"] = "GOLD"
        self.state_path.write_text(json.dumps(self.state), encoding="utf-8")
        with self.assertRaises(ValueError):
            repair_ip.repair_node_ip(state_path=self.state_path, role="primary", dry_run=True)


class TestProbeRegions(unittest.TestCase):
    def test_rank_regions_prefers_low_loss_and_low_latency(self):
        fake_regions = (
            {"region": "asia-east2", "label": "Hong Kong", "url": "https://hk.example"},
            {"region": "asia-northeast1", "label": "Tokyo", "url": "https://jp.example"},
            {"region": "asia-southeast1", "label": "Singapore", "url": "https://sg.example"},
        )
        # HK has lower RTT when it succeeds, but 50% loss -> Tokyo (0% loss, 70ms) must win!
        series = {
            "https://hk.example": iter([50.0, 40.0, None, 42.0, None, 41.0, None]),
            "https://jp.example": iter([80.0, 70.0, 72.0, 69.0, 71.0, 70.0, 73.0]),
            "https://sg.example": iter([None, None, None, None, None, None, None]),
        }

        ranked = probe_regions.rank_regions(
            regions=fake_regions,
            samples=6,
            probe_fn=lambda url, timeout: next(series[url]),
        )
        self.assertEqual([r["region"] for r in ranked], ["asia-northeast1", "asia-east2", "asia-southeast1"])
        self.assertEqual(ranked[0]["loss_pct"], 0.0)
        self.assertEqual(ranked[1]["loss_pct"], 50.0)
        self.assertFalse(ranked[2]["reachable"])

    def test_main_prints_cloud_run_filter_note_when_all_unreachable(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout

        unreach = [
            {
                "region": "asia-east1",
                "label": "Taiwan",
                "ok": 0,
                "samples": 6,
                "loss_pct": 100.0,
                "median_ms": None,
                "p95_ms": None,
                "jitter_ms": None,
                "score": float("inf"),
                "reachable": False,
            }
        ]
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(probe_regions, "rank_regions", return_value=unreach),
            mock.patch.object(sys, "argv", ["probe_regions.py", "--asia-only"]),
            redirect_stdout(out_buf),
            redirect_stderr(err_buf),
        ):
            rc = probe_regions.main()
        self.assertEqual(rc, 0)
        self.assertIn("UNREACH", out_buf.getvalue())
        self.assertIn("*.a.run.app", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
