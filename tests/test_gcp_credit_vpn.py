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
        rules = guard_l1.build_nft_ruleset([443, 24443], [8443])
        self.assertIn("priority -150", rules)
        self.assertIn("tcp dport 443 drop", rules)
        self.assertIn("tcp sport 443 drop", rules)
        self.assertIn("tcp dport 24443 drop", rules)
        self.assertIn("udp dport 8443 drop", rules)
        self.assertIn("udp sport 8443 drop", rules)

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
        self.assertIn(f'fingerprint: "{"a" * 64}"', providers_yaml)

        self.assertIn("proxy-providers:", remote_yaml)
        self.assertIn("proxy: DIRECT", remote_yaml)
        self.assertIn("expected-status: 204", remote_yaml)
        self.assertIn("DOMAIN,vpn-sub-example.a.run.app,DIRECT", remote_yaml)
        self.assertIn("IP-CIDR,198.51.100.10/32,DIRECT,no-resolve", remote_yaml)
        self.assertIn("IP-CIDR,203.0.113.20/32,DIRECT,no-resolve", remote_yaml)
        self.assertIn("- REJECT", remote_yaml)

        self.assertNotIn("proxy-providers:", offline_yaml)
        self.assertIn("GCP-Primary-Reality", offline_yaml)
        self.assertIn("GCP-Backup-US-Reality", offline_yaml)

    def test_ssrf_and_metadata_blocking_in_server_templates(self):
        xray_cfg = json.loads((REPO_ROOT / "assets/xray-config.template.json").read_text(encoding="utf-8"))
        rules = xray_cfg["routing"]["rules"]
        blocked_ips = set()
        blocked_domains = set()
        for rule in rules:
            if rule.get("outboundTag") == "block":
                blocked_ips.update(rule.get("ip", []))
                blocked_domains.update(rule.get("domain", []))
        for expected_ip in ("geoip:private", "100.64.0.0/10", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"):
            self.assertIn(expected_ip, blocked_ips)
        for expected_dom in ("full:metadata", "full:metadata.google.internal", "domain:google.internal", "domain:internal"):
            self.assertIn(expected_dom, blocked_domains)

        hy2_text = (REPO_ROOT / "assets/hysteria2-config.template.yaml").read_text(encoding="utf-8")
        for needle in (
            "reject(100.64.0.0/10)",
            "reject(169.254.0.0/16)",
            "reject(::1/128)",
            "reject(fe80::/10)",
            "reject(metadata)",
            "reject(suffix:google.internal)",
        ):
            self.assertIn(needle, hy2_text)


if __name__ == "__main__":
    unittest.main()
