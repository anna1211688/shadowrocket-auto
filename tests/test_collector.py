import base64
import json
import socket
import urllib.parse
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from scripts import collector
from scripts import publication_guard


class SubscriptionParsingTests(unittest.TestCase):
    def test_decodes_base64_subscription(self):
        payload = "vless://user@example.com:443#edge"
        encoded = base64.b64encode(payload.encode()).decode()
        self.assertEqual(collector.decode_subscription(encoded), [payload])

    def test_parses_vless_endpoint(self):
        self.assertEqual(
            collector.get_endpoint("vless://uuid@example.com:443?encryption=none#Tokyo"),
            ("vless", "example.com", 443),
        )

    def test_parses_vmess_endpoint(self):
        config = {"add": "example.com", "port": "8443", "id": "uuid"}
        encoded = base64.urlsafe_b64encode(json.dumps(config).encode()).decode()
        self.assertEqual(
            collector.get_endpoint(f"vmess://{encoded}"),
            ("vmess", "example.com", 8443),
        )


class DeduplicationTests(unittest.TestCase):
    def test_ignores_node_name_fragment(self):
        first = "vless://uuid@example.com:443?type=ws&security=tls#Tokyo"
        second = "vless://uuid@example.com:443?security=tls&type=ws#Osaka"
        self.assertEqual(collector.get_dedup_key(first), collector.get_dedup_key(second))

    def test_preserves_different_credentials(self):
        first = "vless://uuid-one@example.com:443?type=ws#A"
        second = "vless://uuid-two@example.com:443?type=ws#B"
        self.assertNotEqual(collector.get_dedup_key(first), collector.get_dedup_key(second))

    def test_preserves_different_transport_parameters(self):
        first = "trojan://secret@example.com:443?type=ws#A"
        second = "trojan://secret@example.com:443?type=tcp#B"
        self.assertNotEqual(collector.get_dedup_key(first), collector.get_dedup_key(second))


class PublicAddressValidationTests(unittest.TestCase):
    @patch("scripts.collector.socket.getaddrinfo")
    @patch("scripts.collector.subprocess.run")
    def test_rejects_domain_resolving_to_loopback(self, mocked_run, mocked_getaddrinfo):
        mocked_run.return_value = type("Result", (), {"returncode": 0, "stdout": "127.0.0.1 STREAM internal.example\n"})()
        self.assertEqual(collector.resolve_public_addresses("internal.example"), [])

    @patch("scripts.collector.socket.getaddrinfo")
    @patch("scripts.collector.subprocess.run")
    def test_accepts_domain_resolving_to_public_ip(self, mocked_run, mocked_getaddrinfo):
        expected = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0))]
        mocked_run.return_value = type("Result", (), {"returncode": 0, "stdout": "8.8.8.8 STREAM dns.example\n"})()
        mocked_getaddrinfo.return_value = expected
        self.assertEqual(collector.resolve_public_addresses("dns.example"), expected)

    @patch("scripts.collector.subprocess.run")
    def test_rejects_malformed_dns_names_before_lookup(self, mocked_run):
        for host in ("-f.example", "bad..example", "bad_name.example", "name;id.example"):
            self.assertEqual(collector.resolve_public_addresses(host), [])
        mocked_run.assert_not_called()

    @patch("scripts.collector.subprocess.run")
    def test_rejects_mixed_public_and_private_dns_answers(self, mocked_run):
        mocked_run.return_value = type("Result", (), {"returncode": 0, "stdout": "8.8.8.8 STREAM mixed.example\n10.0.0.5 STREAM mixed.example\n"})()
        self.assertEqual(collector.resolve_public_addresses("mixed.example"), [])

    def test_rejects_private_ip_literal(self):
        self.assertEqual(collector.resolve_public_addresses("192.168.1.10"), [])

    def test_accepts_public_ip_literal(self):
        self.assertTrue(collector.resolve_public_addresses("8.8.8.8"))



class RegionAndQualityReportTests(unittest.TestCase):
    def test_infers_japan_from_node_remark(self):
        self.assertEqual(
            collector.infer_region("vless://uuid@example.com:443#Tokyo-01"),
            "JP",
        )

    def test_infers_hong_kong_from_chinese_remark(self):
        self.assertEqual(
            collector.infer_region("trojan://secret@example.com:443#香港中转"),
            "HK",
        )

    def test_unknown_region_is_other(self):
        self.assertEqual(
            collector.infer_region("vless://uuid@example.com:443#node-01"),
            "OTHER",
        )

    def test_domain_is_deferred_to_connection_time_validation(self):
        with patch("scripts.collector.subprocess.run") as mocked:
            self.assertTrue(collector.is_public_ip("node.example"))
            mocked.assert_not_called()

    def test_report_aggregates_without_node_addresses(self):
        import json
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / "quality_report.json"
            with patch.object(collector, "QUALITY_REPORT", report_path):
                collector.write_quality_report(
                    5, 3,
                    {"ok": 2, "slow": 1, "timeout": 0, "invalid": 0, "private": 0},
                    [
                        ("vless://uuid@203.0.113.1:443#Tokyo", 0.1, "vless"),
                        ("trojan://secret@203.0.113.2:443#HongKong", 0.2, "trojan"),
                    ],
                    "updated",
                    [("vless://uuid@203.0.113.1:443#Tokyo", {"status": "ok", "download_mbps": 12.5})],
                )
            data = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(data["tcp_reachable"], 2)
            self.assertEqual(data["speed_test"]["successful"], 1)
            self.assertEqual(data["speed_test"]["top_nodes"][0]["download_mbps"], 12.5)
            self.assertNotIn("example.com", report_path.read_text(encoding="utf-8"))
            self.assertEqual(data["region_counts"], {"HK": 1, "JP": 1})
            self.assertEqual(data["protocol_counts"], {"trojan": 1, "vless": 1})
            self.assertEqual(data["measurement"], "proxy_download_speed_mbps_with_tcp_latency_context")
            self.assertNotIn("203.0.113.1", report_path.read_text(encoding="utf-8"))

class ProtocolAwareProbeTests(unittest.TestCase):
    def test_udp_protocols_are_not_misreported_as_tcp_reachable(self):
        for uri in (
            "hysteria2://password@example.com:443#udp",
            "hy2://password@example.com:443#udp",
            "tuic://uuid:password@example.com:443#udp",
        ):
            with patch("scripts.collector.resolve_public_addresses") as resolver:
                result = collector.test_node(uri)
                resolver.assert_not_called()
            self.assertEqual(result[0], "udp_unverified")
            self.assertIsNone(result[2])

class GeoRegionTests(unittest.TestCase):
    def test_sni_hint_infers_region_for_fronted_node(self):
        node = "vless://uuid@104.21.0.87:443?security=reality&sni=jp3.yohototo.top&type=tcp#x"
        self.assertEqual(collector.infer_region(node), "JP")

    def test_country_code_mapping(self):
        self.assertEqual(collector.region_for_country_code("NZ"), "NZ")
        self.assertEqual(collector.region_for_country_code("uk"), "GB")
        self.assertIsNone(collector.region_for_country_code("XX"))
        self.assertIsNone(collector.region_for_country_code(""))

    @patch("scripts.collector.requests.get")
    def test_lookup_region_by_ip_success_and_failure(self, mocked_get):
        collector._geoip_cache.clear()
        resp = mocked_get.return_value.__enter__.return_value
        resp.status_code = 200
        resp.json.return_value = {"status": "success", "countryCode": "NZ"}
        self.assertEqual(collector.lookup_region_by_ip("202.50.253.90"), "NZ")
        resp.json.return_value = {"status": "fail"}
        self.assertEqual(collector.lookup_region_by_ip("202.50.253.91"), "OTHER")

    @patch("scripts.collector.requests.get")
    def test_lookup_region_by_ip_skips_non_global(self, mocked_get):
        self.assertEqual(collector.lookup_region_by_ip("203.0.113.5"), "OTHER")
        self.assertEqual(collector.lookup_region_by_ip("192.168.1.1"), "OTHER")
        mocked_get.assert_not_called()

    @patch("scripts.collector.lookup_region_by_ip", return_value="NZ")
    def test_resolve_region_uses_geo_for_direct_unknown(self, mocked_lookup):
        node = "ss://YWVzLTI1Ni1nY206cGFzcw==@202.50.253.90:19999#x"
        self.assertEqual(collector.resolve_region(node), "NZ")

    @patch("scripts.collector.lookup_region_by_ip", return_value="US")
    def test_resolve_region_skips_geo_for_fronted(self, mocked_lookup):
        node = "vless://uuid@104.21.0.87:443?security=reality&sni=example.com&type=tcp#x"
        self.assertEqual(collector.resolve_region(node), "OTHER")
        mocked_lookup.assert_not_called()

    @patch("scripts.collector.lookup_region_by_ip", return_value="NZ")
    def test_label_subscription_uses_geo_region(self, mocked_lookup):
        lines = ["ss://YWVzLTI1Ni1nY206cGFzcw==@202.50.253.90:19999#x"]
        labelled = collector.label_subscription(lines)
        name = urllib.parse.unquote(labelled[0].split("#", 1)[1])
        self.assertEqual(name, "🇳🇿 新西兰 SS 01")


class SourceUrlSecurityTests(unittest.TestCase):
    def test_allows_only_https_raw_github_sources(self):
        self.assertTrue(collector.is_allowed_source_url(
            "https://raw.githubusercontent.com/owner/repo/main/list.txt"
        ))
        # 逐个批准的例外主机（米贝订阅，2026-11-20 用户批准）。
        self.assertTrue(collector.is_allowed_source_url(
            "https://aa.mibei77.com/202611/11.2064bagtq.txt"
        ))
        # 逐个批准的例外主机（zmxoo 订阅，2026-11-21 用户批准）。
        self.assertTrue(collector.is_allowed_source_url(
            "https://tian.zmxoo.xyz/linkapi"
        ))
        for url in (
            "http://raw.githubusercontent.com/owner/repo/main/list.txt",
            "https://github.com/owner/repo",
            "https://raw.githubusercontent.com.evil.example/list",
            "https://user:pass@raw.githubusercontent.com/owner/repo/file",
            "https://raw.githubusercontent.com:8443/owner/repo/file",
            "file:///etc/passwd",
            "https://127.0.0.1/private",
            "https://mibei77.com/202611/11.2064bagtq.txt",
            "https://sub.aa.mibei77.com/202611/11.2064bagtq.txt",
            "http://aa.mibei77.com/202611/11.2064bagtq.txt",
            "https://zmxoo.xyz/linkapi",
            "https://sub.tian.zmxoo.xyz/linkapi",
            "http://tian.zmxoo.xyz/linkapi",
        ):
            self.assertFalse(collector.is_allowed_source_url(url), url)

    @patch.object(collector, "source_host_is_public", return_value=True)
    @patch("scripts.collector.SOURCE_RETRIES", 0)
    @patch("scripts.collector.requests.get")
    def test_rejects_redirect_response_without_following_it(self, mocked_get, mocked_dns):
        response = mocked_get.return_value.__enter__.return_value
        response.status_code = 302
        response.headers = {}
        response.iter_content.return_value = []
        self.assertEqual(
            collector.fetch_source("https://raw.githubusercontent.com/owner/repo/main/list.txt"),
            [],
        )
        mocked_get.assert_called_once()
        self.assertFalse(mocked_get.call_args.kwargs.get("allow_redirects", True))

    def test_source_download_has_total_deadline(self):
        response = type("Response", (), {
            "status_code": 200,
            "headers": {},
            "iter_content": lambda self, chunk_size: [b"vless://id@example.org:443"],
        })()
        manager = type("Manager", (), {
            "__enter__": lambda self: response,
            "__exit__": lambda self, *args: None,
        })()
        with patch.object(collector, "SOURCE_RETRIES", 0), \
             patch.object(collector, "source_host_is_public", return_value=True), \
             patch("scripts.collector.requests.get", return_value=manager), \
             patch("scripts.collector.time.monotonic", side_effect=[0.0, 0.0, collector.SOURCE_DEADLINE + 1]):
            self.assertEqual(
                collector.fetch_source("https://raw.githubusercontent.com/owner/repo/main/list.txt"),
                [],
            )

    @patch.object(collector, "source_host_is_public", return_value=True)
    @patch("scripts.collector.time.sleep")
    @patch("scripts.collector.time.monotonic", side_effect=[0.0, 0.0, 0.0, collector.SOURCE_DEADLINE + 1])
    @patch("scripts.collector.requests.get", side_effect=collector.requests.Timeout("temporary timeout"))
    def test_retries_share_one_total_deadline(self, mocked_get, mocked_monotonic, mocked_sleep, mocked_dns):
        self.assertEqual(
            collector.fetch_source("https://raw.githubusercontent.com/owner/repo/main/list.txt"),
            [],
        )
        mocked_get.assert_called_once()
        mocked_sleep.assert_called_once_with(1.0)

    @patch("scripts.collector.requests.get")
    def test_rejects_untrusted_source_before_network_request(self, mocked_get):
        self.assertEqual(collector.fetch_source("http://127.0.0.1/secret"), [])
        mocked_get.assert_not_called()


class AtomicFileWriteTests(unittest.TestCase):
    def test_atomically_replaces_existing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "artifact.txt"
            target.write_text("old", encoding="utf-8")
            collector.atomic_write_text(target, "new")
            self.assertEqual(target.read_text(encoding="utf-8"), "new")
            self.assertEqual(list(Path(directory).glob(".artifact.txt.*.tmp")), [])

    def test_failed_replace_preserves_previous_file_and_cleans_temp(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "artifact.txt"
            target.write_text("old", encoding="utf-8")
            with patch("scripts.collector.os.replace", side_effect=OSError("disk error")):
                with self.assertRaises(OSError):
                    collector.atomic_write_text(target, "new")
            self.assertEqual(target.read_text(encoding="utf-8"), "old")
            self.assertEqual(list(Path(directory).glob(".artifact.txt.*.tmp")), [])


class AdversarialInputTests(unittest.TestCase):
    def test_candidate_work_is_bounded(self):
        stats = {}
        candidates = [f"vless://id@node{i}.example:443" for i in range(collector.MAX_TEST_CANDIDATES + 25)]
        limited = collector.limit_candidates(candidates, stats)
        self.assertEqual(len(limited), collector.MAX_TEST_CANDIDATES)
        self.assertEqual(stats["skipped_limit"], 25)
        self.assertEqual(limited, candidates[:collector.MAX_TEST_CANDIDATES])

    def test_vmess_non_string_host_and_bad_ports_are_rejected(self):
        for host in (123, [], {}, None):
            raw = json.dumps({"add": host, "port": 443}).encode()
            uri = "vmess://" + base64.urlsafe_b64encode(raw).decode()
            self.assertEqual(collector.get_endpoint(uri), (None, None, None))
        for port in (0, -1, 65536, True, "nope"):
            raw = json.dumps({"add": "example.org", "port": port}).encode()
            uri = "vmess://" + base64.urlsafe_b64encode(raw).decode()
            self.assertEqual(collector.get_endpoint(uri), (None, None, None))

    @patch("scripts.collector.socket.getaddrinfo", side_effect=OSError("resolver error"))
    def test_literal_ip_socket_error_is_contained(self, mocked):
        self.assertEqual(collector.resolve_public_addresses("8.8.8.8"), [])

    @patch("scripts.collector.subprocess.run", side_effect=collector.subprocess.TimeoutExpired(cmd="getent", timeout=collector.DNS_TIMEOUT))
    def test_dns_timeout_is_contained(self, mocked):
        with self.assertRaises(collector.DNSResolutionTimeout):
            collector.resolve_public_addresses("unresolved.example")
        mocked.assert_called_once()

    def test_single_bad_node_does_not_raise(self):
        # TypeError 是代码侧异常而非网络问题：不抛错，且按
        # internal_error 归类（审查整改 2026-12-08，此前一律
        # 伪装成 timeout）。
        with patch("scripts.collector.resolve_public_addresses", side_effect=TypeError("bad input")):
            self.assertEqual(collector.test_node("vless://uuid@example.org:443")[0], "internal_error")

    def test_subscription_input_caps_lines_and_length(self):
        old_count, old_length = collector.MAX_SOURCE_NODES, collector.MAX_LINE_LENGTH
        try:
            collector.MAX_SOURCE_NODES = 2
            collector.MAX_LINE_LENGTH = 9
            self.assertEqual(collector.decode_subscription("vless://a\nvless://b\nvless://c"), ["vless://a", "vless://b"])
        finally:
            collector.MAX_SOURCE_NODES, collector.MAX_LINE_LENGTH = old_count, old_length


class CnTierTests(unittest.TestCase):
    def test_vless_reality_is_tier_a(self):
        self.assertEqual(collector.cn_tier("vless://uuid@example.com:443?security=reality&pbk=key"), 0)

    def test_vless_tls_443_is_tier_a_other_tls_is_b(self):
        self.assertEqual(collector.cn_tier("vless://uuid@example.com:443?security=tls"), 0)
        self.assertEqual(collector.cn_tier("vless://uuid@example.com:8443?security=tls"), 1)

    def test_vless_without_tls_is_tier_c(self):
        self.assertEqual(collector.cn_tier("vless://uuid@example.com:80"), 2)

    def test_trojan_tiers_follow_port(self):
        self.assertEqual(collector.cn_tier("trojan://secret@example.com:443"), 0)
        self.assertEqual(collector.cn_tier("trojan://secret@example.com:8443"), 1)

    def test_vmess_tls_443_is_tier_b_plain_is_c(self):
        tls443 = "vmess://" + base64.urlsafe_b64encode(
            json.dumps({"add": "example.com", "port": "443", "id": "uuid", "tls": "tls"}).encode()
        ).decode()
        plain = "vmess://" + base64.urlsafe_b64encode(
            json.dumps({"add": "example.com", "port": "80", "id": "uuid", "tls": ""}).encode()
        ).decode()
        self.assertEqual(collector.cn_tier(tls443), 1)
        self.assertEqual(collector.cn_tier(plain), 2)

    @staticmethod
    def _entry(line, protocol):
        return (line, 0.1, protocol, 0.01)

    def test_cdn_fronted_detection(self):
        self.assertTrue(collector.cdn_fronted("vless://uuid@104.16.10.22:443?security=tls"))
        self.assertTrue(collector.cdn_fronted("vless://uuid@172.64.150.43:443?security=tls"))
        self.assertTrue(collector.cdn_fronted("vless://uuid@host.workers.dev:443?security=tls"))
        self.assertTrue(collector.cdn_fronted("vless://uuid@host.pages.dev:443?security=tls"))
        self.assertTrue(collector.cdn_fronted("vless://uuid@[2606:4700::1]:443?security=tls"))
        self.assertFalse(collector.cdn_fronted("vless://uuid@8.8.8.8:443?security=tls"))
        self.assertFalse(collector.cdn_fronted("trojan://secret@example.com:443"))

    def test_shortlist_respects_tier_quotas(self):
        import datetime as dt
        now = dt.datetime(2026, 12, 11, tzinfo=dt.timezone.utc)
        alive = []
        for i in range(110):
            alive.append(self._entry(f"vless://uuid@104.16.10.{i % 250 + 1}:443?security=tls", "vless"))
        for i in range(50):
            alive.append(self._entry(f"vless://uuid@a{i}.example:443?security=reality&pbk=k", "vless"))
        for i in range(30):
            alive.append(self._entry(f"trojan://secret@b{i}.example:8443", "trojan"))
        ss_userinfo = base64.urlsafe_b64encode(b"aes-128-gcm:secret").decode().rstrip("=")
        for i in range(50):
            alive.append(self._entry(f"ss://{ss_userinfo}@c{i}.example:8388", "ss"))
        udp = [f"hy2://secret@u{i}.example:443" for i in range(25)]
        # 全部做成已测通过的老节点：本测试只验档位配额，不让
        # 新节点探索名额（2026-12-11）换动尾部构成。
        history = {collector.history_key(entry[0]): {
            "f": (now - dt.timedelta(days=3)).isoformat(),
            "l": now.isoformat(), "a": 30, "p": 10} for entry in alive}
        tcp, udp_short, _floor = collector.select_speed_shortlist(
            alive, udp, seed=1, history=history, now=now)
        tiers = [collector.cn_tier(line) for line in tcp]
        self.assertEqual(len(tcp), 200)
        self.assertEqual(sum(1 for line in tcp if collector.cdn_fronted(line)), 100)
        self.assertEqual(tiers.count(0), 140)
        self.assertEqual(tiers.count(1), 20)
        self.assertEqual(tiers.count(2), 40)
        # UDP 名额已开启（SPEED_UDP_LIMIT=40）：25 个候选应全部入选。
        self.assertEqual(len(udp_short), 25)

    def test_shortlist_asia_floor_swaps_in_measured_nodes(self):
        import datetime as dt
        now = dt.datetime(2026, 12, 2, tzinfo=dt.timezone.utc)
        ss_userinfo = base64.urlsafe_b64encode(b"aes-128-gcm:secret").decode().rstrip("=")
        alive = []
        for i in range(250):
            alive.append(self._entry(f"ss://{ss_userinfo}@c{i}.example:8388", "ss"))
        asia_lines = [f"ss://{ss_userinfo}@asia{i}.example:8388" for i in range(10)]
        for line in asia_lines:
            alive.append(self._entry(line, "ss"))
        history = {collector.history_key(line): {"r": "JP"} for line in asia_lines}
        tcp, _, _floor = collector.select_speed_shortlist(alive, [], seed=1, history=history, now=now)
        self.assertEqual(len(tcp), collector.SPEED_TCP_LIMIT)
        for line in asia_lines:
            self.assertIn(line, tcp)

    def test_shortlist_asia_floor_covers_singapore(self):
        # 地区口径含新加坡（2026-12-07 补）：SG 标注候选同样受
        # 短名单保底覆盖，此前 ASIA_REGIONS 漏了 SG。
        import datetime as dt
        now = dt.datetime(2026, 12, 7, tzinfo=dt.timezone.utc)
        ss_userinfo = base64.urlsafe_b64encode(b"aes-128-gcm:secret").decode().rstrip("=")
        alive = []
        for i in range(250):
            alive.append(self._entry(f"ss://{ss_userinfo}@c{i}.example:8388", "ss"))
        sg_lines = [f"ss://{ss_userinfo}@sg{i}.example:8388#🇸🇬新加坡{i}" for i in range(5)]
        for line in sg_lines:
            alive.append(self._entry(line, "ss"))
        tcp, _, _floor = collector.select_speed_shortlist(alive, [], seed=1, history={}, now=now)
        self.assertEqual(len(tcp), collector.SPEED_TCP_LIMIT)
        for line in sg_lines:
            self.assertIn(line, tcp)

    def test_asia_funnel_counts_outcomes(self):
        asia = {"a1", "a2", "a3", "a4", "a5"}
        results = [
            ("a1", {"status": "ok"}),
            ("a2", {"status": "download_failed"}),
            ("a3", {"status": "skipped_budget"}),
            ("a4", {"status": "unsupported"}),
            ("a5", {"status": "download_failed"}),
            ("x1", {"status": "ok"}),
        ]
        funnel = collector.build_asia_funnel(results, asia)
        self.assertEqual(funnel["shortlist"], 5)
        self.assertEqual(funnel["tested"], 3)
        self.assertEqual(funnel["ok"], 1)
        self.assertEqual(funnel["skipped_budget"], 1)
        self.assertEqual(funnel["failed_by_status"], {"download_failed": 2})

    def test_asia_stage_breakdown_counts_by_region(self):
        nodes = [
            ("ss://eA@203.0.113.1:8388#a", {"download_mbps": 1.0, "egress_region": "JP"}),
            ("ss://eA@203.0.113.2:8388#🇭🇰香港", {"download_mbps": 1.0}),
            ("ss://eA@203.0.113.3:8388#🇯🇵日本", {"download_mbps": 1.0, "egress_region": "US"}),
            ("ss://eA@203.0.113.4:8388#plain", {"download_mbps": 1.0}),
        ]
        counts = collector.asia_stage_breakdown(nodes, {})
        # 实测 JP 1 个；标注 HK 兜底 1 个；标注 JP 但实测 US 的不算；无地区的不算。
        self.assertEqual(counts, {"JP": 1, "HK": 1})

    def test_asia_funnel_by_region(self):
        asia = {"a1", "a2", "a3"}
        results = [
            ("a1", {"status": "ok"}),
            ("a2", {"status": "download_failed"}),
            ("a3", {"status": "ok"}),
        ]
        funnel = collector.build_asia_funnel(
            results, asia,
            region_by_uri={"a1": "JP", "a2": "HK", "a3": "JP"})
        self.assertEqual(funnel["by_region"]["JP"], {"shortlist": 2, "ok": 2})
        self.assertEqual(funnel["by_region"]["HK"], {"shortlist": 1, "ok": 0})

    def test_shortlist_region_channels_protect_scarce_regions(self):
        # 分地区通道（2026-12-07）：通道名额被压到 10 时，港/韩
        # 通道先分配，日本的大池子不能把两条小通道挤掉——哪怕
        # 日本候选在 alive 里排在最前面。
        import datetime as dt
        now = dt.datetime(2026, 12, 7, tzinfo=dt.timezone.utc)
        ss_userinfo = base64.urlsafe_b64encode(b"aes-128-gcm:secret").decode().rstrip("=")
        alive = []
        plain = [f"ss://{ss_userinfo}@c{i}.example:8388" for i in range(250)]
        for line in plain:
            alive.append(self._entry(line, "ss"))
        jp = [f"ss://{ss_userinfo}@jp{i}.example:8388#🇯🇵日本{i}" for i in range(50)]
        hk = [f"ss://{ss_userinfo}@hk{i}.example:8388#🇭🇰香港{i}" for i in range(5)]
        kr = [f"ss://{ss_userinfo}@kr{i}.example:8388#🇰🇷韩国{i}" for i in range(5)]
        for line in jp + hk + kr:
            alive.append(self._entry(line, "ss"))
        # 优先键占满名单（与 evict 系列测试同构造），保证 asia_in=0、
        # 亚洲候选全靠保底进入，断言只测保底本身。
        priority_keys = {collector.history_key(line) for line in plain}
        with unittest.mock.patch.object(collector, "ASIA_TCP_QUOTA", 10):
            tcp, _, _floor = collector.select_speed_shortlist(
                alive, [], seed=1, history={}, now=now, priority_keys=priority_keys)
        self.assertEqual(_floor["by_region_added"], {"HK": 5, "KR": 5})
        self.assertEqual(_floor["overflow_added"], 0)
        self.assertEqual(_floor["added"], 10)
        for line in hk + kr:
            self.assertIn(line, tcp)
        for line in jp:
            self.assertNotIn(line, tcp)

    def test_shortlist_region_channels_fill_lane_with_overflow(self):
        # 通道配额是保底不是上限：港 5/韩 5/日优先 30 分完后，
        # 通道余量由剩余亚洲候选（这里是超额的日本）补满到 80。
        import datetime as dt
        now = dt.datetime(2026, 12, 7, tzinfo=dt.timezone.utc)
        ss_userinfo = base64.urlsafe_b64encode(b"aes-128-gcm:secret").decode().rstrip("=")
        alive = []
        plain = [f"ss://{ss_userinfo}@c{i}.example:8388" for i in range(250)]
        for line in plain:
            alive.append(self._entry(line, "ss"))
        jp = [f"ss://{ss_userinfo}@jp{i}.example:8388#🇯🇵日本{i}" for i in range(50)]
        hk = [f"ss://{ss_userinfo}@hk{i}.example:8388#🇭🇰香港{i}" for i in range(5)]
        kr = [f"ss://{ss_userinfo}@kr{i}.example:8388#🇰🇷韩国{i}" for i in range(5)]
        for line in jp + hk + kr:
            alive.append(self._entry(line, "ss"))
        priority_keys = {collector.history_key(line) for line in plain}
        tcp, _, _floor = collector.select_speed_shortlist(
            alive, [], seed=1, history={}, now=now, priority_keys=priority_keys)
        self.assertEqual(_floor["by_region_added"],
                         {"HK": 5, "KR": 5, "JP": 30})
        self.assertEqual(_floor["overflow_added"], 20)
        self.assertEqual(_floor["added"], 60)
        for line in jp + hk + kr:
            self.assertIn(line, tcp)

    def test_shortlist_asia_floor_can_evict_priority_tail(self):
        # 回归（2026-12-05 实测 added=0）：首版保底把优先源也列入
        # 换出保护，名单被保护对象占满时亚洲候选一个都补不进。
        # 收窄后优先源尾部成员可被换出，保底必须生效。
        import datetime as dt
        now = dt.datetime(2026, 12, 5, tzinfo=dt.timezone.utc)
        ss_userinfo = base64.urlsafe_b64encode(b"aes-128-gcm:secret").decode().rstrip("=")
        alive = []
        plain = [f"ss://{ss_userinfo}@c{i}.example:8388" for i in range(250)]
        for line in plain:
            alive.append(self._entry(line, "ss"))
        asia_lines = [f"ss://{ss_userinfo}@asia{i}.example:8388#🇯🇵日本东京{i}" for i in range(10)]
        for line in asia_lines:
            alive.append(self._entry(line, "ss"))
        priority_keys = {collector.history_key(line) for line in plain}
        tcp, _, _floor = collector.select_speed_shortlist(
            alive, [], seed=1, history={}, now=now, priority_keys=priority_keys)
        self.assertEqual(len(tcp), collector.SPEED_TCP_LIMIT)
        for line in asia_lines:
            self.assertIn(line, tcp)
        self.assertEqual(_floor.get("added"), 10)
        self.assertEqual(_floor.get("dropped"), 10)

    def test_shortlist_asia_floor_can_evict_veteran_tail(self):
        # 回归（2026-12-05 二轮实测 added=0）：收窄到只保护老兵后，
        # 线上 200 个位置仍全被老兵占满（protected=200、dropped=0）
        # ——老兵门槛低且名单构建优先老兵，名单天生被老兵饱和。
        # 用户选 B 方案：保底换人不再豁免老兵，本测试把全部候选
        # 都做成老兵，保底必须照样从尾部换入亚洲候选。
        import datetime as dt
        now = dt.datetime(2026, 12, 5, tzinfo=dt.timezone.utc)
        ss_userinfo = base64.urlsafe_b64encode(b"aes-128-gcm:secret").decode().rstrip("=")
        alive = []
        plain = [f"ss://{ss_userinfo}@c{i}.example:8388" for i in range(250)]
        for line in plain:
            alive.append(self._entry(line, "ss"))
        asia_lines = [f"ss://{ss_userinfo}@asia{i}.example:8388#🇯🇵日本东京{i}" for i in range(10)]
        for line in asia_lines:
            alive.append(self._entry(line, "ss"))
        history = {}
        for line in plain:
            history[collector.history_key(line)] = {
                "f": (now - dt.timedelta(days=3)).isoformat(),
                "l": now.isoformat(), "a": 30, "p": 10,
            }
        # 前置条件自检：普通候选必须全是老兵，否则测试没模拟到饱和。
        for line in plain:
            self.assertTrue(collector.is_veteran(history[collector.history_key(line)], now))
        tcp, _, _floor = collector.select_speed_shortlist(
            alive, [], seed=1, history=history, now=now)
        self.assertEqual(len(tcp), collector.SPEED_TCP_LIMIT)
        for line in asia_lines:
            self.assertIn(line, tcp)
        self.assertEqual(_floor.get("added"), 10)
        self.assertEqual(_floor.get("dropped"), 10)

    def test_shortlist_backfills_from_c_when_ab_short(self):
        alive = []
        for i in range(5):
            alive.append(self._entry(f"vless://uuid@a{i}.example:443?security=reality&pbk=k", "vless"))
        ss_userinfo = base64.urlsafe_b64encode(b"aes-128-gcm:secret").decode().rstrip("=")
        for i in range(100):
            alive.append(self._entry(f"ss://{ss_userinfo}@c{i}.example:8388", "ss"))
        tcp, _, _floor = collector.select_speed_shortlist(alive, [], seed=1)
        tiers = [collector.cn_tier(line) for line in tcp]
        self.assertEqual(len(tcp), 105)
        self.assertEqual(tiers.count(0), 5)
        self.assertEqual(tiers.count(2), 100)

    def test_history_update_and_veteran_threshold(self):
        import datetime as dt
        now = dt.datetime(2026, 11, 20, tzinfo=dt.timezone.utc)
        line = "ss://" + base64.urlsafe_b64encode(b"aes-256-gcm:pw").decode().rstrip("=") + "@203.0.113.7:19999"
        history = {}
        for hours in range(0, 30, 5):
            history = collector.update_node_history(history, [line], [line], now - dt.timedelta(hours=30 - hours))
        entry = history[collector.history_key(line)]
        self.assertEqual(entry["a"], 6)
        self.assertEqual(entry["p"], 6)
        self.assertTrue(collector.is_veteran(entry, now))
        young = collector.update_node_history({}, [line], [], now)
        self.assertFalse(collector.is_veteran(young[collector.history_key(line)], now))

    def test_stability_gate_window(self):
        # w 窗口（2026-12-08）：相邻轮通过移位累积，隔一轮移 2 位，
        # 久别清空；门槛要求最近 3 轮至少 2 轮通过。
        import datetime as dt
        t0 = dt.datetime(2026, 12, 8, tzinfo=dt.timezone.utc)
        line = "trojan://pw@198.51.100.20:443"
        key = collector.history_key(line)
        history = collector.update_node_history({}, [line], [line], t0)
        self.assertEqual(history[key]["w"], 0b001)
        self.assertFalse(collector.passes_stability_gate(history[key]))
        history = collector.update_node_history(history, [line], [line], t0 + dt.timedelta(hours=1))
        self.assertEqual(history[key]["w"], 0b011)
        self.assertTrue(collector.passes_stability_gate(history[key]))
        # 隔一轮（间隔 3h）再通过：窗口 0b101，仍满足 2/3。
        history = collector.update_node_history(history, [line], [line], t0 + dt.timedelta(hours=4))
        self.assertEqual(history[key]["w"], 0b101)
        self.assertTrue(collector.passes_stability_gate(history[key]))
        # 久别（间隔 10h）再通过：窗口清空，只剩本轮。
        history = collector.update_node_history(history, [line], [line], t0 + dt.timedelta(hours=14))
        self.assertEqual(history[key]["w"], 0b001)
        self.assertFalse(collector.passes_stability_gate(history[key]))
        # 存量条目（无 w）：p>=2 代偿通过，p=1 不通过。
        self.assertTrue(collector.passes_stability_gate({"p": 3}))
        self.assertFalse(collector.passes_stability_gate({"p": 1}))
        self.assertFalse(collector.passes_stability_gate(None))

    def test_stability_gate_new_bucket_exemption(self):
        # 新节点桶豁免（2026-12-11）：首轮通过的新节点直接进发布
        # 候选；亚洲与老兵首轮通过仍暂扣；新节点已满足 2/3 轮的
        # 按正常通过计，不算豁免。
        import datetime as dt
        now = dt.datetime(2026, 12, 11, tzinfo=dt.timezone.utc)
        new_first = "trojan://pw@new1.example:443"
        new_twice = "trojan://pw@new2.example:443"
        asia_first = "trojan://pw@asia1.example:443"
        veteran_return = "trojan://pw@vet1.example:443"
        history = {
            collector.history_key(new_first): {
                "f": (now - dt.timedelta(hours=1)).isoformat(),
                "l": now.isoformat(), "a": 1, "p": 1, "w": 0b001},
            collector.history_key(new_twice): {
                "f": (now - dt.timedelta(hours=5)).isoformat(),
                "l": now.isoformat(), "a": 3, "p": 2, "w": 0b011},
            collector.history_key(asia_first): {
                "f": (now - dt.timedelta(hours=1)).isoformat(),
                "l": now.isoformat(), "a": 1, "p": 1, "w": 0b001},
            collector.history_key(veteran_return): {
                "f": (now - dt.timedelta(days=3)).isoformat(),
                "l": now.isoformat(), "a": 30, "p": 10, "w": 0b001},
        }
        ranked = [(new_first, {}), (new_twice, {}),
                  (asia_first, {"egress_region": "JP"}),
                  (veteran_return, {})]
        kept, held, exempted = collector.apply_stability_gate(
            ranked, history, now)
        kept_uris = [uri for uri, _ in kept]
        self.assertEqual(kept_uris, [new_first, new_twice])
        self.assertEqual(held, 2)
        self.assertEqual(exempted, 1)

    def test_shortlist_exploration_quota_swaps_in_new_nodes(self):
        # 新节点探索名额（2026-12-11）：名单被老兵饱和时，尾部
        # 40 席换给本轮首见的新面孔（按 alive 延迟顺序），总长不变。
        import datetime as dt
        now = dt.datetime(2026, 12, 11, tzinfo=dt.timezone.utc)
        ss_userinfo = base64.urlsafe_b64encode(b"aes-128-gcm:secret").decode().rstrip("=")
        alive = []
        veterans = [f"ss://{ss_userinfo}@c{i}.example:8388" for i in range(250)]
        for line in veterans:
            alive.append(self._entry(line, "ss"))
        new_lines = [f"ss://{ss_userinfo}@new{i}.example:8388" for i in range(50)]
        for line in new_lines:
            alive.append(self._entry(line, "ss"))
        history = {}
        for line in veterans:
            history[collector.history_key(line)] = {
                "f": (now - dt.timedelta(days=3)).isoformat(),
                "l": now.isoformat(), "a": 30, "p": 10,
            }
        tcp, _, floor = collector.select_speed_shortlist(
            alive, [], seed=1, history=history, now=now)
        self.assertEqual(len(tcp), collector.SPEED_TCP_LIMIT)
        self.assertEqual(floor.get("explore_candidates"), 50)
        self.assertEqual(floor.get("explore_added"), collector.NEW_EXPLORE_QUOTA)
        self.assertEqual(floor.get("explore_dropped"), collector.NEW_EXPLORE_QUOTA)
        for line in new_lines[:collector.NEW_EXPLORE_QUOTA]:
            self.assertIn(line, tcp)
        for line in new_lines[collector.NEW_EXPLORE_QUOTA:]:
            self.assertNotIn(line, tcp)

    def test_shortlist_exploration_eligibility(self):
        # 探索候选资格：WS 传输、已测通过、首见超 72 小时者不占
        # 探索席；首见 72 小时内从未测通与本轮首见者合格。
        import datetime as dt
        now = dt.datetime(2026, 12, 11, tzinfo=dt.timezone.utc)
        ss_userinfo = base64.urlsafe_b64encode(b"aes-128-gcm:secret").decode().rstrip("=")
        alive = []
        veterans = [f"ss://{ss_userinfo}@c{i}.example:8388" for i in range(250)]
        for line in veterans:
            alive.append(self._entry(line, "ss"))
        ws_line = "vless://uuid@ws1.example:443?type=ws&security=tls&host=ws1.example&path=%2F"
        passed_line = f"ss://{ss_userinfo}@passed1.example:8388"
        stale_line = f"ss://{ss_userinfo}@stale1.example:8388"
        young_line = f"ss://{ss_userinfo}@young1.example:8388"
        fresh_line = f"ss://{ss_userinfo}@fresh1.example:8388"
        alive.append(self._entry(ws_line, "vless"))
        for line in (passed_line, stale_line, young_line, fresh_line):
            alive.append(self._entry(line, "ss"))
        self.assertTrue(collector.is_ws_transport(ws_line))
        history = {}
        for line in veterans:
            history[collector.history_key(line)] = {
                "f": (now - dt.timedelta(days=3)).isoformat(),
                "l": now.isoformat(), "a": 30, "p": 10,
            }
        history[collector.history_key(passed_line)] = {
            "f": (now - dt.timedelta(hours=2)).isoformat(),
            "l": now.isoformat(), "a": 2, "p": 1}
        history[collector.history_key(stale_line)] = {
            "f": (now - dt.timedelta(hours=100)).isoformat(),
            "l": now.isoformat(), "a": 9, "p": 0}
        history[collector.history_key(young_line)] = {
            "f": (now - dt.timedelta(hours=1)).isoformat(),
            "l": now.isoformat(), "a": 1, "p": 0}
        tcp, _, floor = collector.select_speed_shortlist(
            alive, [], seed=1, history=history, now=now)
        self.assertEqual(floor.get("explore_candidates"), 2)
        self.assertEqual(floor.get("explore_added"), 2)
        self.assertIn(young_line, tcp)
        self.assertIn(fresh_line, tcp)
        self.assertNotIn(passed_line, tcp)
        self.assertNotIn(stale_line, tcp)

    def test_history_prunes_stale_entries(self):
        import datetime as dt
        now = dt.datetime(2026, 11, 20, tzinfo=dt.timezone.utc)
        line = "trojan://pw@198.51.100.9:443"
        history = collector.update_node_history({}, [line], [], now - dt.timedelta(days=8))
        self.assertIn(collector.history_key(line), history)
        history = collector.update_node_history(history, [], [], now)
        self.assertNotIn(collector.history_key(line), history)

    def test_discovered_sources_naive_timestamp_treated_as_utc(self):
        import datetime as dt
        now = dt.datetime(2026, 11, 21, tzinfo=dt.timezone.utc)
        url = "https://a.example/sub"
        # naive 时间戳（旧格式/手改报告）按 UTC 解释：1 天前保留、
        # 8 天前淘汰，且不抛 TypeError（此前与 aware cutoff 比较会崩）。
        recent = (now - dt.timedelta(days=1)).replace(tzinfo=None).isoformat()
        stale = (now - dt.timedelta(days=8)).replace(tzinfo=None).isoformat()
        state = {
            url: {"f": recent, "l": recent, "ok": 1, "empty": 0},
            "https://b.example/sub": {"f": stale, "l": stale, "ok": 1, "empty": 0},
        }
        state = collector.update_discovered_sources(state, {}, set(), now)
        self.assertIn(url, state)
        self.assertNotIn("https://b.example/sub", state)

    def test_history_key_ignores_remark(self):
        a = "trojan://pw@198.51.100.9:443#name-one"
        b = "trojan://pw@198.51.100.9:443#name-two"
        self.assertEqual(collector.history_key(a), collector.history_key(b))

    def test_shortlist_prioritises_veterans_within_group(self):
        import datetime as dt
        now = dt.datetime(2026, 11, 20, tzinfo=dt.timezone.utc)
        ss_userinfo = base64.urlsafe_b64encode(b"aes-128-gcm:secret").decode().rstrip("=")
        alive = []
        veteran_lines = []
        for i in range(5):
            line = f"ss://{ss_userinfo}@vet{i}.example:8388"
            veteran_lines.append(line)
            alive.append(self._entry(line, "ss"))
        for i in range(100):
            alive.append(self._entry(f"ss://{ss_userinfo}@c{i}.example:8388", "ss"))
        history = {}
        for line in veteran_lines:
            history[collector.history_key(line)] = {
                "f": (now - dt.timedelta(days=3)).isoformat(),
                "l": now.isoformat(), "a": 30, "p": 10,
            }
        tcp, _, _floor = collector.select_speed_shortlist(alive, [], seed=1, history=history, now=now)
        for line in veteran_lines:
            self.assertIn(line, tcp)

    def test_classify_egress_ips(self):
        payload = [
            {"status": "success", "query": "193.32.10.7", "countryCode": "IT", "hosting": True, "proxy": False, "mobile": False},
            {"status": "success", "query": "103.20.5.9", "countryCode": "JP", "hosting": False, "proxy": False, "mobile": False},
            {"status": "success", "query": "45.148.10.5", "countryCode": "US", "hosting": False, "proxy": True, "mobile": False},
        ]

        class FakeResponse:
            status_code = 200

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def json(self):
                return payload

        with unittest.mock.patch.object(collector.requests, "post", return_value=FakeResponse()) as post:
            classified = collector.classify_egress_ips(["193.32.10.7", "103.20.5.9", "45.148.10.5", "10.0.0.1"])
        self.assertEqual(classified["193.32.10.7"], {"region": "IT", "type": "datacenter"})
        self.assertEqual(classified["103.20.5.9"], {"region": "JP", "type": "residential"})
        self.assertEqual(classified["45.148.10.5"]["type"], "proxy")
        self.assertNotIn("10.0.0.1", classified)
        sent = post.call_args.kwargs["json"]
        self.assertNotIn("10.0.0.1", sent)

    def test_label_subscription_marks_egress_type(self):
        line = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@example.com:8388#node"
        key = collector.get_dedup_key(line)
        residential = collector.label_subscription([line], egress_types={key: "residential"})
        self.assertIn("住宅", urllib.parse.unquote(residential[0].split("#", 1)[1]))
        datacenter = collector.label_subscription([line], egress_types={key: "datacenter"})
        self.assertIn("机场", urllib.parse.unquote(datacenter[0].split("#", 1)[1]))
        plain = collector.label_subscription([line])
        self.assertNotIn("住宅", urllib.parse.unquote(plain[0].split("#", 1)[1]))

    def test_label_subscription_prefers_egress_region(self):
        line = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@nz.example.com:8388#nz-node"
        key = collector.get_dedup_key(line)
        labelled = collector.label_subscription([line], egress_regions={key: "IT"})
        name = urllib.parse.unquote(labelled[0].split("#", 1)[1])
        self.assertIn("意大利", name)

    def test_new_protocols_recognised(self):
        self.assertEqual(collector.get_protocol("hysteria://h:443?auth=x"), "hysteria")
        self.assertEqual(collector.get_protocol("anytls://p@h:443"), "anytls")
        self.assertEqual(collector.get_protocol("http://u:p@h:8080"), "http")
        self.assertEqual(collector.get_protocol("https://h:8443"), "https")
        self.assertEqual(collector.get_endpoint("anytls://p@example.com:443")[1:], ("example.com", 443))
        # AnyTLS 是 TLS 承载：443 端口按 A 档，其余按 B 档（同 Trojan）。
        self.assertEqual(collector.cn_tier("anytls://p@example.com:443"), 0)
        self.assertEqual(collector.cn_tier("anytls://p@example.com:8443"), 1)
        self.assertEqual(collector.cn_tier("http://u:p@example.com:8080"), 2)
        self.assertEqual(collector.cn_tier("hysteria://example.com:443?auth=x"), 2)

    def test_socks5_recognised_as_tcp_tier_c(self):
        line = "socks://MTIzOjEyMw@example.com:8888#ES node"
        self.assertEqual(collector.get_protocol(line), "socks5")
        self.assertEqual(collector.get_protocol("socks5://user:pass@example.com:1080"), "socks5")
        self.assertEqual(collector.get_endpoint(line)[1:], ("example.com", 8888))
        self.assertEqual(collector.cn_tier(line), 2)

    def test_infer_region_extended(self):
        self.assertEqual(collector.infer_region("ss://eA@202.50.253.90:19999#%E6%96%B0%E8%A5%BF%E5%85%B0%20NZ"), "NZ")
        self.assertEqual(collector.infer_region("trojan://pw@h.example:443#Canada 01"), "CA")
        self.assertEqual(collector.infer_region("vless://u@h.example:443#Indonesia Jakarta"), "ID")
        self.assertEqual(collector.infer_region("vless://u@h.example:443#India Mumbai"), "IN")
        self.assertEqual(collector.infer_region("vless://u@h.example:443#random-name"), "OTHER")

    def test_infer_region_bare_country_codes(self):
        self.assertEqual(collector.infer_region("ss://eA@h.example:8388#DE SS-34 | free-nodes"), "DE")
        self.assertEqual(collector.infer_region("vless://u@h.example:443#US VLESS-01 | free-nodes"), "US")
        self.assertEqual(collector.infer_region("vless://u@h.example:443#UK London relay"), "GB")
        self.assertEqual(collector.infer_region("vless://u@h.example:443#No.1 fast node"), "OTHER")
        self.assertEqual(collector.infer_region("ss://eA@h.example:8388#NZ SS-02"), "NZ")

    def test_rename_node_keeps_identity(self):
        line = "trojan://pw@h.example:443#old-name"
        renamed = collector.rename_node(line, "🇭🇰 香港 TROJAN 01")
        self.assertEqual(collector.get_endpoint(renamed), collector.get_endpoint(line))
        self.assertEqual(collector.history_key(renamed), collector.history_key(line))
        self.assertIn("香港", urllib.parse.unquote(urllib.parse.urlsplit(renamed).fragment))

    def test_label_subscription_chinese_names(self):
        ss_userinfo = base64.urlsafe_b64encode(b"aes-256-gcm:pw").decode().rstrip("=")
        lines = [
            f"ss://{ss_userinfo}@202.50.253.90:19999#新西兰 NZ 1",
            f"ss://{ss_userinfo}@202.50.253.27:19999#新西兰 NZ 2",
        ]
        labelled = collector.label_subscription(lines)
        names = [urllib.parse.unquote(urllib.parse.urlsplit(l).fragment) for l in labelled]
        self.assertEqual(names, ["🇳🇿 新西兰 SS 01", "🇳🇿 新西兰 SS 02"])

    def test_label_subscription_vmess_ps(self):
        payload = {"v": "2", "ps": "old", "add": "h.example", "port": "443", "id": "uuid",
                   "aid": "0", "net": "ws", "type": "none", "host": "", "path": "/", "tls": "tls"}
        line = "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()
        (labelled,) = collector.label_subscription([line])
        data = json.loads(collector.decode_base64(labelled[8:]))
        self.assertTrue(data["ps"].endswith("VMESS 01"))
        self.assertEqual(collector.history_key(labelled), collector.history_key(line))

    def test_collect_candidates_priority_first_and_shared_dedup(self):
        stats = {"invalid": 0, "private": 0, "duplicate": 0}
        shared = "trojan://pw@shared.example:443"
        priority_raw = [shared, "ss://" + base64.urlsafe_b64encode(b"aes-128-gcm:pw").decode().rstrip("=") + "@prio.example:8388"]
        regular_raw = [shared, "trojan://pw2@other.example:443", "not-a-node"]
        priority, regular = collector.collect_candidates(priority_raw, regular_raw, stats)
        self.assertEqual(len(priority), 2)
        self.assertEqual(regular, ["trojan://pw2@other.example:443"])
        self.assertEqual(stats["duplicate"], 1)
        self.assertEqual(stats["invalid"], 1)

    def test_shortlist_priority_key_gets_seat(self):
        ss_userinfo = base64.urlsafe_b64encode(b"aes-128-gcm:secret").decode().rstrip("=")
        alive = []
        priority_line = f"ss://{ss_userinfo}@prio.example:8388"
        alive.append(self._entry(priority_line, "ss"))
        for i in range(100):
            alive.append(self._entry(f"ss://{ss_userinfo}@c{i}.example:8388", "ss"))
        tcp, _, _floor = collector.select_speed_shortlist(
            alive, [], seed=1, priority_keys={collector.history_key(priority_line)})
        self.assertIn(priority_line, tcp)

    def test_dedupe_for_subscription_caps_same_fronted_service(self):
        nodes = [
            (f"vless://same-uuid@104.16.10.{i}:443?security=tls&host=origin.example&sni=origin.example&type=ws", {"download_mbps": 9.0})
            for i in range(1, 6)
        ]
        kept, dropped = collector.dedupe_for_subscription(nodes)
        self.assertEqual(len(kept), 2)
        self.assertEqual(dropped, 3)

    def test_dedupe_for_subscription_caps_same_network(self):
        nodes = [
            (f"trojan://pass{i}@10.9.8.{i}:443", {"download_mbps": 9.0})
            for i in range(1, 7)
        ]
        kept, dropped = collector.dedupe_for_subscription(nodes)
        self.assertEqual(len(kept), 3)
        self.assertEqual(dropped, 3)

    def test_dedupe_for_subscription_priority_network_cap_8(self):
        nodes = [
            (f"trojan://pass{i}@10.9.8.{i}:443", {"download_mbps": 9.0})
            for i in range(1, 11)
        ]
        priority_keys = {collector.history_key(uri) for uri, _ in nodes}
        kept, dropped = collector.dedupe_for_subscription(nodes, priority_keys=priority_keys)
        self.assertEqual(len(kept), 8)
        self.assertEqual(dropped, 2)
        kept_regular, _ = collector.dedupe_for_subscription(nodes)
        self.assertEqual(len(kept_regular), 3)

    def test_dedupe_for_subscription_keeps_distinct_sources(self):
        nodes = [
            ("trojan://pass1@10.1.1.1:443", {"download_mbps": 9.0}),
            ("vless://uuid-2@20.2.2.2:443?security=reality&pbk=k", {"download_mbps": 8.0}),
            ("ss://" + base64.urlsafe_b64encode(b"aes-128-gcm:pw").decode().rstrip("=") + "@30.3.3.3:8388", {"download_mbps": 7.0}),
        ]
        kept, dropped = collector.dedupe_for_subscription(nodes)
        self.assertEqual(len(kept), 3)
        self.assertEqual(dropped, 0)

    def test_shortlist_backfills_between_included_tiers(self):
        alive = []
        for i in range(10):
            alive.append(self._entry(f"vless://uuid@a{i}.example:443?security=reality&pbk=k", "vless"))
        for i in range(150):
            alive.append(self._entry(f"trojan://secret@b{i}.example:8443", "trojan"))
        tcp, _, _floor = collector.select_speed_shortlist(alive, [], seed=1)
        tiers = [collector.cn_tier(line) for line in tcp]
        self.assertEqual(len(tcp), 160)
        self.assertEqual(tiers.count(0), 10)
        self.assertEqual(tiers.count(1), 150)

    def test_shortlist_rotates_with_seed(self):
        alive = [
            self._entry(f"vless://uuid@a{i}.example:443?security=reality&pbk=k", "vless")
            for i in range(300)
        ]
        tcp1, _, _floor = collector.select_speed_shortlist(alive, [], seed=1)
        tcp1_again, _, _floor = collector.select_speed_shortlist(alive, [], seed=1)
        tcp2, _, _floor = collector.select_speed_shortlist(alive, [], seed=2)
        self.assertEqual(tcp1, tcp1_again)
        self.assertEqual(len(tcp1), 200)
        self.assertNotEqual(set(tcp1), set(tcp2))

    def test_dedupe_by_endpoint_keeps_first_per_server(self):
        nodes = [
            ("trojan://pass1@Example.com:443", {"download_mbps": 9.0}),
            ("trojan://pass2@example.com:443", {"download_mbps": 8.0}),
            ("trojan://pass3@example.com:8443", {"download_mbps": 7.0}),
            ("vless://uuid@other.com:443?security=reality&pbk=k", {"download_mbps": 6.0}),
        ]
        kept, dropped = collector.dedupe_by_endpoint(nodes)
        self.assertEqual(dropped, 1)
        self.assertEqual([uri for uri, _ in kept], [nodes[0][0], nodes[2][0], nodes[3][0]])

    def test_ss_and_hy2_are_tier_c(self):
        userinfo = base64.urlsafe_b64encode(b"aes-128-gcm:secret").decode().rstrip("=")
        self.assertEqual(collector.cn_tier(f"ss://{userinfo}@example.com:8388"), 2)
        self.assertEqual(collector.cn_tier("hy2://secret@example.com:443"), 2)


if __name__ == "__main__":
    unittest.main()


class EgressRankTests(unittest.TestCase):
    def test_residential_first_proxy_last_unknown_middle(self):
        self.assertEqual(collector.egress_rank({"egress_type": "residential"}), 0)
        self.assertEqual(collector.egress_rank({"egress_type": "mobile"}), 1)
        self.assertEqual(collector.egress_rank({}), 2)
        self.assertEqual(collector.egress_rank({"egress_type": "datacenter"}), 3)
        self.assertEqual(collector.egress_rank({"egress_type": "proxy"}), 4)


class FieldVerifiedTests(unittest.TestCase):
    """深圳实测认证网段：加载、匹配与真实配置文件契约。"""

    def test_matcher_by_network(self):
        import ipaddress as _ip
        nets = [_ip.ip_network("202.50.253.0/24")]
        self.assertTrue(collector.is_field_verified("ss://eA@202.50.253.18:19999#x", nets))
        self.assertFalse(collector.is_field_verified("ss://eA@202.50.254.18:19999#x", nets))
        # 域名端点不匹配（不做解析，避免排序路径引入网络依赖）。
        self.assertFalse(collector.is_field_verified("ss://eA@node.example:8388#x", nets))
        self.assertFalse(collector.is_field_verified("ss://eA@202.50.253.18:19999#x", []))
        self.assertFalse(collector.is_field_verified("ss://eA@202.50.253.18:19999#x", None))

    def test_real_config_networks_parse(self):
        nets = collector.load_field_verified_networks()
        self.assertTrue(nets)
        for net in nets:
            self.assertEqual(net.prefixlen, 24)


class FieldEvidenceShapingTests(unittest.TestCase):
    """大陆实测整形：Vision 出口门槛 + 探索位、HY2 封顶。"""

    def _vision(self, host, egress):
        uri = (f"vless://u@{host}:443?encryption=none&flow=xtls-rprx-vision"
               f"&security=tls&sni=x&type=tcp#v")
        return uri, {"download_mbps": 5.0, "egress_type": egress}

    def test_vision_gate_and_exploration_slots(self):
        nodes = [self._vision("198.51.100.1", "residential")]
        nodes += [self._vision(f"198.51.100.{10 + i}", "datacenter") for i in range(6)]
        nodes.append(self._vision("203.0.113.7", None))
        kept, stats = collector.apply_field_evidence_shaping(nodes, [])
        # 出口豁免已取消：无认证段时 8 个全是未达标，只留 3 个探索位。
        self.assertEqual(len(kept), 3)
        self.assertEqual(stats["vision_exploration_dropped"], 5)
        self.assertEqual(kept[0][1]["egress_type"], "residential")

    def test_vision_in_verified_network_is_qualified(self):
        import ipaddress as _ip
        nets = [_ip.ip_network("202.50.253.0/24")]
        nodes = [self._vision(f"202.50.253.{i}", "datacenter") for i in range(1, 7)]
        kept, stats = collector.apply_field_evidence_shaping(nodes, nets)
        self.assertEqual(len(kept), 6)
        self.assertEqual(stats["vision_exploration_dropped"], 0)

    def test_hy2_cap_and_verified_exemption(self):
        import ipaddress as _ip
        nets = [_ip.ip_network("202.50.253.0/24")]
        nodes = [(f"hysteria2://p@198.51.100.{i}:443?sni=x#h", {"download_mbps": 1.0})
                 for i in range(1, 14)]
        nodes.append(("hysteria2://p@202.50.253.9:443?sni=x#h", {"download_mbps": 1.0}))
        nodes.append(("ss://eA@198.51.100.99:8388#s", {"download_mbps": 1.0}))
        kept, stats = collector.apply_field_evidence_shaping(nodes, nets)
        hy2_kept = [u for u, _ in kept if u.startswith("hysteria2")]
        self.assertEqual(len(hy2_kept), collector.HY2_SUBSCRIPTION_CAP + 1)  # 封顶 + 认证段 1
        self.assertEqual(stats["hy2_capped"], 13 - collector.HY2_SUBSCRIPTION_CAP)
        self.assertTrue(any(u.startswith("ss://") for u, _ in kept))


class CnPrescreenTests(unittest.TestCase):
    """大陆可达性预筛（2026-12-08）：Globalping 判据与淘汰口径。"""

    def _payload(self, tcp_values):
        return {"status": "finished", "results": [
            {"probe": {"location": {"country": "CN"}},
             "result": {"status": "failed" if tcp is None else "finished",
                        "timings": {"tcp": tcp}}}
            for tcp in tcp_values]}

    def test_tcp_timing_means_reachable_even_if_http_failed(self):
        # 实测标定：对 Xray 端口发明文 HTTP，HTTP 层失败但 tcp 有
        # 数值 = 大陆可达（本夹具第一份即该形态）。
        self.assertTrue(collector.gp_tcp_verdict(self._payload([127, None])))
        self.assertTrue(collector.gp_tcp_verdict(self._payload([None, 88])))

    def test_all_probes_no_tcp_means_unreachable(self):
        self.assertFalse(collector.gp_tcp_verdict(self._payload([None, None])))

    def test_no_results_is_unknown(self):
        self.assertIsNone(collector.gp_tcp_verdict({"status": "finished", "results": []}))
        self.assertIsNone(collector.gp_tcp_verdict({}))

    def test_prescreen_cache_hit_skips_api_and_stale_remeasures(self):
        # 判定缓存（2026-12-08）：新鲜判定零调用复用（不可达照样
        # 淘汰），过期判定重测并写回缓存。
        import datetime as dt
        now = dt.datetime(2026, 12, 8, tzinfo=dt.timezone.utc)
        uri_ok = "trojan://pw@203.0.113.2:443#kr-a"
        uri_dead = "trojan://pw@198.51.100.9:443#hk-a"
        key_ok = collector._prescreen_cache_key("203.0.113.2", 443)
        key_dead = collector._prescreen_cache_key("198.51.100.9", 443)
        calls = []

        def fake_create(host, port):
            calls.append((host, port))
            return f"m-{host}-{port}"

        def fake_poll(mid, deadline):
            return True

        # 两条判定都新鲜：一次接口调用都不该发生。
        cache = {key_ok: {"v": True, "t": (now - dt.timedelta(minutes=30)).isoformat()},
                 key_dead: {"v": False, "t": (now - dt.timedelta(minutes=30)).isoformat()}}
        kept, stats = collector.cn_prescreen(
            [uri_ok, uri_dead], create=fake_create, poll=fake_poll,
            cache=cache, now=now)
        self.assertEqual(kept, [uri_ok])
        self.assertEqual(calls, [])
        self.assertEqual(stats["cached"], 2)
        # 可达判定过期（200 分钟 > 120）：重测，结论写回缓存。
        cache = {key_ok: {"v": True, "t": (now - dt.timedelta(minutes=200)).isoformat()}}
        kept, stats = collector.cn_prescreen(
            [uri_ok], create=fake_create, poll=fake_poll,
            cache=cache, now=now)
        self.assertEqual(kept, [uri_ok])
        self.assertEqual(calls, [("203.0.113.2", 443)])
        self.assertEqual(stats["cached"], 0)
        self.assertEqual(cache[key_ok], {"v": True, "t": now.isoformat()})
        # 修剪：超过 24 小时的条目丢弃。
        pruned = collector.prune_prescreen_cache(
            {key_ok: {"v": True, "t": (now - dt.timedelta(hours=30)).isoformat()},
             key_dead: {"v": False, "t": (now - dt.timedelta(hours=1)).isoformat()}}, now)
        self.assertEqual(list(pruned), [key_dead])

    def test_prescreen_drops_only_confirmed_unreachable(self):
        asia = [
            "vless://12345678-1234-1234-1234-123456789012@203.0.113.1:443?security=tls#jp-a",
            "vless://12345678-1234-1234-1234-123456789012@203.0.113.1:8443?security=tls#jp-b-same-host-other-port",
            "trojan://pw@203.0.113.2:443#kr-a",
            "trojan://pw@198.51.100.9:443#hk-a",
        ]
        verdicts = {("203.0.113.1", 443): False,   # 确认不可达 → 淘汰
                    ("203.0.113.1", 8443): True,    # 可达 → 留
                    ("203.0.113.2", 443): None}     # 未知 → 留
        # 198.51.100.9 的 create 抛错（接口异常）→ 无测量 → 留

        def fake_create(host, port):
            if host == "198.51.100.9":
                raise RuntimeError("api down")
            return f"m-{host}-{port}"

        def fake_poll(mid, deadline):
            host, port = mid[2:].rsplit("-", 1)
            return verdicts[(host, int(port))]

        kept, stats = collector.cn_prescreen(
            asia, create=fake_create, poll=fake_poll)
        self.assertEqual(kept, asia[1:])
        self.assertEqual(stats["endpoints"], 4)
        self.assertEqual(stats["checked"], 2)
        self.assertEqual(stats["unknown"], 1)
        self.assertEqual(stats["unreachable_endpoints"], 1)
        self.assertEqual(stats["dropped_nodes"], 1)

    def test_create_phase_shares_the_poll_deadline(self):
        # 审查整改（2026-12-08）：建测量与轮询共用一个总截止；
        # 预算耗尽后不再新建测量，未建的一律按未知保留。
        asia = ["trojan://pw@203.0.113.2:443#kr-a"]
        creates = []

        def fake_create(host, port):
            creates.append((host, port))
            return "m-1"

        with unittest.mock.patch.object(collector, "CN_PRESCREEN_BUDGET_SECONDS", 0):
            kept, stats = collector.cn_prescreen(
                asia, create=fake_create, poll=lambda mid, dl: True)
        self.assertEqual(creates, [])
        self.assertEqual(kept, asia)
        self.assertEqual(stats["checked"], 0)


class WsTransportTests(unittest.TestCase):
    """WS 传输排除（2026-12-08 用户拍板，只恢复这一条）。"""

    def _vmess(self, net):
        import base64 as _b64
        import json as _json
        payload = {"v": "2", "ps": "x", "add": "203.0.113.1", "port": "443",
                   "id": "12345678-1234-1234-1234-123456789012", "aid": "0",
                   "net": net, "type": "none", "host": "h.example",
                   "path": "/", "tls": "tls"}
        return "vmess://" + _b64.b64encode(
            _json.dumps(payload).encode()).decode() + "#x"

    def test_query_type_ws_excluded(self):
        self.assertTrue(collector.is_ws_transport(
            "vless://12345678-1234-1234-1234-123456789012@h.example:443?security=tls&type=ws&path=%2F#x"))
        self.assertTrue(collector.is_ws_transport(
            "trojan://pw@h.example:443?type=websocket#x"))

    def test_non_ws_transports_pass(self):
        self.assertFalse(collector.is_ws_transport(
            "vless://12345678-1234-1234-1234-123456789012@h.example:443?security=reality&flow=xtls-rprx-vision#x"))
        self.assertFalse(collector.is_ws_transport(
            "vless://12345678-1234-1234-1234-123456789012@h.example:443?type=grpc&serviceName=s#x"))
        self.assertFalse(collector.is_ws_transport(
            "ss://YWVzLTEyOC1nY206dGVzdHBhc3M=@203.0.113.1:8388#x"))
        self.assertFalse(collector.is_ws_transport(
            "hysteria2://pw@h.example:443?sni=s.example#x"))

    def test_vmess_net_field(self):
        self.assertTrue(collector.is_ws_transport(self._vmess("ws")))
        self.assertFalse(collector.is_ws_transport(self._vmess("tcp")))
        self.assertFalse(collector.is_ws_transport(self._vmess("grpc")))

    def test_unparseable_is_not_ws(self):
        self.assertFalse(collector.is_ws_transport("vmess://!!!not-base64!!!"))
        self.assertFalse(collector.is_ws_transport("not a uri at all"))


class PublishSlotAllocationTests(unittest.TestCase):
    """发布位配额（2026-12-07 用户拍板，2026-12-08 调整）：30 = 亚洲 15 / 老兵 10 / 新节点 5。

    取代 2026-12-06 的发布级亚洲保底（apply_asia_publish_floor 已删除）：
    亚洲是独立席位，老兵不再垄断排序，新节点有固定入口。
    """

    def setUp(self):
        import datetime as dt
        self.now = dt.datetime(2026, 12, 7, tzinfo=dt.timezone.utc)
        self.old = (self.now - dt.timedelta(days=3)).isoformat()

    def _item(self, host, name="", region=None):
        result = {"download_mbps": 1.0}
        if region:
            result["egress_region"] = region
        return (f"ss://eA@{host}:8388#{name}", result)

    def _history(self, items, veteran=True):
        return {collector.history_key(uri): {"f": self.old, "a": 10}
                for uri, _ in items} if veteran else {}

    def test_allocation_fills_all_three_buckets(self):
        asia = [self._item(f"203.0.113.{i}", region="JP") for i in range(1, 18)]
        veterans = [self._item(f"198.51.100.{i}") for i in range(1, 19)]
        new = [self._item(f"192.0.2.{i}") for i in range(1, 9)]
        ranked = asia + veterans + new
        history = self._history(veterans)
        out, stats = collector.allocate_publish_slots(ranked, history, self.now)
        self.assertEqual(len(out), collector.PUBLISH_LIST_TARGET)
        self.assertEqual(stats["asia"], collector.PUBLISH_ASIA_SLOTS)
        self.assertEqual(stats["veterans"], collector.PUBLISH_VETERAN_SLOTS)
        self.assertEqual(stats["new"], collector.PUBLISH_NEW_SLOTS)
        self.assertEqual(stats["backfill"], 0)
        # 输出恢复发布排序：亚洲桶在输入里排最前，输出仍以其打头。
        self.assertEqual(out[0], asia[0])

    def test_asia_veteran_counts_as_asia(self):
        # 互斥归桶、亚洲优先：亚洲老兵占亚洲席，不占老兵席。
        asia_vet = [self._item("203.0.113.1", region="HK")]
        history = self._history(asia_vet)
        out, stats = collector.allocate_publish_slots(asia_vet, history, self.now)
        self.assertEqual(stats["asia"], 1)
        self.assertEqual(stats["veterans"], 0)
        self.assertEqual(len(out), 1)

    def test_short_bucket_backfilled_by_rank_order(self):
        # 亚洲缺货（只有 4 个）：空缺按总排序从未入选者补满到 30，
        # 名单不因某类缺货而缩水。
        asia = [self._item(f"203.0.113.{i}", region="KR") for i in range(1, 5)]
        veterans = [self._item(f"198.51.100.{i}") for i in range(1, 21)]
        new = [self._item(f"192.0.2.{i}") for i in range(1, 11)]
        ranked = asia + veterans + new
        history = self._history(veterans)
        out, stats = collector.allocate_publish_slots(ranked, history, self.now)
        self.assertEqual(len(out), collector.PUBLISH_LIST_TARGET)
        self.assertEqual(stats["asia"], 4)
        self.assertEqual(stats["asia_available"], 4)
        self.assertEqual(stats["veterans"], collector.PUBLISH_VETERAN_SLOTS)
        self.assertEqual(stats["new"], collector.PUBLISH_NEW_SLOTS)
        self.assertEqual(stats["backfill"], 11)
        # 补位来自老兵桶溢出部分（排序最靠前的未入选者）。
        for item in veterans[10:20]:
            self.assertIn(item, out)
        self.assertIn(new[5], out)

    def test_labelled_asia_and_measured_priority(self):
        # 地区判定：实测出口优先于备注——备注写日本但实测出口在
        # 美国的节点不算亚洲；无实测时备注推测兜底算数。
        fake_asia = self._item("203.0.113.1", "🇯🇵日本", region="US")
        labelled = self._item("203.0.113.2", "🇯🇵日本")
        out, stats = collector.allocate_publish_slots(
            [fake_asia, labelled], {}, self.now)
        self.assertEqual(stats["asia_available"], 1)
        self.assertEqual(stats["asia"], 1)
        self.assertIn(labelled, out)

class LeidahubSourceTests(unittest.TestCase):
    """leidahub 免费节点雷达（2026-12-06 用户批准）：白名单精确主机。"""

    def test_host_allowlisted_exactly(self):
        self.assertTrue(collector.is_allowed_source_url(
            "https://leidahub.top/v2ray.txt"))
        self.assertTrue(collector.is_allowed_source_url(
            "https://leidahub.top/by-country/japan.txt"))
        # 子域/仿冒主机不放行；镜像 radarhub.top 未批准，不放行。
        self.assertFalse(collector.is_allowed_source_url(
            "https://evil.leidahub.top/v2ray.txt"))
        self.assertFalse(collector.is_allowed_source_url(
            "https://leidahub.top.evil.com/v2ray.txt"))
        self.assertFalse(collector.is_allowed_source_url(
            "http://leidahub.top/v2ray.txt"))
        self.assertFalse(collector.is_allowed_source_url(
            "https://radarhub.top/clash.yaml"))


class FreeClashNodeSourceTests(unittest.TestCase):
    """FreeClashNode 每日源：白名单、链接提取与日期兜底。"""

    def test_hosts_allowlisted_exactly(self):
        self.assertTrue(collector.is_allowed_source_url(
            "https://node.freeclashnode.com/uploads/2026/11/0-20261121.txt"))
        self.assertTrue(collector.is_allowed_source_url(
            "https://www.freeclashnode.com/free-node/"))
        # 子域/仿冒主机不放行。
        self.assertFalse(collector.is_allowed_source_url(
            "https://evil.freeclashnode.com/uploads/x.txt"))
        self.assertFalse(collector.is_allowed_source_url(
            "http://node.freeclashnode.com/uploads/x.txt"))

    def test_extract_only_txt_deduped(self):
        html = (
            '<a href="https://node.freeclashnode.com/uploads/2026/11/0-20261121.txt">a</a>'
            '<a href="https://node.freeclashnode.com/uploads/2026/11/0-20261121.yaml">b</a>'
            '<a href="https://node.freeclashnode.com/uploads/2026/11/20261121.json">c</a>'
            '<a href="https://node.freeclashnode.com/uploads/2026/11/0-20261121.txt">dup</a>'
            '<a href="https://node.freeclashnode.com/uploads/2026/11/1-20261121.txt">d</a>'
        )
        self.assertEqual(collector.extract_freeclashnode_file_urls(html), [
            "https://node.freeclashnode.com/uploads/2026/11/0-20261121.txt",
            "https://node.freeclashnode.com/uploads/2026/11/1-20261121.txt",
        ])

    def test_fallback_url_shape(self):
        import datetime as _dt
        urls = collector.freeclashnode_fallback_urls(_dt.date(2026, 11, 21))
        self.assertEqual(len(urls), 5)
        self.assertEqual(urls[0],
                         "https://node.freeclashnode.com/uploads/2026/11/0-20261121.txt")
        self.assertEqual(urls[-1],
                         "https://node.freeclashnode.com/uploads/2026/11/4-20261121.txt")


class SfdrSourceTests(unittest.TestCase):
    """sfdr 每日源（2026-12-01 用户批准）：白名单与日期地址规律。"""

    def test_host_allowlisted_exactly(self):
        self.assertTrue(collector.is_allowed_source_url(
            "https://sfdr.zaixianyouxi.dpdns.org/uploads/2026/11/20261130.txt"))
        # 子域/仿冒主机不放行。
        self.assertFalse(collector.is_allowed_source_url(
            "https://evil.sfdr.zaixianyouxi.dpdns.org/uploads/x.txt"))
        self.assertFalse(collector.is_allowed_source_url(
            "https://sfdr.zaixianyouxi.dpdns.org.evil.com/uploads/x.txt"))
        self.assertFalse(collector.is_allowed_source_url(
            "http://sfdr.zaixianyouxi.dpdns.org/uploads/x.txt"))

    def test_fallback_url_shape_two_digit_month(self):
        import datetime as _dt
        urls = collector.sfdr_fallback_urls(_dt.date(2026, 11, 30))
        self.assertEqual(urls, [
            "https://sfdr.zaixianyouxi.dpdns.org/uploads/2026/11/20261130.txt"])

    def test_fallback_url_shape_single_digit_month_has_padded_variant(self):
        import datetime as _dt
        urls = collector.sfdr_fallback_urls(_dt.date(2026, 9, 13))
        self.assertEqual(urls[0],
                         "https://sfdr.zaixianyouxi.dpdns.org/uploads/2026/9/20260913.txt")
        self.assertIn(
            "https://sfdr.zaixianyouxi.dpdns.org/uploads/2026/09/20260913.txt",
            urls)

    def test_resolve_covers_today_and_yesterday(self):
        import datetime as _dt
        urls = collector.resolve_sfdr_sources(_dt.datetime(2026, 12, 1, 5, 0))
        self.assertIn(
            "https://sfdr.zaixianyouxi.dpdns.org/uploads/2026/12/20261201.txt",
            urls)
        self.assertIn(
            "https://sfdr.zaixianyouxi.dpdns.org/uploads/2026/11/20261130.txt",
            urls)
        self.assertTrue(all(
            collector.is_allowed_source_url(u) for u in urls))


class DiscoveryConfigValidationTests(unittest.TestCase):
    """discovery.json 配置校验：坏配置必须响亮报错，不再静默关掉发现。"""

    def _load_from(self, tmp_path_text):
        import pathlib
        import tempfile
        import unittest.mock
        tmp = tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8")
        try:
            if tmp_path_text is not None:
                tmp.write(tmp_path_text)
            tmp.close()
            if tmp_path_text is None:
                pathlib.Path(tmp.name).unlink()
            with unittest.mock.patch.object(
                    collector, "DISCOVERY_CONFIG", pathlib.Path(tmp.name)):
                return collector.load_discovery_config()
        finally:
            pathlib.Path(tmp.name).unlink(missing_ok=True)

    def test_missing_file_is_quietly_empty(self):
        self.assertEqual(self._load_from(None), {})

    def test_real_config_file_passes(self):
        import json as _json
        import pathlib
        real = pathlib.Path(collector.DISCOVERY_CONFIG)
        config = _json.loads(real.read_text(encoding="utf-8"))
        self.assertIs(collector.validate_discovery_config(config), config)

    def test_invalid_json_raises(self):
        with self.assertRaises(ValueError):
            self._load_from("{not json")

    def test_top_level_must_be_object(self):
        with self.assertRaises(ValueError):
            self._load_from('["github"]')

    def test_section_type_and_list_field_checked(self):
        with self.assertRaises(ValueError):
            self._load_from('{"github": "oops"}')
        with self.assertRaises(ValueError):
            self._load_from('{"telegram": {"channels": "v2rayfree"}}')
        with self.assertRaises(ValueError):
            self._load_from('{"telegram": {"channels": [123]}}')

    def test_enable_and_youtube_limit_checked(self):
        with self.assertRaises(ValueError):
            self._load_from('{"enable": "yes"}')
        with self.assertRaises(ValueError):
            self._load_from('{"youtube": {"max_videos_per_query": 0}}')
        with self.assertRaises(ValueError):
            self._load_from('{"youtube": {"max_videos_per_query": true}}')
        ok = self._load_from(
            '{"enable": false, "youtube": {"enable": true,'
            ' "max_videos_per_query": 3, "queries": ["x"]}}')
        self.assertFalse(ok["enable"])


class SensitiveContentGuardTests(unittest.TestCase):
    """公开产物守卫：质量报告里出现完整 URI / 密钥形状即判失败。"""

    def test_committed_quality_report_is_clean(self):
        import pathlib
        report = pathlib.Path(__file__).resolve().parent.parent / "docs" / "quality_report.json"
        hits = publication_guard.find_sensitive_content(
            report.read_text(encoding="utf-8"))
        self.assertEqual(hits, [])

    def test_detects_proxy_uri_and_tokens(self):
        self.assertIn("proxy_uri", publication_guard.find_sensitive_content(
            "leak ss://YWVzLTI1Ni1nY206cHc@1.2.3.4:8388#x"))
        self.assertIn("proxy_uri", publication_guard.find_sensitive_content(
            "vless://uuid@host:443?security=reality"))
        self.assertIn("github_token", publication_guard.find_sensitive_content(
            "ghp_" + "A" * 36))
        self.assertIn("private_key", publication_guard.find_sensitive_content(
            "-----BEGIN RSA PRIVATE KEY-----"))

    def test_no_false_positive_on_hashes_and_words(self):
        clean = ('{"node": "9f86d081884c7d659a2feaa0c55ad015",'
                 ' "note": "task-based ranking, risk-free"}')
        self.assertEqual(publication_guard.find_sensitive_content(clean), [])

    def test_detects_socks_hysteria_and_userinfo(self):
        self.assertIn("proxy_uri", publication_guard.find_sensitive_content(
            "socks://user:pass@1.2.3.4:1080"))
        self.assertIn("proxy_uri", publication_guard.find_sensitive_content(
            "hysteria://host:443?auth=secret"))
        self.assertIn("url_userinfo", publication_guard.find_sensitive_content(
            "http://user:pass@example.org:8080/list"))

    def test_detects_query_credentials_but_not_benign_params(self):
        # 2026-12-08 实测：报告里存过带 secret= 的 t.me/proxy 链接。
        # 本模式 05:00 轮报告洗净后才补上（见 publication_guard 注释）。
        self.assertIn("url_query_credential", publication_guard.find_sensitive_content(
            '"https://t.me/proxy?server=1.2.3.4&port=443&secret=dd11223344556677889900aabbccddeeff"'))
        self.assertIn("url_query_credential", publication_guard.find_sensitive_content(
            '"https://example.com/sub?token=abc123"'))
        self.assertEqual(publication_guard.find_sensitive_content(
            '"https://t.me/proxy?server=1.2.3.4&port=443"'), [])


class SanitizePublicUrlTests(unittest.TestCase):
    """写入公开报告前的 URL 凭据剥离（2026-12-08 审查整改）。"""

    def test_strips_query_credentials_and_userinfo(self):
        self.assertEqual(
            collector.sanitize_public_url(
                "https://t.me/proxy?server=1.2.3.4&port=443&secret=ddaa"),
            "https://t.me/proxy?server=1.2.3.4&port=443")
        self.assertEqual(
            collector.sanitize_public_url("https://user:pw@example.com/sub?token=t1&x=1"),
            "https://example.com/sub?x=1")

    def test_clean_url_untouched(self):
        url = "https://raw.githubusercontent.com/a/b/main/sub.txt"
        self.assertEqual(collector.sanitize_public_url(url), url)

    def test_discovered_sources_are_stored_sanitized(self):
        now = collector.datetime.datetime(2026, 12, 8, tzinfo=collector.datetime.timezone.utc)
        stored = {"https://example.com/s?api_key=K": {"f": now.isoformat(), "l": now.isoformat(), "ok": 1, "empty": 0}}
        out = collector.update_discovered_sources(stored, {}, set(), now)
        self.assertIn("https://example.com/s", out)
        self.assertNotIn("https://example.com/s?api_key=K", out)


class DoubaoHardeningTests(unittest.TestCase):
    """豆包审查采纳项（2026-12-01）：抓取兜底、坏头、统计口径。"""

    def test_fetch_source_safely_swallows_unexpected_error(self):
        import unittest.mock
        url = "https://raw.githubusercontent.com/example/x/main/sub"
        key = ("raw.githubusercontent.com", "RuntimeError")
        before = collector.get_source_failure_counts()
        with unittest.mock.patch.object(
                collector, "fetch_source", side_effect=RuntimeError("boom")):
            self.assertEqual(collector._fetch_source_safely(url), [])
        after = collector.get_source_failure_counts()
        self.assertEqual(after.get(key, 0), before.get(key, 0) + 1)

    def test_non_numeric_content_length_is_ignored(self):
        import time as _time
        import unittest.mock

        class FakeResp:
            status_code = 200
            headers = {"Content-Length": "not-a-number"}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def iter_content(self, chunk_size=16384):
                yield b"ss://abc"

        with unittest.mock.patch.object(
                collector.requests, "get", return_value=FakeResp()):
            data = collector._fetch_url_bytes(
                "https://example.org/sub", _time.monotonic() + 30)
        self.assertEqual(data, b"ss://abc")

    def test_oversized_content_length_still_rejected(self):
        import time as _time
        import unittest.mock

        class FakeResp:
            status_code = 200
            headers = {"Content-Length": str(collector.MAX_SOURCE_BYTES + 1)}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def iter_content(self, chunk_size=16384):
                yield b""

        with unittest.mock.patch.object(
                collector.requests, "get", return_value=FakeResp()):
            with self.assertRaises(ValueError):
                collector._fetch_url_bytes(
                    "https://example.org/sub", _time.monotonic() + 30)

    def test_history_streak_counts_consecutive_passes(self):
        import datetime as _dt
        line = "ss://YWVzLTI1Ni1nY206cHc@203.0.113.7:8388#x"
        t0 = _dt.datetime(2026, 12, 1, 0, 0, tzinfo=_dt.timezone.utc)
        h = collector.update_node_history({}, [], [line], t0)
        key = collector.history_key(line)
        self.assertEqual(h[key]["s"], 1)
        h = collector.update_node_history(
            h, [], [line], t0 + _dt.timedelta(hours=1))
        self.assertEqual(h[key]["s"], 2)
        # 断档（距上次测通 5 小时）→ 重新计数
        h = collector.update_node_history(
            h, [], [line], t0 + _dt.timedelta(hours=6))
        self.assertEqual(h[key]["s"], 1)
        # 只测活不测通不涨 streak
        h = collector.update_node_history(
            h, [line], [], t0 + _dt.timedelta(hours=7))
        self.assertEqual(h[key]["s"], 1)
        self.assertEqual(collector._history_streak(h[key]), 1)
        self.assertEqual(collector._history_streak(None), 0)
        self.assertEqual(collector._history_streak({}), 0)

    def test_publish_floor(self):
        self.assertTrue(collector._below_publish_floor(0))
        self.assertTrue(collector._below_publish_floor(
            collector.MIN_PUBLISH_NODES - 1))
        self.assertFalse(collector._below_publish_floor(
            collector.MIN_PUBLISH_NODES))
        self.assertFalse(collector._below_publish_floor(24))

    def test_source_fallbacks_loader_filters_unlisted(self):
        import tempfile
        from pathlib import Path
        primary = "https://raw.githubusercontent.com/a/b/main/sub.txt"
        good = "https://cdn.jsdelivr.net/gh/a/b@main/sub.txt"
        payload = {
            primary: [good, "https://evil.example.com/x.txt", primary],
            "https://evil.example.com/main.txt": [good],
            "not-a-dict-list": "oops",
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fb.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            with unittest.mock.patch.object(
                    collector, "SOURCE_FALLBACKS", path):
                loaded = collector._load_source_fallbacks()
        self.assertEqual(loaded, {primary: [good]})

    def test_ip_api_endpoints_use_http(self):
        # ip-api 免费档对 HTTPS 一律返回 status=fail（2026-12-02 实测），
        # 端点必须是 HTTP，否则出口分类与地区兜底会静默失效。
        from urllib.parse import urlparse
        for endpoint in (collector.EGRESS_BATCH_API, collector.GEOIP_ENDPOINT):
            self.assertEqual(urlparse(endpoint).scheme, "http", endpoint)

    def test_classify_egress_ips_parses_batch(self):
        payload = json.dumps([
            {"status": "success", "countryCode": "JP", "proxy": False,
             "hosting": False, "mobile": False, "query": "8.8.8.8"},
            {"status": "success", "countryCode": "US", "proxy": False,
             "hosting": True, "mobile": False, "query": "1.1.1.1"},
        ]).encode()

        class FakeResp:
            status_code = 200
            headers = {}
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def iter_content(self, chunk_size=65536):
                yield payload

        with unittest.mock.patch.object(
                collector.requests, "post", return_value=FakeResp()):
            result = collector.classify_egress_ips(["8.8.8.8", "1.1.1.1"])
        self.assertEqual(result["8.8.8.8"]["region"], "JP")
        self.assertEqual(result["8.8.8.8"]["type"], "residential")
        self.assertEqual(result["1.1.1.1"]["type"], "datacenter")

    def test_fetch_with_fallbacks_switches_on_empty(self):
        primary = "https://raw.githubusercontent.com/a/b/main/sub.txt"
        fallback = "https://cdn.jsdelivr.net/gh/a/b@main/sub.txt"
        node = "ss://YWVzLTI1Ni1nY206cHc@203.0.113.7:8388#x"
        calls = []

        def fake_fetch(url):
            calls.append(url)
            return [node] if url == fallback else []

        collector.FALLBACK_HITS = 0
        with unittest.mock.patch.object(
                collector, "_fetch_source_safely", side_effect=fake_fetch):
            result = collector._fetch_source_with_fallbacks(
                primary, {primary: [fallback]})
            empty = collector._fetch_source_with_fallbacks(
                primary, {primary: []})
        self.assertEqual(result, [node])
        self.assertEqual(empty, [])
        self.assertEqual(calls, [primary, fallback, primary])
        self.assertEqual(collector.FALLBACK_HITS, 1)
        collector.FALLBACK_HITS = 0

    def test_classify_test_exception(self):
        self.assertEqual(
            collector._classify_test_exception(TimeoutError("t")), "timeout")
        self.assertEqual(
            collector._classify_test_exception(OSError("conn reset")),
            "timeout")
        self.assertEqual(
            collector._classify_test_exception(ValueError("bad")),
            "internal_error")
        self.assertEqual(
            collector._classify_test_exception(RuntimeError("bug")),
            "internal_error")

    def test_node_unresolved_vs_private(self):
        import unittest.mock
        domain_line = "ss://YWVzLTI1Ni1nY206cHc@dead.example:8388#x"
        literal_line = "ss://YWVzLTI1Ni1nY206cHc@192.168.1.1:8388#x"
        with unittest.mock.patch.object(
                collector, "resolve_public_addresses", return_value=[]):
            # IP 字面量非公网 → private（不走 getent）
            status, *_ = collector.test_node(literal_line)
            self.assertEqual(status, "private")
            # 域名 getent 失败 → unresolved
            failed = unittest.mock.Mock(returncode=2, stdout="")
            with unittest.mock.patch.object(
                    collector.subprocess, "run", return_value=failed):
                status, *_ = collector.test_node(domain_line)
            self.assertEqual(status, "unresolved")
            # 域名解析得到地址但全非公网 → private
            resolved = unittest.mock.Mock(
                returncode=0, stdout="10.0.0.1 STREAM dead.example\n")
            with unittest.mock.patch.object(
                    collector.subprocess, "run", return_value=resolved):
                status, *_ = collector.test_node(domain_line)
            self.assertEqual(status, "private")


class ClashYamlTests(unittest.TestCase):
    """Clash YAML 订阅转换：协议映射、跳过规则与真实文件形态。"""

    SAMPLE = """
proxies:
  - name: ss-node
    server: 203.0.113.10
    port: 8388
    type: ss
    cipher: aes-256-gcm
    password: <redacted>
  - name: ss-plugin
    server: 203.0.113.11
    port: 8388
    type: ss
    cipher: aes-256-gcm
    password: pw
    plugin: obfs
  - name: ssr-node
    server: 203.0.113.12
    port: 8388
    type: ssr
    cipher: aes-256-cfb
    password: pw
    protocol: origin
    obfs: plain
  - name: vless-reality
    server: 203.0.113.13
    port: 443
    type: vless
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    flow: xtls-rprx-vision
    servername: example.com
    reality-opts:
      public-key: PUBKEY
      short-id: ab12
    client-fingerprint: chrome
  - name: trojan-grpc
    server: 203.0.113.14
    port: 443
    type: trojan
    password: tpw
    sni: t.example.com
    network: grpc
    grpc-opts:
      grpc-service-name: mysvc
  - name: hy2-node
    server: 203.0.113.15
    port: 443
    type: hysteria2
    password: hpw
    sni: h.example.com
  - name: socks-node
    server: 203.0.113.16
    port: 1080
    type: socks5
    username: user1
    password: pw1
"""

    def test_conversion_and_skips(self):
        uris = collector.decode_subscription(self.SAMPLE)
        by_proto = {}
        for uri in uris:
            by_proto.setdefault(collector.get_protocol(uri), []).append(uri)
        # ss 插件型跳过、ssr 跳过；其余各 1 条。
        self.assertEqual(len(by_proto.get("ss", [])), 1)
        self.assertNotIn("ssr", by_proto)
        self.assertEqual(len(by_proto.get("vless", [])), 1)
        self.assertIn("security=reality", by_proto["vless"][0])
        self.assertIn("pbk=PUBKEY", by_proto["vless"][0])
        self.assertIn("flow=xtls-rprx-vision", by_proto["vless"][0])
        self.assertEqual(len(by_proto.get("trojan", [])), 1)
        self.assertIn("type=grpc", by_proto["trojan"][0])
        self.assertIn("serviceName=mysvc", by_proto["trojan"][0])
        self.assertEqual(len(by_proto.get("hysteria2", [])), 1)
        self.assertEqual(len(by_proto.get("socks5", [])), 1)
        self.assertIn("user1:pw1@", by_proto["socks5"][0])

    def test_garbage_yaml_returns_empty(self):
        self.assertEqual(collector.clash_yaml_to_uris("proxies: [unclosed"), [])
        self.assertEqual(collector.clash_yaml_to_uris("no proxies here"), [])


class ByxiaoxiTests(unittest.TestCase):
    """小汐搬运解析器：帖子定位（最新优先、保尾斜杠）与 HTML 提取。"""

    CHANNEL = """
    <a href="https://blog.banyunxiaoxi.icu/2026/11/20/2026-11-20-post/">old</a>
    <a href="https://blog.banyunxiaoxi.icu/2026/11/21/2026-11-21-post/">new</a>
    <a href="https://blog.banyunxiaoxi.icu/2026/11/21/2026-11-21-post/">dup</a>
    """

    def test_post_urls_newest_first_keep_trailing_slash(self):
        posts = collector.extract_byxiaoxi_post_urls(self.CHANNEL)
        self.assertEqual(len(posts), 2)
        self.assertIn("2026-11-21", posts[0])
        self.assertTrue(posts[0].endswith("/"))

    def test_post_html_to_uris(self):
        page = """
        <p>ss://YWVzLTI1Ni1nY206cHc@203.0.113.10:8388#node1</p>
        <code>vless://11111111-2222-3333-4444-555555555555@203.0.113.11:443?security=tls&amp;type=ws</code>
        <p>ss://YWVzLTI1Ni1nY206cHc@203.0.113.10:8388#node1</p>
        """
        uris = collector.byxiaoxi_post_to_uris(page)
        self.assertEqual(len(uris), 2)  # 重复列示去重
        self.assertTrue(any(u.startswith("ss://") for u in uris))
        vless = [u for u in uris if u.startswith("vless://")][0]
        self.assertIn("&type=ws", vless)  # &amp; 已还原

    def test_ss_gate_unverified_exploration(self):
        def ss(host):
            import base64 as _b64
            ui = _b64.b64encode(b"aes-256-gcm:pw").decode()
            return (f"ss://{ui}@{host}:8388#s",
                    {"download_mbps": 5.0, "egress_type": "datacenter"})
        nodes = [ss(f"198.51.100.{i}") for i in range(1, 6)]
        nodes.append(ss("202.50.253.99"))  # 认证段内
        import ipaddress as _ip
        nets = [_ip.ip_network("202.50.253.0/24")]
        kept, stats = collector.apply_field_evidence_shaping(nodes, nets)
        kept_uris = [u for u, _ in kept]
        self.assertIn(nodes[-1][0], kept_uris)       # 认证 SS 全保
        self.assertEqual(len(kept), 1 + collector.SS_EXPLORATION_SLOTS)
        self.assertEqual(stats["ss_exploration_dropped"], 2)

    def test_hysteria_anytls_socks_mapping(self):
        sample = """
proxies:
  - {name: hy1, server: 203.0.113.20, port: 443, type: hysteria, auth_str: pw1, sni: a.com, up: 50, down: '100 Mbps'}
  - {name: at, server: 203.0.113.21, port: 443, type: anytls, password: pw2, sni: b.com}
  - {name: sk, server: 203.0.113.22, port: 1080, type: socks, username: u, password: p}
"""
        uris = collector.clash_yaml_to_uris(sample)
        self.assertEqual(len(uris), 3)
        hy1 = [u for u in uris if u.startswith("hysteria://")][0]
        self.assertIn("auth=pw1", hy1)
        self.assertIn("peer=a.com", hy1)
        self.assertIn("downmbps=100", hy1)
        self.assertTrue(any(u.startswith("anytls://pw2@") for u in uris))
        self.assertTrue(any(u.startswith("socks5://u:p@") for u in uris))

    def test_byxiaoxi_resolve_swallows_exceptions(self):
        import datetime as _dt
        original = collector._fetch_text
        collector._fetch_text = lambda url: (_ for _ in ()).throw(RuntimeError("boom"))
        try:
            self.assertEqual(
                collector.resolve_byxiaoxi_nodes(
                    _dt.datetime.now(_dt.timezone.utc)), [])
        finally:
            collector._fetch_text = original
