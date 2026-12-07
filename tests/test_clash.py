"""Clash YAML 输出测试：URI -> Mihomo proxy 转换与完整配置结构。

与 Shadowrocket 订阅共用同一批发布节点；这里保证当前发布白名单
涉及的协议（SS、Hysteria2、SOCKS5、VLESS Vision/gRPC）转换正确，
且生成的 YAML 能被 PyYAML 读回、也能被仓库自己的 Clash 源解析器
（clash_yaml_to_uris）逆向读回同等数量的节点。
"""
import base64
import json
import unittest

import yaml

from scripts import collector

SS_USERINFO = base64.urlsafe_b64encode("aes-128-gcm:secret".encode()).decode().rstrip("=")
SS_LINE = f"ss://{SS_USERINFO}@103.152.69.9:8388#%E6%97%A5%E6%9C%AC%20SS%2001"
HY2_LINE = "hysteria2://passw0rd@hy2.example.com:443?sni=hy2.example.com#%E7%BE%8E%E5%9B%BD%20HY2%2001"
SOCKS_LINE = "socks5://user:pass@203.0.113.8:1080#SOCKS%2001"
VLESS_VISION = (
    "vless://11111111-2222-3333-4444-555555555555@vl.example.com:443"
    "?encryption=none&security=reality&sni=www.example.com&fp=chrome"
    "&pbk=PUBLICKEY&sid=ab12&flow=xtls-rprx-vision&type=tcp#VLESS%2001"
)
VLESS_GRPC = (
    "vless://11111111-2222-3333-4444-555555555555@vl2.example.com:443"
    "?encryption=none&security=tls&sni=vl2.example.com&type=grpc"
    "&serviceName=grpcsvc#VLESS%20GRPC"
)


class UriToClashProxyTests(unittest.TestCase):
    def test_ss(self):
        proxy = collector.uri_to_clash_proxy(SS_LINE)
        self.assertEqual(proxy["type"], "ss")
        self.assertEqual(proxy["cipher"], "aes-128-gcm")
        self.assertEqual(proxy["password"], "secret")
        self.assertEqual(proxy["server"], "103.152.69.9")
        self.assertEqual(proxy["port"], 8388)
        self.assertIn("日本", proxy["name"])

    def test_ss_with_plugin_is_skipped(self):
        line = SS_LINE.split("#")[0] + "?plugin=obfs-local%3Bobfs%3Dhttp#x"
        self.assertIsNone(collector.uri_to_clash_proxy(line))

    def test_hysteria2(self):
        proxy = collector.uri_to_clash_proxy(HY2_LINE)
        self.assertEqual(proxy["type"], "hysteria2")
        self.assertEqual(proxy["password"], "passw0rd")
        self.assertEqual(proxy["sni"], "hy2.example.com")

    def test_socks5_with_auth(self):
        proxy = collector.uri_to_clash_proxy(SOCKS_LINE)
        self.assertEqual(proxy["type"], "socks5")
        self.assertEqual(proxy["username"], "user")
        self.assertEqual(proxy["password"], "pass")

    def test_socks5_base64_userinfo(self):
        creds = base64.urlsafe_b64encode("bob:pw2".encode()).decode().rstrip("=")
        proxy = collector.uri_to_clash_proxy(f"socks5://{creds}@203.0.113.9:1081#s")
        self.assertEqual(proxy["username"], "bob")
        self.assertEqual(proxy["password"], "pw2")

    def test_vless_reality_vision(self):
        proxy = collector.uri_to_clash_proxy(VLESS_VISION)
        self.assertEqual(proxy["type"], "vless")
        self.assertEqual(proxy["flow"], "xtls-rprx-vision")
        self.assertTrue(proxy["tls"])
        self.assertEqual(proxy["reality-opts"]["public-key"], "PUBLICKEY")
        self.assertEqual(proxy["reality-opts"]["short-id"], "ab12")
        self.assertEqual(proxy["client-fingerprint"], "chrome")

    def test_vless_grpc(self):
        proxy = collector.uri_to_clash_proxy(VLESS_GRPC)
        self.assertEqual(proxy["network"], "grpc")
        self.assertEqual(proxy["grpc-opts"]["grpc-service-name"], "grpcsvc")

    def test_vmess(self):
        doc = {"v": "2", "ps": "VMess 01", "add": "vm.example.com", "port": "443",
               "id": "11111111-2222-3333-4444-555555555555", "aid": "0",
               "scy": "auto", "net": "ws", "host": "cdn.example.com",
               "path": "/ws", "tls": "tls", "sni": "vm.example.com"}
        line = "vmess://" + base64.b64encode(json.dumps(doc).encode()).decode()
        proxy = collector.uri_to_clash_proxy(line)
        self.assertEqual(proxy["type"], "vmess")
        self.assertEqual(proxy["network"], "ws")
        self.assertEqual(proxy["ws-opts"]["headers"]["Host"], "cdn.example.com")
        self.assertTrue(proxy["tls"])

    def test_invalid_line_returns_none(self):
        self.assertIsNone(collector.uri_to_clash_proxy("not a uri"))
        self.assertIsNone(collector.uri_to_clash_proxy("ss://%%%"))


class ClashProxyToUriTests(unittest.TestCase):
    def test_ss_userinfo_is_base64url_without_padding(self):
        # 密码含会让标准 base64 产生 / 与 + 的字符：SIP002 要求
        # base64url 且无填充，否则链接结构被破坏、密码取不回来。
        password = "Qt?_i~]Yjjadjl"
        raw = f"aes-256-gcm:{password}".encode()
        self.assertIn("/", base64.b64encode(raw).decode())
        self.assertIn("+", base64.b64encode(raw).decode())
        proxy = {"type": "ss", "name": "SS special", "server": "1.2.3.4",
                 "port": 8388, "cipher": "aes-256-gcm", "password": password}
        uri = collector.clash_proxy_to_uri(proxy)
        self.assertIsNotNone(uri)
        userinfo = uri.split("://", 1)[1].split("@", 1)[0]
        self.assertNotIn("/", userinfo)
        self.assertNotIn("+", userinfo)
        self.assertNotIn("=", userinfo)
        back = collector.uri_to_clash_proxy(uri)
        self.assertEqual(back["cipher"], "aes-256-gcm")
        self.assertEqual(back["password"], password)


class BuildClashConfigTests(unittest.TestCase):
    LINES = [SS_LINE, HY2_LINE, SOCKS_LINE, VLESS_VISION, VLESS_GRPC]

    def test_config_structure(self):
        config = collector.build_clash_config(self.LINES)
        self.assertEqual(len(config["proxies"]), 5)
        names = [p["name"] for p in config["proxies"]]
        self.assertEqual(len(names), len(set(names)))
        groups = {g["name"]: g for g in config["proxy-groups"]}
        for name in names:
            self.assertIn(name, groups["♻️ 自动选择"]["proxies"])
            self.assertIn(name, groups["🚀 节点选择"]["proxies"])
        self.assertEqual(config["rules"][-1], "MATCH,🐟 漏网之鱼")

    def test_fallback_group_is_default(self):
        # 故障转移（2026-12-08）：fallback 组含全部节点、且是节点
        # 选择的第一顺位（新默认）——单条死了自动换下一条。
        config = collector.build_clash_config(self.LINES)
        groups = {g["name"]: g for g in config["proxy-groups"]}
        self.assertEqual(groups["🔰 故障转移"]["type"], "fallback")
        names = [p["name"] for p in config["proxies"]]
        self.assertEqual(groups["🔰 故障转移"]["proxies"], names)
        self.assertEqual(groups["🚀 节点选择"]["proxies"][0], "🔰 故障转移")

    def test_shunting_groups_and_rules(self):
        config = collector.build_clash_config(self.LINES)
        groups = {g["name"]: g for g in config["proxy-groups"]}
        # 地区 url-test 组带与 .conf 一致的过滤；自动前置 300 秒一测
        for region in collector._CLASH_REGIONS:
            self.assertEqual(groups[region]["type"], "url-test")
            self.assertEqual(groups[region]["filter"],
                             collector.CLASH_REGION_FILTERS[region])
            self.assertEqual(groups[region]["interval"], 900)
        self.assertEqual(groups["自动前置"]["type"], "url-test")
        self.assertEqual(groups["自动前置"]["interval"], 300)
        self.assertEqual(groups["自动前置"]["filter"], collector.CLASH_FRONT_FILTER)
        # 服务组齐全且默认项（第一位）与 .conf 的 policy-select-name 对齐
        for name, members in collector.CLASH_SERVICE_GROUPS.items():
            self.assertEqual(groups[name]["type"], "select")
            self.assertEqual(groups[name]["proxies"], members)
        self.assertEqual(groups["AI"]["proxies"][0], "🚀 节点选择")
        self.assertEqual(groups["苹果服务"]["proxies"][0], "DIRECT")
        # 规则集 provider 与规则引用一一对应，目标组都存在
        providers = config["rule-providers"]
        self.assertEqual(set(providers), set(collector.CLASH_RULE_PROVIDERS))
        for provider in providers.values():
            self.assertEqual(provider["behavior"], "classical")
            self.assertTrue(provider["url"].startswith("https://"))
        group_names = set(groups) | {"DIRECT"}
        for rule in config["rules"]:
            parts = rule.split(",")
            if parts[0] == "RULE-SET":
                self.assertIn(parts[1], providers)
                self.assertIn(parts[2], group_names)
            elif parts[0] in ("DOMAIN-SUFFIX", "GEOIP"):
                self.assertIn(parts[2], group_names)
        self.assertIn("RULE-SET,ai,AI", config["rules"])
        self.assertIn("DOMAIN-SUFFIX,googleapis.com,谷歌服务", config["rules"])
        self.assertLess(config["rules"].index("RULE-SET,china,DIRECT"),
                        config["rules"].index("GEOIP,CN,DIRECT"))

    def test_dns_anti_leak_configuration(self):
        # 2026-12-05：防 DNS 泄露不变量——fake-ip 开启、主解析器是
        # 经节点组发出的国外 DoH、国内域名有独立 DoH 分流策略，
        # 明文国内 DNS 只许出现在 default-nameserver（引导用）。
        text = collector.dump_clash_config(self.LINES)
        dns = yaml.safe_load(text)["dns"]
        self.assertEqual(dns["enhanced-mode"], "fake-ip")
        self.assertTrue(dns["respect-rules"])
        for server in dns["nameserver"]:
            self.assertTrue(server.startswith("https://"), server)
            self.assertIn("#🚀 节点选择", server)
        self.assertIn("geosite:cn", dns["nameserver-policy"])
        for server in dns["nameserver-policy"]["geosite:cn"]:
            self.assertTrue(server.startswith("https://"), server)
        self.assertNotIn("223.5.5.5", dns["nameserver"])

    def test_empty_or_unconvertible_returns_none(self):
        self.assertIsNone(collector.build_clash_config([]))
        self.assertIsNone(collector.dump_clash_config(["not a uri"]))

    def test_yaml_round_trip_through_own_parser(self):
        text = collector.dump_clash_config(self.LINES)
        self.assertIsNotNone(text)
        data = yaml.safe_load(text)
        self.assertEqual(len(data["proxies"]), 5)
        uris = collector.clash_yaml_to_uris(text)
        self.assertEqual(len(uris), 5)
        protocols = {collector.get_protocol(u) for u in uris}
        self.assertEqual(protocols, {"ss", "hysteria2", "socks5", "vless"})


if __name__ == "__main__":
    unittest.main()
