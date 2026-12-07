import json
import tempfile
import unittest
from pathlib import Path

from scripts.publication_guard import validate_public_artifacts


class PublicationGuardTests(unittest.TestCase):
    def write_valid(self, root):
        (root / "shadowrocket.txt").write_text("c3ludGhldGljLXN1YnNjcmlwdGlvbg==\\n", encoding="utf-8")
        (root / "quality_report.json").write_text(json.dumps({
            "generated_at": "2026-01-01T00:00:00+00:00",
            "node_history": {"0123456789abcdef": {"seen": 2}},
            "discovered_sources": {"https://example.org/list.txt": {"ok": 1}},
        }), encoding="utf-8")

    def test_clash_structure_validation(self):
        valid_clash = (
            "proxies:\n"
            "- name: node-a\n"
            "  server: 203.0.113.7\n"
            "proxy-groups:\n"
            "- name: 🚀 节点选择\n"
            "- name: ♻️ 自动选择\n"
            "rules:\n"
            "- MATCH,🚀 节点选择\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_valid(root)
            (root / "clash.yaml").write_text(valid_clash, encoding="utf-8")
            self.assertEqual(validate_public_artifacts(root), [])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_valid(root)
            broken = valid_clash.replace("- name: ♻️ 自动选择\n", "")
            (root / "clash.yaml").write_text(broken, encoding="utf-8")
            errors = validate_public_artifacts(root)
            self.assertTrue(any("clash.yaml" in e for e in errors), errors)

    def test_rejects_query_credential_in_quality_report(self):
        # 2026-12-08：带 ?token= / &secret= 的源地址原样进公开报告
        # 等于公开令牌，守卫必须拦下（写入侧另有剥离作第一道）。
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_valid(root)
            report = json.loads((root / "quality_report.json").read_text(encoding="utf-8"))
            report["discovered_sources"] = {
                "https://t.me/proxy?server=1.2.3.4&port=443&secret=ddaa": {"ok": 1}}
            (root / "quality_report.json").write_text(json.dumps(report), encoding="utf-8")
            errors = validate_public_artifacts(root)
            self.assertTrue(any("url_query_credential" in e for e in errors), errors)

    def test_accepts_expected_public_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_valid(root)
            self.assertEqual(validate_public_artifacts(root), [])

    def test_rejects_proxy_uri_in_quality_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_valid(root)
            report = json.loads((root / "quality_report.json").read_text())
            report["unexpected"] = "vless://uuid@example.org:443"
            (root / "quality_report.json").write_text(json.dumps(report))
            self.assertTrue(any("proxy_uri" in error for error in validate_public_artifacts(root)))

    def test_rejects_socks_and_hysteria_uris_in_quality_report(self):
        for payload in ("socks://user:pass@example.org:1080",
                        "hysteria://example.org:443?auth=x"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self.write_valid(root)
                report = json.loads((root / "quality_report.json").read_text())
                report["unexpected"] = payload
                (root / "quality_report.json").write_text(json.dumps(report))
                self.assertTrue(any(
                    "proxy_uri" in error
                    for error in validate_public_artifacts(root)), payload)

    def test_rejects_token_in_quality_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_valid(root)
            report = json.loads((root / "quality_report.json").read_text())
            report["debug"] = "ghp_" + "A" * 30
            (root / "quality_report.json").write_text(json.dumps(report))
            self.assertTrue(any("github_token" in error for error in validate_public_artifacts(root)))

    def test_rejects_unexpected_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_valid(root)
            (root / "debug.log").write_text("private data")
            self.assertTrue(any("unexpected artifact" in error for error in validate_public_artifacts(root)))

    def test_requires_quality_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "shadowrocket.txt").write_text("synthetic")
            self.assertTrue(any("quality_report.json" in error for error in validate_public_artifacts(root)))


if __name__ == "__main__":
    unittest.main()
