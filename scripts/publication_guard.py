"""Fail-closed checks for public artifacts; never inspect or alter subscription contents."""
import json
import re
from pathlib import Path

MAX_REPORT_BYTES = 5 * 1024 * 1024
MAX_SUBSCRIPTION_BYTES = 2 * 1024 * 1024
SENSITIVE_PATTERNS = {
    "proxy_uri": re.compile(
        r"(?:ss|ssr|vmess|vless|trojan|hysteria|hysteria2|hy2|tuic|anytls|socks(?:5)?)://[^\s\"']+",
        re.IGNORECASE,
    ),
    "github_token": re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"),
    "github_pat": re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    "openai_key": re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9]{20,}"),
    "aws_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "private_key": re.compile(r"BEGIN [A-Z ]*PRIVATE KEY"),
    "url_userinfo": re.compile(r"https?://[^/\s:@]+:[^/@\s]+@", re.IGNORECASE),
    # 查询串里的凭据参数：发现源地址原样写进公开报告时，带
    # ?token= / &secret= 的链接等于把令牌公开（2026-12-08 实测
    # 报告里有 4 条 t.me/proxy 的 secret=）。参数名集合与
    # collector.sanitize_public_url 的剥离口径保持一致——写入
    # 前剥离是第一道，这道是兜底。本模式是分两步上的：05:00 轮
    # 报告已由剥离洗净（2026-12-08 05:20 核查：全文 0 命中），
    # 才补上，否则会先把存量报告判死。
    "url_query_credential": re.compile(
        r"[?&](?:token|api[_-]?key|access[_-]?token|secret|password|passwd)="
        r"[^&\s\"']+",
        re.IGNORECASE,
    ),
}


def find_sensitive_content(text: str) -> list[str]:
    """返回文本命中的敏感模式名（去重保序）；干净文本返回空列表。

    敏感扫描的唯一实现（审查整改，2026-12-08）：collector 里曾
    有一份几乎逐字相同且已漂移的副本（proxy_uri 缺 IGNORECASE），
    生产链无人调用、只有测试在用，已删除并统一到这里。
    """
    return [name for name, pattern in SENSITIVE_PATTERNS.items()
            if pattern.search(text)]


def _read_regular_file(path: Path, max_bytes: int) -> str:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{path.name}: expected a regular non-symlink file")
    if path.stat().st_size > max_bytes:
        raise ValueError(f"{path.name}: exceeds {max_bytes} byte limit")
    return path.read_text(encoding="utf-8")


def validate_public_artifacts(directory: Path) -> list[str]:
    errors = []
    directory = Path(directory)
    if not directory.is_dir():
        return ["artifact directory is missing"]

    allowed = {"shadowrocket.txt", "clash.yaml", "quality_report.json"}
    unexpected = sorted(p.name for p in directory.iterdir() if p.name not in allowed)
    if unexpected:
        errors.append("unexpected artifact files: " + ", ".join(unexpected))

    for name, limit in (
        ("shadowrocket.txt", MAX_SUBSCRIPTION_BYTES),
        ("quality_report.json", MAX_REPORT_BYTES),
    ):
        path = directory / name
        try:
            text = _read_regular_file(path, limit)
        except (OSError, UnicodeError, ValueError) as exc:
            errors.append(str(exc))
            continue
        if not text.strip():
            errors.append(f"{name}: file is empty")
        if name == "quality_report.json":
            try:
                report = json.loads(text)
                if not isinstance(report, dict):
                    errors.append("quality_report.json: top level must be an object")
            except json.JSONDecodeError:
                errors.append("quality_report.json: invalid JSON")
            for pattern_name, pattern in SENSITIVE_PATTERNS.items():
                if pattern.search(text):
                    errors.append(f"quality_report.json: sensitive pattern detected ({pattern_name})")

    clash = directory / "clash.yaml"
    if clash.exists() or clash.is_symlink():
        try:
            clash_text = _read_regular_file(clash, MAX_SUBSCRIPTION_BYTES)
            if not clash_text.strip():
                errors.append("clash.yaml: file is empty")
            else:
                # 成品结构验证（只看结构键与分组名，不解析节点内容）：
                # 生成器回归导致分组/规则缺失时，在发布前拦下，而不是
                # 等用户导入后才发现订阅不可用。
                for needle, label in (
                    ("proxies:", "proxies section"),
                    ("proxy-groups:", "proxy-groups section"),
                    ("rules:", "rules section"),
                    ("🚀 节点选择", "core group 🚀 节点选择"),
                    ("♻️ 自动选择", "core group ♻️ 自动选择"),
                ):
                    if needle not in clash_text:
                        errors.append(f"clash.yaml: missing {label}")
                if "\n- name:" not in clash_text and not clash_text.startswith("- name:"):
                    errors.append("clash.yaml: no proxy entries found")
        except (OSError, UnicodeError, ValueError) as exc:
            errors.append(str(exc))
    return errors


if __name__ == "__main__":
    import sys
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("docs")
    failures = validate_public_artifacts(target)
    if failures:
        print("\n".join(failures), file=sys.stderr)
        sys.exit(1)
    print("Public artifact guard passed.")
