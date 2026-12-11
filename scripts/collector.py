"""collector: 节点采集主流程。

模块划分（2026-11-25 重构，行为不变）：
  - scripts/uri_parse.py：URI 解析原语（decode_base64 / get_protocol /
    get_endpoint / get_dedup_key / first_query_value），本模块 re-export
    全部名字，保持既有导入与测试 patch 边界不变。
  - scripts/clash.py：Clash <-> URI 互转与 Clash 配置生成
    （clash_proxy_to_uri / uri_to_clash_proxy / build_clash_config /
    dump_clash_config / CLASH_* 常量），同样由本模块 re-export。
  - scripts/speedtest.py：sing-box 隧道测速（亚洲通道单独截止
    与大陆下载目标、连不上复核重试）；scripts/discovery.py：
    固定渠道的新源发现；scripts/http_fetch.py：collector 与
    discovery 共用的 HTTP 响应读取纪律；
    scripts/publication_guard.py：公开产物敏感内容守卫（唯一
    实现，含 find_sensitive_content）。
  本文件保留：配置常量、订阅解码、DNS 解析与地区推断 / GeoIP、
  出口 IP 分类、Globalping 大陆可达性预筛、节点历史与候选筛
  选、发布位配额分配与 WS 传输排除、质量报告、TCP 测活、源
  白名单与源抓取、特殊源解析（FreeClashNode / 小汐搬运）与
  main 主流程。
外部导入方 (tests / speedtest / discovery) 依赖的公开函数签名保持不变。
"""
import base64
import datetime
import functools
import ipaddress
import hashlib
import html
import json
import os
import random
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import requests

if __name__ == "__main__" and "collector" not in sys.modules:
    # 脚本模式（python scripts/collector.py）下，uri_parse 的
    # collector_module() 延迟导入会 import collector；不先登记的话
    # 本文件会被作为第二个模块实例再执行一遍，两份常量/缓存互不
    # 可见。先把 sys.modules["collector"] 指向 __main__ 自身。
    sys.modules["collector"] = sys.modules[__name__]

try:
    from .uri_parse import (
        decode_base64,
        get_dedup_key,
        get_endpoint,
        get_protocol,
    )
    from .clash import (
        CLASH_FRONT_FILTER,
        CLASH_REGION_FILTERS,
        CLASH_RULE_PROVIDERS,
        CLASH_SERVICE_GROUPS,
        _CLASH_REGIONS,
        build_clash_config,
        clash_proxy_to_uri,
        clash_yaml_to_uris,
        dump_clash_config,
        uri_to_clash_proxy,
    )
    from .http_fetch import read_response_bytes
except ImportError:  # 直接以脚本运行（python scripts/collector.py）
    from uri_parse import (
        decode_base64,
        get_dedup_key,
        get_endpoint,
        get_protocol,
    )
    from clash import (
        CLASH_FRONT_FILTER,
        CLASH_REGION_FILTERS,
        CLASH_RULE_PROVIDERS,
        CLASH_SERVICE_GROUPS,
        _CLASH_REGIONS,
        build_clash_config,
        clash_proxy_to_uri,
        clash_yaml_to_uris,
        dump_clash_config,
        uri_to_clash_proxy,
    )
    from http_fetch import read_response_bytes

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ROOT / "config" / "sources.txt"
PRIORITY_SOURCES = ROOT / "config" / "priority_sources.txt"
FIELD_VERIFIED_NETWORKS = ROOT / "config" / "field_verified_networks.txt"
DISCOVERY_CONFIG = ROOT / "config" / "discovery.json"
OUTPUT = ROOT / "docs" / "shadowrocket.txt"
CLASH_OUTPUT = ROOT / "docs" / "clash.yaml"
QUALITY_REPORT = ROOT / "docs" / "quality_report.json"

# ============ 可配置参数 ============
TIMEOUT = 3.0                 # TCP 连接超时（秒）
MAX_LATENCY = 2.5             # 最大可接受 TCP 建连延迟（秒）
TCP_SAMPLES = 3
MIN_SUCCESSFUL_SAMPLES = 2
MIN_PUBLISH_NODES = 8         # 发布下限：入选低于此数视为上游大面积异常，保留上一版
MAX_WORKERS = 30
NODE_DEADLINE = 5.0
DNS_TIMEOUT = 2.0
SOURCE_TIMEOUT = (4, 8)
SOURCE_DEADLINE = 20.0
SOURCE_RETRIES = 1
MAX_SOURCE_BYTES = 2_000_000
MAX_SOURCE_NODES = 5_000
MAX_TOTAL_NODES = 20_000
MAX_LINE_LENGTH = 8_192
MAX_SOURCES = 50
MAX_SOURCE_WORKERS = 10
MAX_TEST_CANDIDATES = 5_000
USER_AGENT = "shadowrocket-auto/1.0"

# 结构化失败统计：fetch_source 失败时按 (host, reason) 聚合，供 main
# 结束时打印与排查；只记主机名与异常类名，不记完整 URL/凭据。
SOURCE_FAILURE_COUNTS: dict[tuple[str, str], int] = {}


def _record_source_failure(url: str, reason: str) -> None:
    try:
        host = urllib.parse.urlsplit(url).hostname or "unknown"
    except Exception:
        host = "unknown"
    key = (host, str(reason))
    SOURCE_FAILURE_COUNTS[key] = SOURCE_FAILURE_COUNTS.get(key, 0) + 1


def get_source_failure_counts() -> dict:
    """返回源抓取失败聚合的副本 {(host, reason): count}。"""
    return dict(SOURCE_FAILURE_COUNTS)


def _print_source_failure_counts() -> None:
    counts = get_source_failure_counts()
    if counts:
        summary = ", ".join(
            f"{host}/{reason}={count}"
            for (host, reason), count in sorted(counts.items())
        )
        print(f"源抓取失败聚合: {summary}")


class DNSResolutionTimeout(Exception):
    """Raised when the external DNS lookup exceeds its hard deadline."""


# 协议优先级权重（数值越小越优先，同延迟时生效）
PROTOCOL_WEIGHT = {
    "vless": 0,
    "trojan": 1,
    "hysteria2": 1,
    "hy2": 1,
    "hysteria": 2,
    "tuic": 2,
    "vmess": 3,
    "ss": 4,
    "socks5": 5,
    "anytls": 1,
    "http": 6,
    "https": 6,
}
# ====================================


def atomic_write_text(path: Path, content: str) -> None:
    """Write a complete UTF-8 file beside its destination, then atomically replace it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent,
            prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)
            temporary_file.write(content)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())
        os.replace(temporary_path, path)
        temporary_path = None
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def decode_subscription(content: str) -> list[str]:
    content = content.strip()
    if not content:
        return []

    decoded = decode_base64(content)
    if decoded and ("://" in decoded or "\n" in decoded):
        content = decoded

    # Clash YAML 订阅（proxies: 结构）：转成 URI 列表再走统一管线。
    if "proxies:" in content:
        yaml_uris = clash_yaml_to_uris(content)
        if yaml_uris:
            return yaml_uris

    nodes = []
    for line in content.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and len(line) <= MAX_LINE_LENGTH:
            nodes.append(line)
            if len(nodes) >= MAX_SOURCE_NODES:
                break
    return nodes


def normalize_dns_name(host: str) -> str | None:
    """Return a strict ASCII DNS name; reject malformed labels and option-like input."""
    if not isinstance(host, str) or not host or host.startswith("-"):
        return None
    name = host[:-1] if host.endswith(".") else host
    if not name or name.endswith("."):
        return None
    try:
        ascii_name = name.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if len(ascii_name) > 253:
        return None
    labels = ascii_name.split(".")
    if any(
        not label or len(label) > 63
        or re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) is None
        for label in labels
    ):
        return None
    return ascii_name


def resolve_public_addresses(host: str) -> list[tuple]:
    """解析主机并拒绝非公网结果；域名结果单轮内缓存（见下）。

    IP 字面量与非法名不走缓存（便宜且测试替身常按次替换行为）；
    域名走 _resolve_domain_cached，同一 host 一轮只跑一次 getent。
    """
    # Fast path for literals / invalid names is inside the uncached helper;
    # only well-formed DNS names use the cache.
    try:
        ipaddress.ip_address(host)  # type: ignore[arg-type]
        return _resolve_public_addresses_impl(host)
    except Exception:
        pass
    if not isinstance(host, str) or normalize_dns_name(host) is None:
        return _resolve_public_addresses_impl(host)
    return list(_resolve_domain_cached(host))


class _EmptyResolution(Exception):
    """内部信号：解析结果为空。借它让 lru_cache 不缓存空结果。"""


@functools.lru_cache(maxsize=4096)
def _resolve_domain_cached_nonempty(host: str) -> tuple:
    result = tuple(_resolve_public_addresses_impl(host))
    if not result:
        # lru_cache 不缓存异常：一次瞬时失败（getent 返回空）若被缓存，
        # 整轮该主机的节点都会被误判不可达；空结果必须下次重新解析。
        raise _EmptyResolution(host)
    return result


def _resolve_domain_cached(host: str) -> tuple:
    try:
        return _resolve_domain_cached_nonempty(host)
    except _EmptyResolution:
        return ()


# 保持既有调用习惯：测试用 _resolve_domain_cached.cache_clear() 清缓存。
_resolve_domain_cached.cache_clear = _resolve_domain_cached_nonempty.cache_clear


def _resolve_public_addresses_impl(host: str) -> list[tuple]:
    """解析主机并拒绝非公网结果；域名解析由可超时终止的 getent 子进程执行。"""
    if not isinstance(host, str) or not host or len(host) > 253 or any(ord(c) < 33 or ord(c) == 127 for c in host) or any(c in host for c in "/\\\\?#@"):
        return []
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if not literal.is_global:
            return []
        try:
            return socket.getaddrinfo(str(literal), None, type=socket.SOCK_STREAM, flags=socket.AI_NUMERICHOST)
        except OSError:
            return []

    dns_name = normalize_dns_name(host)
    if not dns_name:
        return []

    try:
        # subprocess.run 会在 DNS_TIMEOUT 到期后终止并回收解析进程，避免永久卡住采集线程。
        completed = subprocess.run(
            ["getent", "ahosts", dns_name],
            check=False, capture_output=True, text=True, timeout=DNS_TIMEOUT,
        )
        if completed.returncode != 0:
            return []
        resolved = set()
        for line in completed.stdout.splitlines():
            fields = line.split()
            if fields:
                try:
                    address = ipaddress.ip_address(fields[0])
                except ValueError:
                    continue
                if not address.is_global:
                    return []
                resolved.add(str(address))
        if not resolved:
            return []
        results = []
        for address in sorted(resolved):
            results.extend(socket.getaddrinfo(address, None, type=socket.SOCK_STREAM, flags=socket.AI_NUMERICHOST))
        return results
    except subprocess.TimeoutExpired as exc:
        raise DNSResolutionTimeout(host) from exc
    except (OSError, UnicodeError, ValueError, TypeError):
        return []

def limit_candidates(candidates: list[str], stats: dict) -> list[str]:
    """Bound worst-case network work so scheduled runs finish within the job deadline."""
    skipped = max(0, len(candidates) - MAX_TEST_CANDIDATES)
    stats["skipped_limit"] = skipped
    return candidates[:MAX_TEST_CANDIDATES]


def is_public_ip(host: str) -> bool:
    """快速过滤明确的非公网 IP；域名在实际连接前只解析并验证一次。"""
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return isinstance(host, str) and bool(host) and len(host) <= 253
    except (TypeError, AttributeError):
        return False


REGION_KEYWORDS = {
    "HK": ("香港", "hong kong", "hongkong", "hkg", "🇭🇰"),
    "TW": ("台湾", "台灣", "taiwan", "taipei", "🇹🇼"),
    "JP": ("日本", "东京", "東京", "大阪", "japan", "tokyo", "osaka", "🇯🇵"),
    "SG": ("新加坡", "狮城", "singapore", "🇸🇬"),
    "KR": ("韩国", "韓國", "首尔", "首爾", "korea", "seoul", "🇰🇷"),
    "US": ("美国", "美國", "洛杉矶", "西雅图", "硅谷", "united states", "los angeles", "seattle", "🇺🇸"),
    "DE": ("德国", "德國", "germany", "frankfurt", "🇩🇪"),
    "GB": ("英国", "英國", "伦敦", "倫敦", "united kingdom", "london", "🇬🇧"),
    "NZ": ("新西兰", "新西蘭", "new zealand", "auckland", "🇳🇿"),
    "CA": ("加拿大", "canada", "toronto", "vancouver", "🇨🇦"),
    "FR": ("法国", "法國", "france", "paris", "🇫🇷"),
    "NL": ("荷兰", "荷蘭", "netherlands", "amsterdam", "🇳🇱"),
    "AU": ("澳大利亚", "澳洲", "australia", "sydney", "🇦🇺"),
    "ID": ("印尼", "印度尼西亚", "indonesia", "jakarta", "🇮🇩"),
    "IN": ("印度", "india", "mumbai", "🇮🇳"),
    "RU": ("俄罗斯", "俄羅斯", "russia", "moscow", "🇷🇺"),
    "TR": ("土耳其", "turkey", "türkiye", "istanbul", "🇹🇷"),
    "BR": ("巴西", "brazil", "🇧🇷"),
    "NG": ("尼日利亚", "nigeria", "🇳🇬"),
    "SC": ("塞舌尔", "seychelles", "🇸🇨"),
    "FI": ("芬兰", "芬蘭", "finland", "helsinki", "🇫🇮"),
    "EE": ("爱沙尼亚", "estonia", "🇪🇪"),
    "ES": ("西班牙", "spain", "madrid", "🇪🇸"),
    "IT": ("意大利", "italy", "milan", "🇮🇹"),
    "PL": ("波兰", "波蘭", "poland", "warsaw", "🇵🇱"),
    "UA": ("乌克兰", "烏克蘭", "ukraine", "kyiv", "🇺🇦"),
    "VN": ("越南", "vietnam", "🇻🇳"),
    "TH": ("泰国", "泰國", "thailand", "bangkok", "🇹🇭"),
    "MY": ("马来西亚", "馬來西亞", "malaysia", "🇲🇾"),
    "PH": ("菲律宾", "菲律賓", "philippines", "🇵🇭"),
    "CN": ("中国", "中國", "china", "beijing", "shanghai", "shenzhen", "🇨🇳"),
    "CH": ("瑞士", "switzerland", "zurich", "🇨🇭"),
    "SE": ("瑞典", "sweden", "stockholm", "🇸🇪"),
    "NO": ("挪威", "norway", "🇳🇴"),
    "DK": ("丹麦", "丹麥", "denmark", "🇩🇰"),
    "IE": ("爱尔兰", "愛爾蘭", "ireland", "🇮🇪"),
    "AT": ("奥地利", "austria", "vienna", "🇦🇹"),
    "AR": ("阿根廷", "argentina", "🇦🇷"),
    "MX": ("墨西哥", "mexico", "🇲🇽"),
    "ZA": ("南非", "south africa", "🇿🇦"),
    "AE": ("阿联酋", "迪拜", "dubai", "uae", "emirates", "🇦🇪"),
    "IL": ("以色列", "israel", "🇮🇱"),
    "KZ": ("哈萨克斯坦", "kazakhstan", "🇰🇿"),
}

REGION_ZH = {
    "HK": "香港", "TW": "台湾", "JP": "日本", "SG": "新加坡", "KR": "韩国",
    "US": "美国", "DE": "德国", "GB": "英国", "NZ": "新西兰", "CA": "加拿大",
    "FR": "法国", "NL": "荷兰", "AU": "澳大利亚", "ID": "印尼", "IN": "印度",
    "RU": "俄罗斯", "TR": "土耳其", "BR": "巴西", "NG": "尼日利亚", "SC": "塞舌尔",
    "FI": "芬兰", "EE": "爱沙尼亚", "ES": "西班牙", "IT": "意大利", "PL": "波兰",
    "UA": "乌克兰", "VN": "越南", "TH": "泰国", "MY": "马来西亚", "PH": "菲律宾",
    "CN": "中国", "CH": "瑞士", "SE": "瑞典", "NO": "挪威", "DK": "丹麦",
    "IE": "爱尔兰", "AT": "奥地利", "AR": "阿根廷", "MX": "墨西哥", "ZA": "南非",
    "AE": "阿联酋", "IL": "以色列", "KZ": "哈萨克斯坦", "OTHER": "未知地区",
}

REGION_FLAGS = {
    "HK": "🇭🇰", "TW": "🇹🇼", "JP": "🇯🇵", "SG": "🇸🇬", "KR": "🇰🇷",
    "US": "🇺🇸", "DE": "🇩🇪", "GB": "🇬🇧", "NZ": "🇳🇿", "CA": "🇨🇦",
    "FR": "🇫🇷", "NL": "🇳🇱", "AU": "🇦🇺", "ID": "🇮🇩", "IN": "🇮🇳",
    "RU": "🇷🇺", "TR": "🇹🇷", "BR": "🇧🇷", "NG": "🇳🇬", "SC": "🇸🇨",
    "FI": "🇫🇮", "EE": "🇪🇪", "ES": "🇪🇸", "IT": "🇮🇹", "PL": "🇵🇱",
    "UA": "🇺🇦", "VN": "🇻🇳", "TH": "🇹🇭", "MY": "🇲🇾", "PH": "🇵🇭",
    "CN": "🇨🇳", "CH": "🇨🇭", "SE": "🇸🇪", "NO": "🇳🇴", "DK": "🇩🇰",
    "IE": "🇮🇪", "AT": "🇦🇹", "AR": "🇦🇷", "MX": "🇲🇽", "ZA": "🇿🇦",
    "AE": "🇦🇪", "IL": "🇮🇱", "KZ": "🇰🇿", "OTHER": "🌐",
}

_PROTOCOL_DISPLAY = {"hysteria2": "HY2", "hy2": "HY2", "hysteria": "Hysteria", "anytls": "AnyTLS"}


def rename_node(line: str, name: str) -> str:
    """把节点的显示名换成 name（vmess 改 JSON 里的 ps，其余改 # 备注）。

    只动显示名：端点、凭据、传输参数不变，去重键与历史键都不受影响。
    """
    protocol = get_protocol(line)
    if protocol == "vmess":
        try:
            rest = line[8:].split("#", 1)[0]
            body, sep, suffix = rest.partition("?")
            data = json.loads(decode_base64(body))
            if not isinstance(data, dict):
                return line
            data["ps"] = name
            encoded = base64.b64encode(
                json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            ).decode("ascii")
            return "vmess://" + encoded + (sep + suffix if sep else "")
        except (ValueError, TypeError):
            return line
    base = line.split("#", 1)[0]
    return base + "#" + urllib.parse.quote(name, safe="")


EGRESS_TYPE_ZH = {
    "residential": "住宅",
    "datacenter": "机场",
    "mobile": "移动",
    "proxy": "代理",
}


def label_subscription(lines: list[str], egress_regions: dict | None = None,
                       egress_types: dict | None = None) -> list[str]:
    """发布前统一命名：旗帜 + 中文地区 + 协议 + 同组序号。

    源站自带的名字多是广告或乱码（如 vless-1863464818），客户端根本
    分不清节点在哪。地区按 resolve_region 推测：先看原名/主机名/SNI，
    直连节点仍推不出时按端点 IP 查归属地，都不行的标「未知地区」。
    序号按（地区, 协议）分别计数。
    """
    counters: dict[tuple, int] = {}
    labelled = []
    geo_budget = {"used": 0}
    for line in lines:
        # 出口国家是实测真值，优先于一切名字/归属地推测（意大利误标
        # 新西兰的教训）；没有出口数据时才走推测链。
        egress_region = (egress_regions or {}).get(get_dedup_key(line))
        if egress_region and egress_region != "OTHER":
            region = egress_region
        else:
            region = resolve_region(line, geo_budget=geo_budget)
        protocol = get_protocol(line)
        display = _PROTOCOL_DISPLAY.get(protocol, protocol.upper())
        key = (region, display)
        counters[key] = counters.get(key, 0) + 1
        name = f"{REGION_FLAGS.get(region, '🌐')} {REGION_ZH.get(region, '未知地区')} {display} {counters[key]:02d}"
        # 出口类型备注：住宅 IP 稀缺且常更耐封，与机场（机房）IP 分开标。
        egress_type = (egress_types or {}).get(get_dedup_key(line))
        if egress_type in EGRESS_TYPE_ZH:
            name += f" · {EGRESS_TYPE_ZH[egress_type]}"
        labelled.append(rename_node(line, name))
    return labelled


def get_node_label(line: str) -> str:
    """提取节点备注、主机名与 SNI/源站提示，用于地区猜测。

    CF 前置节点的端点只是边缘 IP，真正的地区线索常在 SNI/Host 里
    （如 jp3.yohototo.top），一并纳入推断文本。
    """
    protocol = get_protocol(line)
    label = ""
    hints = ""
    if protocol == "vmess":
        try:
            raw = decode_base64(line[8:].split("#", 1)[0].split("?", 1)[0])
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                label = str(parsed.get("ps", ""))
                hints = f"{parsed.get('host', '')} {parsed.get('sni', '')}"
        except (ValueError, TypeError):
            pass
    else:
        label = urllib.parse.unquote(urllib.parse.urlsplit(line).fragment)
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(line).query))
        hints = f"{query.get('host', '')} {query.get('sni', '')}"
    _, host, _ = get_endpoint(line)
    return f"{label} {host or ''} {hints}".lower()


# 裸国家代码按词元匹配（如「DE SS-34 | free-nodes」）；排除与英文
# 单词/编号写法冲突的代码：IN/IT 是常用词、NO 常见于「No.1」编号、
# AT 是介词，裸代码出现时歧义太大，宁可标未知。
_CODE_TOKEN_EXCLUDE = {"IN", "IT", "NO", "AT"}
_CODE_TOKEN_ALIASES = {"uk": "GB", "usa": "US"}


def infer_region(line: str) -> str:
    """根据节点备注/主机名推测地区；无法判断时返回 OTHER，不调用外部地理定位服务。"""
    label = get_node_label(line)
    for region, keywords in REGION_KEYWORDS.items():
        if any(keyword.lower() in label for keyword in keywords):
            return region
    tokens = set(re.split(r"[^a-z]+", label))
    for token, region in _CODE_TOKEN_ALIASES.items():
        if token in tokens:
            return region
    for region in REGION_KEYWORDS:
        if region not in _CODE_TOKEN_EXCLUDE and region.lower() in tokens:
            return region
    return "OTHER"


# --- IP 归属地兜底（仅发布改名阶段、关键词推不出地区时使用） ---
# 注意：ip-api 免费档不提供 HTTPS（HTTPS 请求一律返回 status=fail，
# 2026-12-02 实测确认，出口分类曾因此长期静默失效）。被查的都是
# 公开订阅里的节点/出口 IP，本身即公开信息，故沿用 HTTP 端点；
# 结果只用于标注与排序，且有 status/字段健全性校验。
GEOIP_ENDPOINT = "http://ip-api.com/json/{ip}?fields=status,countryCode"
GEOIP_TIMEOUT = (3, 5)
GEOIP_MAX_LOOKUPS = 40
GEOIP_MAX_BYTES = 65_536
_geoip_cache: dict[str, str] = {}


def _response_within_limit(resp, limit: int) -> bool:
    """读 JSON 前的廉价大小校验：优先看 Content-Length，其次看已缓冲
    的 bytes content；头部缺失/类型异常（测试替身）时不误杀、放行。"""
    try:
        headers = getattr(resp, "headers", None)
        length = headers.get("Content-Length") if headers is not None else None
        if isinstance(length, str) and length.isdigit() and int(length) > limit:
            return False
    except Exception:
        pass
    try:
        content = getattr(resp, "content", None)
        if isinstance(content, (bytes, bytearray)) and len(content) > limit:
            return False
    except Exception:
        pass
    return True


def _read_json_within_limit(resp, limit: int):
    """流式累计读取响应体并解析 JSON（与 _fetch_url_bytes 同一纪律）。

    此前只靠 _response_within_limit 看 Content-Length：分块传输不带
    该头时检查形同虚设，resp.json() 会把整个响应体读进内存。现在
    先做头部拦截，再 iter_content 累计计量、超限即弃。响应对象没有
    可用的流式接口时（测试替身）退回 resp.json()。失败/超限返回
    None，调用方按原有降级语义处理。
    """
    if not _response_within_limit(resp, limit):
        return None
    iter_content = getattr(resp, "iter_content", None)
    if callable(iter_content):
        try:
            chunks, total = [], 0
            for chunk in iter_content(chunk_size=16384):
                if not chunk:
                    continue
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8")
                total += len(chunk)
                if total > limit:
                    return None
                chunks.append(chunk)
            if chunks:
                return json.loads(b"".join(chunks).decode("utf-8", "replace"))
        except Exception:
            return None
    try:
        return resp.json()
    except Exception:
        return None


def region_for_country_code(code) -> str | None:
    """ISO 国家代码映射到本项目的地区键；表里没有的返回 None。"""
    if not isinstance(code, str) or not code:
        return None
    normalized = code.strip().upper()
    if normalized == "UK":
        normalized = "GB"
    return normalized if normalized in REGION_FLAGS else None


def lookup_region_by_ip(ip_text: str) -> str:
    """查公网 IP 的归属国家；任何失败都返回 OTHER，绝不中断发布。

    ip-api 免费档不支持 HTTPS（见 GEOIP_ENDPOINT 处注释），沿用
    HTTP；只查公网 IP、结果按 IP 缓存、超时短；调用方另有每轮次数上限
    （GEOIP_MAX_LOOKUPS）。请求不跟随重定向，读 JSON 前先做大小校验。
    """
    try:
        ip = ipaddress.ip_address(str(ip_text))
    except ValueError:
        return "OTHER"
    if not ip.is_global:
        return "OTHER"
    key = str(ip)
    if key in _geoip_cache:
        return _geoip_cache[key]
    region = "OTHER"
    try:
        with requests.get(
            GEOIP_ENDPOINT.format(ip=key),
            timeout=GEOIP_TIMEOUT,
            headers={"User-Agent": USER_AGENT},
            allow_redirects=False,
            stream=True,
        ) as resp:
            if resp.status_code == 200:
                data = _read_json_within_limit(resp, GEOIP_MAX_BYTES)
                if isinstance(data, dict) and data.get("status") == "success":
                    region = region_for_country_code(data.get("countryCode")) or "OTHER"
    except Exception:
        region = "OTHER"
    _geoip_cache[key] = region
    return region


EGRESS_BATCH_API = "http://ip-api.com/batch?fields=status,countryCode,proxy,hosting,mobile,query"
EGRESS_BATCH_MAX_BYTES = 262_144


# 出口类型在订阅排序中的优先级（越小越靠前）：住宅出口在深圳实测
# 中存活最好，移动次之；未测到的居中；机房（机场）IP 段最易被编目；
# 已知代理出口垫底。
EGRESS_RANK = {"residential": 0, "mobile": 1, "datacenter": 3, "proxy": 4}
EGRESS_RANK_UNKNOWN = 2


def egress_rank(result: dict) -> int:
    """按测速结果里的出口类型给排序权重；未分类返回中位。"""
    return EGRESS_RANK.get(result.get("egress_type"), EGRESS_RANK_UNKNOWN)


def classify_egress_ips(ips) -> dict:
    """批量分类出口 IP：{ip: {"region": 地区键|None, "type": 分类}}。

    分类口径：hosting→datacenter、proxy→proxy（已知代理出口）、
    mobile→mobile、其余→residential。一次批量请求（上限 100 个），
    任何失败返回 {}。原始出口 IP 只在内存中使用，不写入报告——
    报告只记聚合计数与国家级信息。
    """
    unique: list[str] = []
    seen: set[str] = set()
    for value in ips:
        try:
            ip = ipaddress.ip_address(str(value))
        except ValueError:
            continue
        if ip.is_global and str(ip) not in seen:
            seen.add(str(ip))
            unique.append(str(ip))
    if not unique:
        return {}
    try:
        with requests.post(
            EGRESS_BATCH_API,
            json=unique[:100],
            timeout=(5, 15),
            headers={"User-Agent": USER_AGENT},
            allow_redirects=False,
            stream=True,
        ) as resp:
            if resp.status_code != 200:
                return {}
            data = _read_json_within_limit(resp, EGRESS_BATCH_MAX_BYTES)
    except Exception:
        return {}
    classified: dict[str, dict] = {}
    if not isinstance(data, list):
        return classified
    for item in data:
        if not isinstance(item, dict) or item.get("status") != "success":
            continue
        ip = item.get("query")
        if not isinstance(ip, str):
            continue
        if item.get("hosting"):
            egress_type = "datacenter"
        elif item.get("proxy"):
            egress_type = "proxy"
        elif item.get("mobile"):
            egress_type = "mobile"
        else:
            egress_type = "residential"
        classified[ip] = {
            "region": region_for_country_code(item.get("countryCode")),
            "type": egress_type,
        }
    return classified


def resolve_region(line: str, *, geo_budget: dict | None = None) -> str:
    """发布用地区：先关键词推断；仍未知且非 CF 前置时按端点 IP 查归属地。

    CF 前置节点的端点是 Cloudflare anycast 边缘 IP，查归属地只会得到
    错误国家，因此跳过（其线索已在 SNI/源站推断里用尽）。
    """
    region = infer_region(line)
    if region != "OTHER" or cdn_fronted(line):
        return region
    if geo_budget is not None:
        if geo_budget.get("used", 0) >= GEOIP_MAX_LOOKUPS:
            return region
        geo_budget["used"] = geo_budget.get("used", 0) + 1
    _, host, _ = get_endpoint(line)
    if not host:
        return region
    try:
        addresses = resolve_public_addresses(host)
    except Exception:
        return region
    if not addresses:
        return region
    return lookup_region_by_ip(addresses[0][4][0])


def cn_tier(line: str) -> int:
    """大陆可用性档位：0=A（优先）/ 1=B / 2=C。

    面向主要在大陆使用的客户端：VLESS Reality 与 443 端口的 TLS 伪装
    最难被识别和封锁；SS、hy2 等明文特征或 UDP 协议在大陆成功率最低。
    注意这只是按协议/传输/端口的启发式排序，节点 IP 本身是否已被封锁
    无法从境外测量得知。
    """
    protocol, _, port = get_endpoint(line)
    if not protocol:
        return 2
    if protocol == "vless":
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(line).query))
        security = str(query.get("security", "")).lower()
        if security == "reality":
            return 0
        if security == "tls":
            return 0 if port == 443 else 1
        return 2
    if protocol in ("trojan", "anytls"):
        # AnyTLS 同为 TLS 承载，伪装特性与 Trojan 相近，同档处理。
        return 0 if port == 443 else 1
    if protocol == "vmess":
        try:
            raw = decode_base64(line[8:].split("#", 1)[0].split("?", 1)[0])
            data = json.loads(raw)
            if isinstance(data, dict) and str(data.get("tls", "")).lower() == "tls" \
                    and str(data.get("port")) == "443":
                return 1
        except (ValueError, TypeError):
            pass
        return 2
    return 2


_CF_IPV4_NETWORKS = [
    ipaddress.ip_network(cidr)
    for cidr in (
        "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "188.114.96.0/20",
        "162.158.0.0/15", "198.41.128.0/17", "162.159.0.0/16",
    )
]
_CF_IPV6_NETWORK = ipaddress.ip_network("2606:4700::/32")


def cdn_fronted(line: str) -> bool:
    """节点端点是否由 Cloudflare 前置（CDN 中转）。

    2026-11-20 深圳实测教训：直连 IP 的 Reality/TLS 节点（A 档）订阅
    31 个在大陆仍全部超时——公开服务器 IP 早被名单收录，按 IP 封锁
    与协议伪装无关。经 Cloudflare 前置的节点对外端点是 CF 的 anycast
    地址、真实服务器藏在后面，CF 地址段承载海量正常站点、极少被整段
    封锁，是公开池里从大陆连通率最高的一类，故单列最高优先级。
    """
    _, host, _ = get_endpoint(line)
    if not host:
        return False
    host = str(host).lower()
    if host.endswith(("workers.dev", "pages.dev")):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address):
        return address in _CF_IPV6_NETWORK
    return any(address in network for network in _CF_IPV4_NETWORKS)


# 大陆优化模式（2026-11-20 迭代）：测速分组按优先级——CF 前置 A/B
# 100、直连 A 40、直连 B 20、C 档（SS 等）40。C 档回放的原因是深圳
# 实测：唯一连上的恰是冷门 IP 段上的普通 SS，而被寄予厚望的
# Reality/CF 前置若出自已被编目的服务/IP 段照样全灭——决定生死的是
# 「这家服务、这个 IP 段有没有被收录」，不是协议本身。故订阅端再加
# 两道多样性闸门（见 dedupe_for_subscription）：按服务去重、按 /24
# 网段限额，逼订阅分散到几十家不同来源，靠分散存活而非押注单一
# 类型。某轮若全部未通过，沿用「保留上一版订阅」逻辑。
# 每组名单按小时种子轮换切片，让候选都有被测到的机会。
FRONTED_TCP_QUOTA = 100
TIER_TCP_QUOTAS = {0: 40, 1: 20, 2: 40}
SPEED_TCP_LIMIT = 200
# UDP 曾为 0（2026-11-20 停用，当时判定验证通过率极低）；审查发现这让
# HY2/TUIC 永远进不了订阅、每轮上百个 UDP 候选白白流过（2026-11-21
# 整改开启 40 个名额，先看真实入选与深圳实测再调整）。
SPEED_UDP_LIMIT = 40
# 亚洲近场地区保底（2026-12-02）：日/港/台/韩在全球池里占比低，
# 测速名单按档位配额+轮换抽取时容易整轮缺席。历史条目的 r 字段
# 记录实测出口地区，select_speed_shortlist 据此（备注推测次之）
# 给 TCP 名单保底 ASIA_TCP_QUOTA 个亚洲名额。地区口径按用户
# 2026-12-06 起反复给出的清单：日/港/台/韩/新——2026-12-07 补上
# 此前漏掉的新加坡（SG）。
ASIA_REGIONS = {"JP", "HK", "TW", "KR", "SG"}
# 亚洲独立测速通道（2026-12-07 用户批准）：配额 30 时每轮约 32 个
# 亚洲候选进测速、活过测速的只有约 1 个，发布端再怎么保底也无货
# 可捞。把 TCP 名额里的亚洲保留席位提到 80（总名单仍是 200，
# 普通通道相应让出 50 席），并给亚洲节点单独放宽测速截止（见
# ASIA_SPEED_DEADLINE_SECONDS）、优先开测，整轮预算耗尽时先饿到
# 的是普通通道尾部。效果由 asia_funnel 漏斗统计逐轮验证。
ASIA_TCP_QUOTA = 80
# 发布位配额（2026-12-07 用户拍板，2026-12-08 调整）：30 个
# 发布位按亚洲 15 / 老兵 10 / 新节点 5 分配
# （allocate_publish_slots）。初版是亚洲 10 / 老兵 15，01:00 轮
# 实测亚洲桶 10 席满额仍供不应求（通过 23 个只进 11 个），用户
# 拍板把亚洲提到 15、老兵降到 10。亚洲口径就是 ASIA_REGIONS
# 五地：香港、日本、台湾、韩国、新加坡。取代 2026-12-06 的发
# 布级亚洲保底（保底 5 个）：亚洲是独立席位而非整形后的捞回；
# 老兵也不再靠排序垄断前列，新节点有固定的 5 席入口。分类互
# 斥，亚洲优先归桶。
PUBLISH_ASIA_SLOTS = 15
PUBLISH_VETERAN_SLOTS = 10
PUBLISH_NEW_SLOTS = 5
# 新节点探索名额（2026-12-11 用户拍板）：实测 36 小时内新面孔
# 1,780 个只有 14 个通过过测速、发布端新节点桶连续为 0——
# 测速名单 200 席被老兵与亚洲通道占满，新节点排不上号，池子
# 只剩老兵在老化。TCP 名单尾部划 40 席给从未通过测速的新面
# 孔（本轮首见优先，其次首见 ≤72 小时且 p=0 者按首见倒序），
# 从尾部换出非亚洲、非实测认证的条目（与亚洲保底同一换人
# 口径），总名单仍 200、测速预算不变。WS 传输不占探索席
# （发布端必被滤除，测了也白测；其余通道照旧可进）。
NEW_EXPLORE_QUOTA = 40
NEW_EXPLORE_MAX_AGE_HOURS = 72
# 亚洲通道的单节点测速截止（秒）：测速跑在 GitHub 的欧美 runner
# 上，亚洲出口建隧道 + 三次采样下载更容易撞上 speedtest 的默认
# 45 秒绝对截止；亚洲短名单节点单独放宽到 75 秒，其余节点不变。
# 整轮总预算（SPEED_TEST_TOTAL_SECONDS）不扩大。
ASIA_SPEED_DEADLINE_SECONDS = 75
# 分地区测速通道（2026-12-07 用户指定港/日/韩三条通道）：亚洲
# 通道内给港/韩/日分别保留优先额，分配顺序按稀缺度港 → 韩 →
# 日——港韩候选池小，若按池子大小或到达顺序分配，会被日本的大
# 池子挤掉。配额是优先保底额不是上限：通道有余量时，其余亚洲
# 候选（含超额的日本、以及台/新）按实测优先补满 ASIA_TCP_QUOTA。
ASIA_REGION_QUOTAS = {"HK": 25, "KR": 15, "JP": 30}
# 发布位（2026-12-07 用户拍板）：实际发布数长期被多样性闸门压
# 在约 20 个，用户要求扩到 30。做法：多样性闸门刷掉的节点（已过测速）在 WS 传输排除
# 后按原排序补回候选池，整形按合并名单全局计探索位，最终由
# allocate_publish_slots 在 30 个发布位内按配额分配——30 就是
# 发布名单的目标长度，供给不足时自然少于 30。
PUBLISH_LIST_TARGET = 30

# 存活时长信号（2026-11-20 晚定）：深圳实测对照显示，小而稳定的
# Pawdroid 订阅 9 个节点有 6 个可用，而我们每小时按「刚测速通过」
# 新选的 30 个只有 1 个——公开池的新面孔多是短命诱饵，长期存活的
# 节点才是真服务。历史随质量报告一同提交回仓库（工作流只提交该
# 文件），跨轮累积每个节点被 TCP 测活/测速通过的轮次与首见时间；
# 「老兵」＝首见 ≥24 小时且至少 6 个轮次 TCP 测活。选测速名单时
# 每组先保老兵、余量再轮换抽新面孔；订阅排序同组内老兵靠前。
VETERAN_MIN_AGE_HOURS = 24
VETERAN_MIN_ALIVE_ROUNDS = 6
HISTORY_PRUNE_DAYS = 7
HISTORY_MAX_ENTRIES = 20000


def _is_vless_vision_or_grpc(uri: str) -> bool:
    """VLESS 是否为 Vision 直连或 GRPC 传输（与白名单口径一致）。"""
    if get_protocol(uri) != "vless":
        return False
    try:
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(uri).query)
    except ValueError:
        return False
    flow = (query.get("flow") or [""])[0].lower()
    transport = (query.get("type") or [""])[0].lower()
    return "vision" in flow or transport == "grpc"


# 大陆实测整形参数（2026-11-21/22 两晚深圳实测的量化结论）。
VISION_EXPLORATION_SLOTS = 3   # 未达标 Vision/GRPC 每轮保留的探索位
SS_EXPLORATION_SLOTS = 3       # 未认证 SS 每轮保留的探索位
HY2_SUBSCRIPTION_CAP = 3       # HY2 在订阅中的封顶（认证网段不占名额）


def apply_field_evidence_shaping(ranked_nodes, field_networks=None):
    """按大陆实测证据整形发布名单，返回 (保留名单, 统计)。

    两晚深圳实测（2026-11-21/22）的两条规律，只作用于发布选择，
    采集/测速/历史不动：
    1. VLESS Vision/GRPC：活下来的全部出自认证网段；「住宅/移动
       出口」豁免曾保留过五晚，段外住宅 Vision 累计约 1/13——
       2026-11-22 第五晚后取消豁免，未认证者不论出口类型只留
       排序最靠前的 VISION_EXPLORATION_SLOTS 个探索位；
    2. HY2：四晚合计存活约 3/42，是白名单类型里唯一持续整批
       超时的——封顶 HY2_SUBSCRIPTION_CAP 个（探索位级别），
       认证网段内的不占名额（实测证明能活的段不受误伤）；
    3. SS：存活者全部出自认证网段，未认证 SS 四晚合计约 1/23
       （含住宅出口，照样整批超时）——未认证者只留排序最靠前的
       SS_EXPLORATION_SLOTS 个探索位。SOCKS5 不动：四晚约 12/13
       存活且不挑网段，是唯一不需要门槛的类别。
    """
    kept = []
    vision_explore_used = 0
    ss_explore_used = 0
    hy2_kept = 0
    stats = {"vision_exploration_dropped": 0, "hy2_capped": 0,
             "ss_exploration_dropped": 0}
    for uri, result in ranked_nodes:
        if _is_vless_vision_or_grpc(uri):
            qualified = is_field_verified(uri, field_networks)
            if qualified:
                kept.append((uri, result))
            elif vision_explore_used < VISION_EXPLORATION_SLOTS:
                vision_explore_used += 1
                kept.append((uri, result))
            else:
                stats["vision_exploration_dropped"] += 1
            continue
        if get_protocol(uri) in ("hysteria2", "hy2"):
            if is_field_verified(uri, field_networks):
                kept.append((uri, result))
            elif hy2_kept < HY2_SUBSCRIPTION_CAP:
                hy2_kept += 1
                kept.append((uri, result))
            else:
                stats["hy2_capped"] += 1
            continue
        if get_protocol(uri) == "ss":
            if is_field_verified(uri, field_networks):
                kept.append((uri, result))
            elif ss_explore_used < SS_EXPLORATION_SLOTS:
                ss_explore_used += 1
                kept.append((uri, result))
            else:
                stats["ss_exploration_dropped"] += 1
            continue
        kept.append((uri, result))
    return kept, stats


def publish_bucket(uri, result, history, now) -> str:
    """发布位归桶（亚洲 → 老兵 → 新节点，互斥）：亚洲判定与既有
    口径一致（本轮实测出口 egress_region → 历史 r → 备注推测）；
    老兵沿用 is_veteran 定义，不满足老兵条件的都算新节点。
    allocate_publish_slots 与稳定性门豁免共用同一分类，避免两处
    口径漂移。"""
    measured = result.get("egress_region") or (
        history.get(history_key(uri)) or {}).get("r")
    if measured:
        region = measured
    else:
        inferred = infer_region(uri)
        region = inferred if inferred != "OTHER" else None
    if region in ASIA_REGIONS:
        return "asia"
    if is_veteran(history.get(history_key(uri)), now):
        return "veterans"
    return "new"


def allocate_publish_slots(ranked_nodes, history, now):
    """发布位配额分配（2026-12-07 用户拍板，2026-12-08 调整）：
    30 个发布位按亚洲 15 / 老兵 10 / 新节点 5 分配，返回
    (名单, 统计)。

    输入是已过测速、白名单与整形的发布排序名单（全部条目都是
    候选，不预先截断）。分类互斥、按亚洲 → 老兵 → 新节点顺序
    归桶（亚洲老兵计入亚洲桶）：亚洲判定与既有口径一致（本轮
    实测出口 egress_region → 历史 r → 备注推测）；老兵沿用
    is_veteran 定义，不满足老兵条件的都算新节点。每桶按发布
    排序取前 N 个；某桶供不应求时，空缺按总排序从未入选者
    补满——配额是各类的保底/优先额，名单总长以
    PUBLISH_LIST_TARGET 为准，不因某类缺货而缩水。输出恢复
    发布排序。统计给出每桶可用数与实得数，缺货一眼可见。
    """
    buckets = {"asia": [], "veterans": [], "new": []}
    for item in ranked_nodes:
        buckets[publish_bucket(item[0], item[1], history, now)].append(item)
    quotas = {"asia": PUBLISH_ASIA_SLOTS,
              "veterans": PUBLISH_VETERAN_SLOTS,
              "new": PUBLISH_NEW_SLOTS}
    picked: list = []
    picked_uris: set = set()
    stats: dict = {}
    for name in ("asia", "veterans", "new"):
        take = buckets[name][:quotas[name]]
        stats[f"{name}_available"] = len(buckets[name])
        stats[name] = len(take)
        for item in take:
            picked.append(item)
            picked_uris.add(item[0])
    backfill = 0
    for item in ranked_nodes:
        if len(picked) >= PUBLISH_LIST_TARGET:
            break
        if item[0] not in picked_uris:
            picked.append(item)
            picked_uris.add(item[0])
            backfill += 1
    stats["backfill"] = backfill
    order = {uri: idx for idx, (uri, _) in enumerate(ranked_nodes)}
    picked.sort(key=lambda item: order[item[0]])
    return picked, stats

def history_key(line: str) -> str:
    """节点在历史中的身份：用去重键（忽略备注名）的哈希。"""
    if isinstance(line, str):
        return _history_key_cached(line)
    key = get_dedup_key(line)
    if key is None:
        protocol, host, port = get_endpoint(line)
        key = (protocol, str(host).lower(), port)
    return hashlib.sha256(repr(key).encode("utf-8")).hexdigest()[:16]


@functools.lru_cache(maxsize=16384)
def _history_key_cached(line: str) -> str:
    key = get_dedup_key(line)
    if key is None:
        protocol, host, port = get_endpoint(line)
        key = (protocol, str(host).lower(), port)
    return hashlib.sha256(repr(key).encode("utf-8")).hexdigest()[:16]


def _history_age_hours(entry: dict, now: datetime.datetime) -> float:
    try:
        first = datetime.datetime.fromisoformat(entry["f"])
    except (KeyError, TypeError, ValueError):
        return 0.0
    if first.tzinfo is None:
        first = first.replace(tzinfo=datetime.timezone.utc)
    return max(0.0, (now - first).total_seconds() / 3600.0)


def _history_streak(entry: dict | None) -> int:
    """节点连续通过测速的轮次（旧历史条目没有该字段时为 0）。"""
    if not entry:
        return 0
    return entry.get("s", 0)


def _below_publish_floor(count: int) -> bool:
    """入选节点低于发布下限：多半是上游大面积异常而非正常波动，
    宁可保留上一版健康订阅，也不拿残缺订阅覆盖它。"""
    return count < MIN_PUBLISH_NODES


def is_veteran(entry: dict | None, now: datetime.datetime) -> bool:
    if not entry:
        return False
    return (_history_age_hours(entry, now) >= VETERAN_MIN_AGE_HOURS
            and entry.get("a", 0) >= VETERAN_MIN_ALIVE_ROUNDS)


def passes_stability_gate(entry: dict | None) -> bool:
    """稳定性门槛（2026-12-08 用户拍板）：最近 3 轮至少 2 轮通过
    测速才可发布，新节点首轮通过先观察一轮。判据是历史条目的
    w 窗口（update_node_history 按轮次间隔维护）；w 上线前的存
    量条目以累计/连续通过轮次代偿（p>=2 或 s>=2 同样证明不止
    活过一轮），此后按 w 严格执行。"""
    if not entry:
        return False
    window = entry.get("w")
    if window is not None:
        return bin(window).count("1") >= 2
    return entry.get("p", 0) >= 2 or entry.get("s", 0) >= 2


def apply_stability_gate(ranked_nodes, history, now):
    """稳定性门槛过滤，返回 (保留名单, 暂扣数, 新节点豁免数)。

    新节点桶豁免（2026-12-11 用户拍板）：发布位给新节点留了
    5 个探索席，但 2/3 轮门槛在实际 1.5–2 小时一轮的调度下
    要求新节点跨四到六小时连过两次测速，探索席连续多轮为 0。
    新节点本轮通过测速即可进发布候选（探索席本就是试错位，
    弱节点有故障转移组兜底）；亚洲与老兵仍严格执行 2/3 轮。
    豁免数单列统计，逐轮可观测探索席的实际供给。"""
    kept: list = []
    held = 0
    exempted = 0
    for uri, result in ranked_nodes:
        if passes_stability_gate(history.get(history_key(uri))):
            kept.append((uri, result))
        elif publish_bucket(uri, result, history, now) == "new":
            kept.append((uri, result))
            exempted += 1
        else:
            held += 1
    return kept, held, exempted


def load_priority_sources() -> set:
    """优先源名单（config/priority_sources.txt）：小型精选订阅。

    优先源的节点每轮保送进候选（不受候选上限抽签影响），并在测速
    名单里与老兵同列优先——像 Pawdroid 这种 9 个节点的小文件，节点
    在普通源的大池子里出勤率太低，存活资历永远攒不起来。只放节点
    少而精的源，滥用会挤占测速预算。
    """
    urls = set()
    if PRIORITY_SOURCES.exists():
        for line in PRIORITY_SOURCES.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                urls.add(line)
    return urls


def load_field_verified_networks() -> list:
    """深圳实测认证网段（config/field_verified_networks.txt）。

    用户在深圳逐个实测连通过的服务所在 /24 网段：两晚实测证明决定
    节点生死的是服务/IP 段是否被封锁编目，这些段是被实测证明未被
    编目的。网段内节点在测速名单与订阅排序中优先保位。登记只来自
    真实实测，不凭猜测添加；后续实测整批超时的网段应移除。
    """
    networks = []
    if FIELD_VERIFIED_NETWORKS.exists():
        for line in FIELD_VERIFIED_NETWORKS.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                try:
                    networks.append(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    continue
    return networks


def is_field_verified(line: str, networks: list | None) -> bool:
    """节点端点 IP 是否落在深圳实测认证网段内（域名端点不匹配）。"""
    if not networks:
        return False
    _, host, _ = get_endpoint(line)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(ip in network for network in networks)

def collect_candidates(priority_raw_nodes: list[str], raw_nodes: list[str], stats: dict):
    """校验并去重，返回 (优先候选, 普通候选)；两列共用一套去重键，
    优先源节点先占位，普通源里的同一节点算重复。"""
    seen_keys: set = set()

    def take(lines: list[str]) -> list[str]:
        kept = []
        for line in lines:
            protocol, host, port = get_endpoint(line)
            if not protocol or not host or not port:
                stats["invalid"] += 1
                continue
            if not is_public_ip(host):
                stats["private"] += 1
                continue
            key = get_dedup_key(line)
            if key is None:
                stats["invalid"] += 1
                continue
            if key in seen_keys:
                stats["duplicate"] = stats.get("duplicate", 0) + 1
                continue
            seen_keys.add(key)
            kept.append(line)
        return kept

    return take(priority_raw_nodes), take(raw_nodes)


def load_node_history() -> dict:
    """从上一轮质量报告读回节点历史（报告由工作流提交回仓库）。"""
    try:
        report = json.loads(QUALITY_REPORT.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    history = report.get("node_history")
    return history if isinstance(history, dict) else {}


def load_prescreen_cache() -> dict:
    """从上一轮质量报告读回预筛判定缓存（同 node_history 机制）。"""
    try:
        report = json.loads(QUALITY_REPORT.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    cache = report.get("prescreen_cache")
    return cache if isinstance(cache, dict) else {}


# 发现源的状态同样保存在质量报告里跨轮累积（工作流只提交该文件）。
DISCOVERED_PRUNE_DAYS = 7
DISCOVERED_MAX_STORED = 50
DISCOVERED_MAX_FETCH = 40
DISCOVERED_MAX_EMPTY = 3


# discovery.json 的已知结构：顶层开关 + 五个渠道段。校验只认结构与
# 类型，不认具体取值（查询词、频道名都是运营内容，随便改）。
_DISCOVERY_SECTIONS = ("github", "google", "telegram", "x", "youtube")
_DISCOVERY_LIST_FIELDS = ("code_queries", "repo_queries", "queries",
                          "channels", "users")


def validate_discovery_config(config) -> dict:
    """校验 discovery 配置结构，合法返回原 dict，非法抛 ValueError。

    以前加载失败一律静默返回 {}：配置写错一个字段，整个源发现功能
    会无声无息关掉、还没人知道。改为：文件缺失仍可静默（发现是可选
    功能），但文件存在而内容坏了必须响亮报错——让 CI 的配置守卫
    测试和出问题那一轮的日志都能直接指出错在哪个字段。"""
    if not isinstance(config, dict):
        raise ValueError("discovery.json 顶层必须是对象")
    if "enable" in config and not isinstance(config["enable"], bool):
        raise ValueError("discovery.json: enable 必须是布尔值")
    for section in _DISCOVERY_SECTIONS:
        if section not in config:
            continue
        body = config[section]
        if not isinstance(body, dict):
            raise ValueError(f"discovery.json: {section} 必须是对象")
        if "enable" in body and not isinstance(body["enable"], bool):
            raise ValueError(f"discovery.json: {section}.enable 必须是布尔值")
        for field in _DISCOVERY_LIST_FIELDS:
            if field not in body:
                continue
            value = body[field]
            if (not isinstance(value, list)
                    or not all(isinstance(item, str) for item in value)):
                raise ValueError(
                    f"discovery.json: {section}.{field} 必须是字符串数组")
        if section == "youtube" and "max_videos_per_query" in body:
            limit = body["max_videos_per_query"]
            if (not isinstance(limit, int) or isinstance(limit, bool)
                    or limit <= 0):
                raise ValueError(
                    "discovery.json: youtube.max_videos_per_query 必须是正整数")
    return config


def load_discovery_config() -> dict:
    try:
        raw = DISCOVERY_CONFIG.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    try:
        config = json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"discovery.json 不是合法 JSON: {exc}") from exc
    return validate_discovery_config(config)


# 公开产物敏感内容守卫已统一到 publication_guard（唯一实现，
# 含 find_sensitive_content 与 SENSITIVE_PATTERNS）——审查整改
# （2026-12-08）：此处曾有一份几乎逐字相同且已漂移的副本
# （proxy_uri 缺 IGNORECASE），生产链无人调用、只有测试在用，
# 故删除；测试改调 publication_guard.find_sensitive_content。
# 写入侧的第一道防线是下面的 sanitize_public_url。


_PUBLIC_URL_CREDENTIAL_PARAMS = frozenset({
    "token", "api_key", "apikey", "access_token", "secret",
    "password", "passwd",
})


def sanitize_public_url(url: str) -> str:
    """剥离要写进公开报告的 URL 上的凭据：userinfo 与敏感查询
    参数一律去掉，参数名口径与 publication_guard 的
    url_query_credential 模式一致（守卫是兜底，这里是第一道）。

    发现源地址可能带 ?token= / &secret=（实测有 Telegram 代理
    分享链接被当作发现源存入，secret 就是它的凭据），原样写进
    公开报告等于公开令牌。剥离后地址若因此失效，会按发现源的
    空转规则自然淘汰——需要令牌才能拉的地址本就不该做公开源。
    """
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return url
    if not parts.scheme or not parts.netloc:
        return url
    netloc = parts.netloc.rsplit("@", 1)[-1]
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    kept = [(key, value) for key, value in query
            if key.lower() not in _PUBLIC_URL_CREDENTIAL_PARAMS]
    if len(kept) == len(query) and "@" not in parts.netloc:
        return url
    return urllib.parse.urlunsplit(
        (parts.scheme, netloc, parts.path,
         urllib.parse.urlencode(kept), parts.fragment))


def load_discovered_sources() -> dict:
    """从上一轮质量报告读回发现源状态 {url: {f, l, ok, empty}}。"""
    try:
        report = json.loads(QUALITY_REPORT.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    stored = report.get("discovered_sources")
    return stored if isinstance(stored, dict) else {}


def update_discovered_sources(stored: dict, fetch_results: dict, rediscovered: set,
                              now: datetime.datetime) -> dict:
    """累积发现源状态并修剪：连续 3 轮无产出或 7 天未见即淘汰。

    发现到的订阅地址先过源白名单才会被抓取（见 main），存活下来的
    升为常驻发现源每轮自动抓取，不必等渠道再次发现。
    """
    stamp = now.isoformat()
    # 所有进出条目的地址先过 sanitize_public_url：存量条目可能
    # 带历史遗留的查询凭据（写入公开报告前必须剥离，见该函数）。
    updated = {sanitize_public_url(url): dict(entry)
               for url, entry in stored.items() if isinstance(entry, dict)}
    for url in rediscovered:
        # 只有新建条目给时间戳；已存条目的 l 只由真实抓取刷新——此前
        # 「被再次发现」也刷新 l，没被抓取额度选中的源永远不会过期，
        # 还会挤占新发现源的抓取位置（审查整改，2026-11-21）。
        updated.setdefault(sanitize_public_url(url),
                           {"f": stamp, "l": stamp, "ok": 0, "empty": 0})
    for url, count in fetch_results.items():
        entry = updated.setdefault(sanitize_public_url(url),
                                   {"f": stamp, "l": stamp, "ok": 0, "empty": 0})
        entry["l"] = stamp
        if count > 0:
            entry["ok"] = entry.get("ok", 0) + 1
            entry["empty"] = 0
        else:
            entry["empty"] = entry.get("empty", 0) + 1
    cutoff = now - datetime.timedelta(days=DISCOVERED_PRUNE_DAYS)
    kept = {}
    for url, entry in updated.items():
        try:
            last = datetime.datetime.fromisoformat(entry.get("l", ""))
        except ValueError:
            continue
        if last.tzinfo is None:
            # 与 update_node_history 一致：旧格式/手改报告里的 naive
            # 时间戳按 UTC 解释，否则与 aware 的 cutoff 比较会 TypeError。
            last = last.replace(tzinfo=datetime.timezone.utc)
        if last < cutoff or entry.get("empty", 0) >= DISCOVERED_MAX_EMPTY:
            continue
        kept[url] = entry
    if len(kept) > DISCOVERED_MAX_STORED:
        kept = dict(
            sorted(kept.items(), key=lambda item: -item[1].get("ok", 0))[:DISCOVERED_MAX_STORED]
        )
    return kept


def update_node_history(history: dict, alive_lines, passed_lines, now: datetime.datetime) -> dict:
    """累积本轮结果并修剪：条目 {f:首见, l:最近见, a:测活轮次,
    p:测通轮次, lp:最近测通时间, s:连续测通轮次, w:最近 3 轮
    通过窗口（位掩码）, r:实测出口地区}。"""
    stamp = now.isoformat()
    updated = {key: dict(entry) for key, entry in history.items() if isinstance(entry, dict)}
    for line in set(alive_lines):
        key = history_key(line)
        entry = updated.setdefault(key, {"f": stamp, "l": stamp, "a": 0, "p": 0})
        entry["l"] = stamp
        entry["a"] = entry.get("a", 0) + 1
    for line in set(passed_lines):
        # 通过测速的节点直接建条目：UDP 节点不走 TCP 测活、没有 alive
        # 记录，此前永远建不了条目、攒不了老兵资格（审查整改）。
        entry = updated.setdefault(
            history_key(line), {"f": stamp, "l": stamp, "a": 0, "p": 0}
        )
        # 连续通过轮次（streak）：按上次「通过测速」的时间 lp 计算，
        # 与上一轮间隔在 2.5 小时内（每小时一轮 + 余量）视为连续，
        # 断档重新计数。累计轮次会把「一周内偶尔活过几次」也算成
        # 稳定，连续 streak 才是连接持久性的真信号，订阅排序同档
        # 内按它排在累计量之前。
        try:
            prev = datetime.datetime.fromisoformat(entry["lp"])
            if prev.tzinfo is None:
                prev = prev.replace(tzinfo=datetime.timezone.utc)
            gap_hours = (now - prev).total_seconds() / 3600.0
        except (KeyError, TypeError, ValueError):
            gap_hours = None
        if gap_hours is not None and 0 <= gap_hours <= 2.5:
            entry["s"] = entry.get("s", 0) + 1
        else:
            entry["s"] = 1
        # 最近 3 轮通过窗口 w（稳定性门槛用，2026-12-08）：bit0
        # 本轮、bit1 上一轮、bit2 上上轮，1=通过测速。按与上一
        # 轮的间隔移位：≤2.5h 相邻轮移 1 位，≤5h 隔一轮移 2 位，
        # 更久窗口清空只记本轮——与 streak 的间隔口径一致。
        if gap_hours is not None and 0 <= gap_hours <= 2.5:
            entry["w"] = ((entry.get("w", 0) << 1) | 1) & 0b111
        elif gap_hours is not None and 2.5 < gap_hours <= 5.0:
            entry["w"] = ((entry.get("w", 0) << 2) | 1) & 0b111
        else:
            entry["w"] = 1
        entry["lp"] = stamp
        entry["l"] = stamp
        entry["p"] = entry.get("p", 0) + 1
    cutoff = now - datetime.timedelta(days=HISTORY_PRUNE_DAYS)
    pruned = {}
    for key, entry in updated.items():
        try:
            last = datetime.datetime.fromisoformat(entry["l"])
        except (KeyError, TypeError, ValueError):
            continue
        if last.tzinfo is None:
            last = last.replace(tzinfo=datetime.timezone.utc)
        if last >= cutoff:
            pruned[key] = entry
    if len(pruned) > HISTORY_MAX_ENTRIES:
        by_recent = sorted(pruned.items(), key=lambda item: item[1]["l"], reverse=True)
        pruned = dict(by_recent[:HISTORY_MAX_ENTRIES])
    return pruned


def _round_robin_by_protocol(entries: list[tuple], limit: int) -> list[str]:
    protocol_buckets: dict[str, list[tuple]] = {}
    for entry in entries:
        protocol_buckets.setdefault(entry[2], []).append(entry)
    selected: list[str] = []
    protocol_order = sorted(protocol_buckets)
    while len(selected) < limit and protocol_order:
        remaining = []
        for protocol in protocol_order:
            if protocol_buckets[protocol] and len(selected) < limit:
                selected.append(protocol_buckets[protocol].pop(0)[0])
            if protocol_buckets[protocol]:
                remaining.append(protocol)
        protocol_order = remaining
    return selected


def _rotate(entries: list, rng: random.Random) -> list:
    """按随机偏移旋转列表：切片随种子变化，切片内相对顺序不变。"""
    if len(entries) < 2:
        return list(entries)
    offset = rng.randrange(len(entries))
    return entries[offset:] + entries[:offset]


def select_speed_shortlist(alive: list[tuple], udp_candidates: list[str], seed: int | None = None,
                           history: dict | None = None, now: datetime.datetime | None = None,
                           priority_keys: set | None = None,
                           field_networks: list | None = None):
    """按组配额选 TCP 测速名单（CF 前置 A/B → 直连 A → 直连 B → C 档）。

    返回 (tcp名单, udp名单, 亚洲保底诊断计数)——诊断计数原经
    可变全局 ASIA_FLOOR_DEBUG 侧信道传递，审查整改（2026-12-08）
    改为返回值，main 直接写进报告 stats。
    某组不足时，剩余名额按组优先级补位。
    组内先保优先节点——「老兵」（见 is_veteran）与优先源节点，按历史
    测通轮次、测活轮次排序；余量再按小时种子轮换抽取：alive 已按
    延迟排序，轮换让每小时被测的是不同切片（切片内仍按延迟优先），
    避免长期只测同一批新面孔。亚洲保底之后再换入新节点探索名额
    （NEW_EXPLORE_QUOTA，2026-12-11），诊断计数一并经第三个
    返回值进报告。
    """
    if seed is None:
        seed = int(time.time() // 3600)
    floor_debug: dict = {}
    rng = random.Random(seed)
    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)
    history = history or {}
    priority_keys = priority_keys or set()
    # 分组（优先级从高到低）：CF 前置的 A/B → 直连 A → 直连 B → C 档。
    # 单趟计算档位与前置标记（此前每条要重复算 3 次档位、2 次前置）。
    fronted: list[tuple] = []
    direct_a: list[tuple] = []
    direct_b: list[tuple] = []
    tier_c: list[tuple] = []
    for entry in alive:
        tier = cn_tier(entry[0])
        if cdn_fronted(entry[0]):
            if tier <= 1:
                fronted.append(entry)
            continue
        if tier == 0:
            direct_a.append(entry)
        elif tier == 1:
            direct_b.append(entry)
        else:
            tier_c.append(entry)
    groups = [(fronted, FRONTED_TCP_QUOTA), (direct_a, TIER_TCP_QUOTAS[0]),
              (direct_b, TIER_TCP_QUOTAS[1]), (tier_c, TIER_TCP_QUOTAS[2])]
    tcp_shortlist: list[str] = []
    leftovers: list[list[tuple]] = []
    for entries, quota in groups:
        def pref_rank(entry: tuple) -> tuple:
            record = history.get(history_key(entry[0])) or {}
            return (-record.get("p", 0), -record.get("a", 0))

        preferred = [e for e in entries
                     if history_key(e[0]) in priority_keys
                     or is_veteran(history.get(history_key(e[0])), now)
                     or is_field_verified(e[0], field_networks)
                     or get_protocol(e[0]) == "socks5"]
        preferred.sort(key=pref_rank)
        preferred_lines = {e[0] for e in preferred}
        others = [e for e in entries if e[0] not in preferred_lines]
        rotated = _rotate(others, rng)
        picked_preferred = [e[0] for e in preferred[:quota]]
        picked = picked_preferred + _round_robin_by_protocol(rotated, quota - len(picked_preferred))
        tcp_shortlist.extend(picked)
        picked_lines = set(picked)
        leftover_ordered = [e for e in preferred if e[0] not in picked_lines]
        leftover_ordered += [entry for entry in rotated if entry[0] not in picked_lines]
        leftovers.append(leftover_ordered)
    # 补位按组优先级进行，前组不足时由后组补满，反之亦然。
    for leftover in leftovers:
        if len(tcp_shortlist) >= SPEED_TCP_LIMIT:
            break
        tcp_shortlist.extend(
            _round_robin_by_protocol(leftover, SPEED_TCP_LIMIT - len(tcp_shortlist))
        )
    # 亚洲地区保底：实测地区（历史 r 字段）优先、备注推测次之；
    # 名单未满时直接补入，已满时从尾部换出非亚洲条目。换出保护
    # 只留实测认证网段（2026-12-05 二次收窄，用户选 B 方案：首轮
    # 把优先源/socks5 移出保护后实测仍 added=0，新诊断照出 200 个
    # 位置全被老兵占满——老兵门槛低、名单构建又优先老兵，保护老
    # 兵等于保护整张名单。故保底换人不再豁免老兵：从尾部按优先
    # 级最低者换出，老兵的资历加权在候选排序与发布排序里照旧有
    # 效，只是不能再把亚洲名额堵死。实测认证网段是用户逐个实测
    # 的资产，数量少，继续豁免；protected 诊断计数随之只统计它。）
    def known_region(line: str) -> str | None:
        record = history.get(history_key(line)) or {}
        if record.get("r"):
            return record["r"]
        inferred = infer_region(line)
        return inferred if inferred != "OTHER" else None

    in_list = set(tcp_shortlist)
    asia_in = sum(1 for line in tcp_shortlist
                  if known_region(line) in ASIA_REGIONS)
    if asia_in < ASIA_TCP_QUOTA:
        measured = [e[0] for e in alive
                    if e[0] not in in_list
                    and (history.get(history_key(e[0])) or {}).get("r") in ASIA_REGIONS]
        measured_set = set(measured)
        labelled = [e[0] for e in alive
                    if e[0] not in in_list and e[0] not in measured_set
                    and infer_region(e[0]) in ASIA_REGIONS]
        # 分地区通道（ASIA_REGION_QUOTAS）：候选先按地区分桶（桶内
        # 实测在前、标注在后），按港 → 韩 → 日顺序分配优先额；
        # 余量再由全部剩余亚洲候选（实测优先）补满。by_region_added
        # 记优先额阶段各地区分到多少，overflow_added 记补满数。
        by_region: dict[str, list[str]] = {}
        for line in measured + labelled:
            region = (history.get(history_key(line)) or {}).get("r") \
                or infer_region(line)
            by_region.setdefault(region, []).append(line)
        need = min(ASIA_TCP_QUOTA - asia_in, len(measured) + len(labelled))
        picked: list[str] = []
        by_region_added: dict[str, int] = {}
        remaining = need
        for region, quota in ASIA_REGION_QUOTAS.items():
            take = min(quota, len(by_region.get(region, [])), remaining)
            if take:
                picked.extend(by_region[region][:take])
                by_region_added[region] = take
                remaining -= take
        picked_set = set(picked)
        overflow = [line for line in measured + labelled
                    if line not in picked_set]
        candidates = picked + overflow[:remaining]
        floor_debug.update({
            "asia_before": asia_in,
            "candidates_measured": len(measured),
            "candidates_labelled": len(labelled),
            "added": 0,
            "by_region_added": by_region_added,
            "overflow_added": len(candidates) - len(picked),
        })
        if need > 0:
            if len(tcp_shortlist) + need <= SPEED_TCP_LIMIT:
                tcp_shortlist = tcp_shortlist + candidates[:need]
                floor_debug["added"] = need
            else:
                protected = {e[0] for e in alive
                             if is_field_verified(e[0], field_networks)}
                floor_debug["protected"] = len(protected & in_list)
                keep: list[str] = []
                dropped = 0
                for line in reversed(tcp_shortlist):
                    if (dropped < need and line not in protected
                            and known_region(line) not in ASIA_REGIONS):
                        dropped += 1
                        continue
                    keep.append(line)
                keep.reverse()
                room = SPEED_TCP_LIMIT - len(keep)
                tcp_shortlist = keep + candidates[:min(need, room)]
                floor_debug["added"] = min(need, room)
                floor_debug["dropped"] = dropped
    # 新节点探索名额（2026-12-11 用户拍板，见 NEW_EXPLORE_QUOTA
    # 注释）：亚洲保底之后再从尾部换入从未通过测速的新面孔。
    # 换出保护与亚洲保底一致（实测认证网段 + 亚洲条目），被换出
    # 的是名单尾部的低优先级条目（多为老兵复测与轮换切片）。
    in_list = set(tcp_shortlist)

    def explore_candidate(entry: tuple) -> tuple | None:
        """探索候选排序键：本轮首见（无历史条目）最优先，其次
        首见 ≤72 小时且从未测通者按首见倒序；不合格返回 None。
        同键保持 alive 的延迟顺序（排序稳定）。"""
        line = entry[0]
        if line in in_list or is_ws_transport(line):
            return None
        record = history.get(history_key(line))
        if record is None:
            return (0, 0.0)
        if record.get("p", 0) > 0:
            return None
        if _history_age_hours(record, now) > NEW_EXPLORE_MAX_AGE_HOURS:
            return None
        try:
            first = datetime.datetime.fromisoformat(record["f"])
        except (KeyError, TypeError, ValueError):
            return None
        if first.tzinfo is None:
            first = first.replace(tzinfo=datetime.timezone.utc)
        return (1, -first.timestamp())

    explore_pool = [(key, entry) for entry in alive
                    if (key := explore_candidate(entry)) is not None]
    explore_pool.sort(key=lambda pair: pair[0])
    explore_lines = [entry[0] for _, entry in explore_pool]
    explore_need = min(NEW_EXPLORE_QUOTA, len(explore_lines))
    explore_added = 0
    explore_dropped = 0
    if explore_need:
        if len(tcp_shortlist) + explore_need <= SPEED_TCP_LIMIT:
            tcp_shortlist = tcp_shortlist + explore_lines[:explore_need]
            explore_added = explore_need
        else:
            protected = {e[0] for e in alive
                         if is_field_verified(e[0], field_networks)}
            keep: list[str] = []
            for line in reversed(tcp_shortlist):
                if (explore_dropped < explore_need
                        and line not in protected
                        and known_region(line) not in ASIA_REGIONS):
                    explore_dropped += 1
                    continue
                keep.append(line)
            keep.reverse()
            room = SPEED_TCP_LIMIT - len(keep)
            explore_added = min(explore_need, room)
            tcp_shortlist = keep + explore_lines[:explore_added]
    floor_debug.update({
        "explore_candidates": len(explore_lines),
        "explore_added": explore_added,
        "explore_dropped": explore_dropped,
    })
    # UDP 名单：保送源节点与老兵优先（与 TCP 侧同一存活逻辑），其余
    # 按小时种子轮换，让新面孔也有被测到的机会。
    def udp_pref_rank(line: str) -> tuple:
        record = history.get(history_key(line)) or {}
        return (-record.get("p", 0), -record.get("a", 0))

    udp_preferred = [
        line for line in udp_candidates
        if history_key(line) in priority_keys
        or is_veteran(history.get(history_key(line)), now)
        or is_field_verified(line, field_networks)
    ]
    udp_preferred.sort(key=udp_pref_rank)
    udp_preferred_lines = set(udp_preferred)
    udp_rest = [line for line in udp_candidates if line not in udp_preferred_lines]
    udp_shortlist = (udp_preferred + _rotate(udp_rest, rng))[:SPEED_UDP_LIMIT]
    return tcp_shortlist, udp_shortlist, floor_debug


GLOBALPING_API = "https://api.globalping.io/v1/measurements"
# 全量预筛后的端点上限：主预筛 90 端点 × 2 探针 = 180 次，
# 再留 60 次给发布前复检（最终名单 ≤30 端点），合计 240 次，
# 压在免费额度 250 次/小时之内；亚洲端点由调用方排在最前优
# 先查，超上限的端点不查、直接保留（见 cn_prescreen docstring）。
CN_PRESCREEN_MAX_ENDPOINTS = 90
CN_PRESCREEN_BUDGET_SECONDS = 240.0
# 预筛判定缓存（跨轮，随质量报告提交回仓库）：调度改半小时后
# 每小时两轮、单轮最坏 240 次探针会撞穿免费额度 250 次/小时。
# 端点判定短期内稳定，缓存复用把重复端点的调用降到零：可达
# 判定信 120 分钟，不可达只信 45 分钟（死节点复活快、要勤
# 复查）。缓存键是端点哈希（与 node_history 同口径，报告不落
# 明文地址），条目超过 24 小时修剪。
PRESCREEN_CACHE_TTL_REACHABLE_MINUTES = 120
PRESCREEN_CACHE_TTL_UNREACHABLE_MINUTES = 45
PRESCREEN_CACHE_PRUNE_HOURS = 24


def gp_tcp_verdict(payload: dict) -> bool | None:
    """Globalping HTTP 测量结果 → 大陆 TCP 可达性判定（纯函数）。

    判据（2026-12-08 实测标定）：TCP 握手完成时 timings.tcp 必为
    数值，与 HTTP 层成败无关——对 Xray 端口发明文 HTTP 请求会
    得到 status=failed / "other side closed"，但 tcp=127ms，
    服务器从大陆真实可达。任一探针握上手即判可达；全部探针
    tcp 均为 null 才判不可达；无结果返回 None（未知，不淘汰）。
    """
    results = payload.get("results") or []
    if not results:
        return None
    for entry in results:
        timings = (entry.get("result") or {}).get("timings") or {}
        if isinstance(timings.get("tcp"), (int, float)):
            return True
    return False


def _globalping_create(host: str, port: int) -> str | None:
    """向 Globalping 下一个测量：大陆 eyeball 探针 ×2 对节点服务
    器端口做 HTTP 探测（只看 TCP 握手，见 gp_tcp_verdict）。"""
    body = json.dumps({
        "type": "http", "target": host,
        "locations": [{"country": "CN", "tags": ["eyeball-network"], "limit": 2}],
        "measurementOptions": {"port": int(port), "protocol": "HTTP",
                               "request": {"method": "GET", "path": "/"}},
    }).encode("utf-8")
    request = urllib.request.Request(
        GLOBALPING_API, data=body, method="POST",
        headers={"Content-Type": "application/json",
                 "User-Agent": "shadowrocket-auto-cn-prescreen/1.0"})
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.loads(response.read().decode("utf-8")).get("id")


def _globalping_poll(measurement_id: str, deadline: float) -> bool | None:
    """轮询测量结果直到 finished 或超过 deadline；异常返回 None。"""
    while time.monotonic() < deadline:
        try:
            request = urllib.request.Request(
                f"{GLOBALPING_API}/{measurement_id}",
                headers={"User-Agent": "shadowrocket-auto-cn-prescreen/1.0"})
            with urllib.request.urlopen(request, timeout=15) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except Exception:
            return None
        if payload.get("status") == "finished":
            return gp_tcp_verdict(payload)
        time.sleep(3)
    return None


def _prescreen_cache_key(host: str, port: int) -> str:
    return hashlib.sha256(f"{host}:{port}".encode("utf-8")).hexdigest()[:16]


def _prescreen_cache_fresh(entry, now: datetime.datetime) -> bool | None:
    """缓存条目在有效期内返回其判定（True 可达 / False 不可达），
    过期或格式不对返回 None（需要重测）。"""
    if not isinstance(entry, dict):
        return None
    verdict = entry.get("v")
    stamp = entry.get("t")
    if not isinstance(verdict, bool) or not isinstance(stamp, str):
        return None
    try:
        measured_at = datetime.datetime.fromisoformat(stamp)
    except ValueError:
        return None
    if measured_at.tzinfo is None:
        measured_at = measured_at.replace(tzinfo=datetime.timezone.utc)
    age_minutes = (now - measured_at).total_seconds() / 60
    ttl = (PRESCREEN_CACHE_TTL_REACHABLE_MINUTES if verdict
           else PRESCREEN_CACHE_TTL_UNREACHABLE_MINUTES)
    return verdict if 0 <= age_minutes < ttl else None


def prune_prescreen_cache(cache: dict, now: datetime.datetime) -> dict:
    """丢掉超过修剪期的缓存条目（格式不对的一并丢弃）。"""
    kept = {}
    for key, entry in cache.items():
        if not isinstance(entry, dict) or not isinstance(entry.get("t"), str):
            continue
        try:
            measured_at = datetime.datetime.fromisoformat(entry["t"])
        except ValueError:
            continue
        if measured_at.tzinfo is None:
            measured_at = measured_at.replace(tzinfo=datetime.timezone.utc)
        if (now - measured_at).total_seconds() < PRESCREEN_CACHE_PRUNE_HOURS * 3600:
            kept[key] = entry
    return kept


def cn_prescreen(uris, create=None, poll=None, cache=None, now=None) -> tuple[list, dict]:
    """候选的大陆可达性预筛（2026-12-08 用户拍板）：返回
    (保留名单, 统计)。

    按 (host, port) 端点去重后逐个向 Globalping 下测量；全部大
    陆探针都握不上手的端点整组淘汰——这类节点欧美 runner 测得
    再通，国内用户也连不上。接口异常/超时/超预算一律按未知保
    留：预筛只淘汰能确认的，绝不因第三方接口故障误杀整批。
    单轮最多查 CN_PRESCREEN_MAX_ENDPOINTS 个端点（免费额度
    250 次/小时；合并触发的额外轮次可能把额度耗尽，耗尽后报错
    的一律按未知保留，不误杀）。超出的端点不查、直接保留；输
    入顺序即优先级，调用方把亚洲端点排在最前。CN_PRESCREEN=0
    可关闭整道预筛。cache 给定时，有效期内的判定直接复用、不
    耗额度，本轮新判定写回 cache（由调用方随报告落盘）。
    沿革：初版只筛亚洲候选，当日用户要求所有实测走大陆通道后
    扩到全量名单。
    """
    create = create or _globalping_create
    poll = poll or _globalping_poll
    now = now or datetime.datetime.now(datetime.timezone.utc)
    by_endpoint: dict[tuple, list] = {}
    for uri in uris:
        _, host, port = get_endpoint(uri)
        if host and port:
            by_endpoint.setdefault((host, port), []).append(uri)
    endpoints = list(by_endpoint)[:CN_PRESCREEN_MAX_ENDPOINTS]
    verdicts: dict[tuple, bool | None] = {}
    to_measure = endpoints
    if cache is not None:
        to_measure = []
        for endpoint in endpoints:
            fresh = _prescreen_cache_fresh(
                cache.get(_prescreen_cache_key(*endpoint)), now)
            if fresh is None:
                to_measure.append(endpoint)
            else:
                verdicts[endpoint] = fresh
    cached_count = len(verdicts)
    # 建测量与轮询共用同一个总截止（审查整改，2026-12-08）：
    # 初版先逐个同步建完测量才起算轮询预算，Globalping 慢响应
    # 时光建测量就能拖约 900 秒，叠加测速预算可能顶穿采集作业
    # 的总时限、整轮白跑。超限未建的端点按未知保留（下方
    # verdicts 里没有它，下游自然不淘汰）。
    deadline = time.monotonic() + CN_PRESCREEN_BUDGET_SECONDS
    pending: dict[tuple, str] = {}
    for host, port in to_measure:
        if time.monotonic() >= deadline:
            break
        try:
            measurement_id = create(host, port)
        except Exception:
            measurement_id = None
        if measurement_id:
            pending[(host, port)] = measurement_id
    for endpoint, mid in pending.items():
        verdicts[endpoint] = poll(mid, deadline)
    if cache is not None:
        for endpoint in pending:
            verdict = verdicts.get(endpoint)
            if verdict is not None:
                cache[_prescreen_cache_key(*endpoint)] = {
                    "v": verdict, "t": now.isoformat()}
    dropped_endpoints = {ep for ep, verdict in verdicts.items() if verdict is False}
    kept = []
    for uri in uris:
        _, host, port = get_endpoint(uri)
        if (host, port) not in dropped_endpoints:
            kept.append(uri)
    stats = {
        "endpoints": len(endpoints),
        "checked": sum(1 for verdict in verdicts.values() if verdict is not None),
        "cached": cached_count,
        "unknown": sum(1 for verdict in verdicts.values() if verdict is None),
        "unreachable_endpoints": len(dropped_endpoints),
        "dropped_nodes": len(uris) - len(kept),
    }
    return kept, stats


def build_asia_funnel(speed_results, asia_uris, region_by_uri=None):
    """亚洲测速通道的漏斗统计：短名单里的亚洲节点在测速环节的
    通过/失败分布。此前报告只有全局计数，亚洲节点具体死在哪种
    失败上无从核查——2026-12-07 诊断订阅里亚洲只剩 1 个时，报告
    连「32 个亚洲候选分别死于超时还是连不上」都答不出来。
    skipped_budget 单列：那是整轮预算耗尽、根本没轮到测，不算
    节点失败。unsupported（本地预检不支持的链接形态）不计入
    tested，全局统计里已有。egress/published 两段由 main 在
    后续阶段补进同一字典。region_by_uri 给出时另附 by_region
    分地区小计（分地区通道上线后要能看出港/日/韩各自的通过数）。"""
    funnel = {"shortlist": len(asia_uris), "tested": 0, "ok": 0,
              "skipped_budget": 0, "failed_by_status": {}}
    by_region: dict[str, dict] = {}
    for uri, result in speed_results:
        if uri not in asia_uris:
            continue
        status = result.get("status")
        if status == "unsupported":
            continue
        region = (region_by_uri or {}).get(uri)
        if region:
            bucket = by_region.setdefault(region, {"shortlist": 0, "ok": 0})
            bucket["shortlist"] += 1
            if status == "ok":
                bucket["ok"] += 1
        if status == "skipped_budget":
            funnel["skipped_budget"] += 1
            continue
        funnel["tested"] += 1
        if status == "ok":
            funnel["ok"] += 1
        else:
            failed = funnel["failed_by_status"]
            failed[status] = failed.get(status, 0) + 1
    if region_by_uri is not None:
        funnel["by_region"] = by_region
    return funnel


def asia_stage_breakdown(nodes, history):
    """一串 (uri, result) 节点按地区口径的亚洲分地区计数。

    地区判定与发布位配额同口径：本轮实测出口 → 历史 r → 备注
    推测。2026-12-07 23:00 轮实测：亚洲测速通过 22 个、实测
    出口在亚洲 16 个，最终进订阅只有 3 个——流失发生在哪道工序
    此前无从核查，main 在每道工序后各记一份本函数的结果
    （stats["asia_stages"]），逐轮对照即可定位。
    """
    counts: dict[str, int] = {}
    for uri, result in nodes:
        region = result.get("egress_region") or (
            history.get(history_key(uri)) or {}).get("r")
        if not region:
            inferred = infer_region(uri)
            region = inferred if inferred != "OTHER" else None
        if region in ASIA_REGIONS:
            counts[region] = counts.get(region, 0) + 1
    return counts


def dedupe_by_endpoint(nodes: list[tuple]) -> list[tuple]:
    """同一服务器（host:端口）只保留第一条。

    输入须已按期望顺序排好（档位、再 Mbps）：公开池里同一台服务器常
    以多个密码出现多次，对客户端那是同一台机器——IP 被封会成片失效，
    订阅里只留最快的一条，其余丢弃。返回 (保留列表, 丢弃数)。
    """
    seen: set[tuple] = set()
    kept: list[tuple] = []
    dropped = 0
    for uri, result in nodes:
        _, host, port = get_endpoint(uri)
        key = (str(host).lower(), port)
        if key in seen:
            dropped += 1
            continue
        seen.add(key)
        kept.append((uri, result))
    return kept, dropped


def service_key(line: str) -> tuple:
    """识别节点背后的「服务」：同一服务的多个入口应视为一个来源。

    前置节点用 (协议, 凭据, 源站域名, 端口)：CF 边缘 IP 只是门牌，
    同一 UUID+源站换多少个 CF IP 都是同一家（实测一例：8 个 CF IP
    实为同一节点）。直连节点再带上服务器地址，剩下的同服务多 IP
    由 network_key 的网段限额兜底。无凭据可取时退回端点键。
    """
    protocol, host, port = get_endpoint(line)
    credential = ""
    origin = ""
    if protocol == "vmess":
        try:
            raw = decode_base64(line[8:].split("#", 1)[0].split("?", 1)[0])
            data = json.loads(raw)
            if isinstance(data, dict):
                credential = str(data.get("id", ""))
                origin = str(data.get("host") or data.get("sni") or "")
        except (ValueError, TypeError):
            pass
    elif protocol in ("vless", "trojan", "ss", "hysteria2", "hy2", "tuic", "socks5", "anytls", "http", "https", "hysteria"):
        parts = urllib.parse.urlsplit(line)
        credential = parts.username or ""
        if protocol in ("vless", "trojan"):
            query = dict(urllib.parse.parse_qsl(parts.query))
            origin = query.get("host") or query.get("sni") or ""
    if credential:
        if cdn_fronted(line):
            return (protocol, credential, origin.lower(), port)
        return (protocol, credential, origin.lower(), str(host).lower(), port)
    return (protocol, str(host).lower(), port)


def network_key(host: str) -> tuple:
    """节点端点所在的网段：IPv4 按 /24、IPv6 按 /48、域名按自身。"""
    name = str(host).lower()
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        return ("host", name)
    if isinstance(address, ipaddress.IPv4Address):
        return ("net", str(ipaddress.ip_network(f"{name}/24", strict=False)))
    return ("net", str(ipaddress.ip_network(f"{name}/48", strict=False)))


MAX_PER_SERVICE = 2
MAX_PER_NETWORK = 3
MAX_PER_NETWORK_PRIORITY = 8


def is_ws_transport(line: str) -> bool:
    """节点是否走 WebSocket 传输（不分协议）。

    发布排除的判定（2026-12-08 用户拍板「只恢复 WS 排除」）：
    VMess 看 base64 JSON 的 net 字段，其余协议看链接参数 type。
    解析不出的按非 WS 处理——排除只拦能确认的，不误杀。
    """
    if get_protocol(line) == "vmess":
        try:
            data = json.loads(decode_base64(
                line[8:].split("#", 1)[0].split("?", 1)[0]))
        except (ValueError, TypeError):
            return False
        return isinstance(data, dict) and \
            str(data.get("net") or "").lower() in ("ws", "websocket")
    try:
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(line).query)
    except ValueError:
        return False
    values = query.get("type") or []
    return bool(values) and values[0].lower() in ("ws", "websocket")


def dedupe_for_subscription(nodes: list[tuple], priority_keys: set | None = None) -> tuple[list[tuple], int]:
    """多样性闸门：同一服务最多留 MAX_PER_SERVICE 个入口，同一网段
    最多留 MAX_PER_NETWORK 个节点。输入须已按期望顺序排好。

    依据 2026-11-20 深圳实测：订阅的死活取决于来源是否分散——曾有
    一轮 33 个节点实际只来自个位数服务/网段，被编目的那几家一倒
    就是整表超时。分散到几十家后，个别来源被封不影响其余。
    例外（同日晚经用户批准）：保送源节点的网段限额放宽到
    MAX_PER_NETWORK_PRIORITY——v2rayfree 那批德国 SS 同网段十几个
    在深圳整段可连，限额 3 会把已验证可用的节点误伤挡下；网段计数
    仍与普通节点共享，只是保送节点用更高的准入阈值。
    """
    priority_keys = priority_keys or set()
    service_counts: dict[tuple, int] = {}
    network_counts: dict[tuple, int] = {}
    kept: list[tuple] = []
    dropped = 0
    for uri, result in nodes:
        skey = service_key(uri)
        _, host, _ = get_endpoint(uri)
        nkey = network_key(host)
        network_cap = MAX_PER_NETWORK_PRIORITY if history_key(uri) in priority_keys else MAX_PER_NETWORK
        if service_counts.get(skey, 0) >= MAX_PER_SERVICE or network_counts.get(nkey, 0) >= network_cap:
            dropped += 1
            continue
        service_counts[skey] = service_counts.get(skey, 0) + 1
        network_counts[nkey] = network_counts.get(nkey, 0) + 1
        kept.append((uri, result))
    return kept, dropped


def write_quality_report(raw_count: int, candidate_count: int, stats: dict,
                         alive: list[tuple],
                         subscription_status: str = "preserved_previous",
                         speed_results: list[tuple] | None = None,
                         selected: list[str] | None = None,
                         history: dict | None = None,
                         prescreen_cache: dict | None = None,
                         discovered: dict | None = None,
                         discovery_stats: dict | None = None,
                         egress_summary: dict | None = None) -> None:
    """写入不包含节点地址/凭据的聚合质量报告。"""
    import datetime
    import statistics

    latencies = sorted(entry[1] * 1000 for entry in alive)
    jitters = sorted(entry[3] * 1000 for entry in alive if len(entry) > 3 and entry[3] is not None)
    protocol_counts: dict[str, int] = {}
    region_counts: dict[str, int] = {}
    tier_counts: dict[str, int] = {}
    for entry in alive:
        line, _, protocol = entry[:3]
        protocol_counts[protocol] = protocol_counts.get(protocol, 0) + 1
        region = infer_region(line)
        region_counts[region] = region_counts.get(region, 0) + 1
        tier = "ABC"[cn_tier(line)]
        tier_counts[tier] = tier_counts.get(tier, 0) + 1

    def percentile(values: list[float], fraction: float):
        if not values:
            return None
        position = (len(values) - 1) * fraction
        lower = int(position)
        upper = min(lower + 1, len(values) - 1)
        return round(values[lower] + (values[upper] - values[lower]) * (position - lower), 1)

    speed_results = speed_results or []
    successful_speeds = [
        (uri, result) for uri, result in speed_results
        if result.get("status") == "ok" and isinstance(result.get("download_mbps"), (int, float))
    ]
    successful_speeds.sort(key=lambda item: item[1]["download_mbps"], reverse=True)
    speed_values = [float(result["download_mbps"]) for _, result in successful_speeds]
    failure_diagnostics = [
        result for _, result in speed_results if result.get("status") != "ok"
    ]
    diagnostic_counts = {
        "by_status": {},
        "by_stage": {},
        "by_reason": {},
        "by_error_type": {},
        "by_singbox_error": {},
    }
    for result in failure_diagnostics:
        for key, field in (
            ("by_status", "status"),
            ("by_stage", "stage"),
            ("by_reason", "reason"),
            ("by_error_type", "error_type"),
            ("by_singbox_error", "singbox_error"),
        ):
            value = str(result.get(field) or "unknown")
            diagnostic_counts[key][value] = diagnostic_counts[key].get(value, 0) + 1

    # 预建 uri -> latency 索引，避免原先对每条成功节点线性扫描 alive 的 O(n^2)。
    _latency_by_uri = {entry[0]: entry[1] for entry in alive}
    speed_nodes = []
    for uri, result in successful_speeds[:20]:
        protocol, _, _ = get_endpoint(uri)
        latency = _latency_by_uri.get(uri)
        speed_nodes.append({
            "id": hashlib.sha256(uri.encode("utf-8")).hexdigest()[:12],
            "protocol": protocol,
            "download_mbps": round(float(result["download_mbps"]), 2),
            "tcp_latency_ms": round(latency * 1000, 1) if latency is not None else None,
            # 出口质量（国家级信息＋分类，不含原始出口 IP）。
            **({"egress_region": result["egress_region"]} if result.get("egress_region") else {}),
            **({"egress_type": result["egress_type"]} if result.get("egress_type") else {}),
        })

    report_now = datetime.datetime.now(datetime.timezone.utc)
    report = {
        "generated_at": report_now.isoformat(),
        "measurement": "proxy_download_speed_mbps_with_tcp_latency_context",
        "ranking": "cdn_fronted_then_cn_tier_then_measured_proxy_download_mbps_descending",
        "cn_tier_counts": dict(sorted(tier_counts.items())),
        "speed_test": {
            "candidates_considered": len(speed_results),
            "tested": sum(1 for _, result in speed_results if result.get("status") != "unsupported"),
            "unsupported": sum(1 for _, result in speed_results if result.get("status") == "unsupported"),
            "successful": len(successful_speeds),
            "failed_or_unsupported": len(speed_results) - len(successful_speeds),
            "download_mbps": {
                "min": round(min(speed_values), 2) if speed_values else None,
                "average": round(statistics.mean(speed_values), 2) if speed_values else None,
                "p50": percentile(sorted(speed_values), 0.50),
                "p95": percentile(sorted(speed_values), 0.95),
            },
            "top_nodes": speed_nodes,
            **({"egress": egress_summary} if egress_summary is not None else {}),
            "diagnostic_counts": diagnostic_counts,
            "failure_diagnostics": [
                {
                    "protocol": get_endpoint(uri)[0],
                    "status": result.get("status"),
                    "stage": result.get("stage", "unknown"),
                    "reason": result.get("reason", result.get("error_type", "unknown")),
                    **({"error_type": result["error_type"]} if result.get("error_type") else {}),
                    **({"http_status": result["http_status"]} if result.get("http_status") else {}),
                    **({"errno": result["errno"]} if result.get("errno") else {}),
                    **({"singbox_error": result["singbox_error"]} if result.get("singbox_error") else {}),
                    **({"sample": result["sample"]} if result.get("sample") else {}),
                }
                for uri, result in speed_results
                if result.get("status") != "ok"
            ][:25],
        },
        "note": "Mainland-China optimised subscription: Cloudflare-fronted and tier A/B nodes are preferred, tier C (SS etc.) is included under diversity caps - field tests from Shenzhen showed survival depends on how un-catalogued a node's service/IP range is, not on protocol alone. Subscription enforces per-service (max 2) and per-/24 (max 3) caps so no single provider dominates. Selection also weights node longevity: a cross-round history (node_history, hash keys only) tracks how long each node has kept appearing and passing, and veterans (>=24h old, alive in >=6 rounds) get shortlist priority and rank ahead within their tier - a small stable subscription in the same pool field-tested far better than freshly picked nodes. Order is fronted first, then tier, then veteran status, then measured download Mbps through a sing-box proxy tunnel. Only supported URI formats with successful complete downloads are ranked; this is GitHub-runner egress performance, not a guarantee of client-side speed or reachability.",
        "subscription_status": subscription_status,
        "raw_nodes": raw_count,
        "unique_candidates": candidate_count,
        "tcp_reachable": len(alive),
        "udp_unverified": stats.get("udp_unverified", 0),
        "rejected": stats,
        "protocol_counts": dict(sorted(protocol_counts.items())),
        "region_counts": dict(sorted(region_counts.items())),
        "latency_ms": {
            "min": round(latencies[0], 1) if latencies else None,
            "average": round(statistics.mean(latencies), 1) if latencies else None,
            "p50": percentile(latencies, 0.50),
            "p95": percentile(latencies, 0.95),
            "jitter_average": round(statistics.mean(jitters), 1) if jitters else None,
            "jitter_p95": percentile(jitters, 0.95),
        },
    }
    if selected is not None:
        selected_tiers: dict[str, int] = {}
        for line in selected:
            tier = "ABC"[cn_tier(line)]
            selected_tiers[tier] = selected_tiers.get(tier, 0) + 1
        report["subscription"] = {
            "nodes": len(selected),
            "cdn_fronted": sum(1 for line in selected if cdn_fronted(line)),
            "tier_counts": dict(sorted(selected_tiers.items())),
            "distinct_services": len({service_key(line) for line in selected}),
            "distinct_networks": len({network_key(get_endpoint(line)[1]) for line in selected}),
            "veterans": sum(1 for line in selected
                            if is_veteran((history or {}).get(history_key(line)), report_now)),
        }
    if history is not None:
        # 历史只存哈希键与计数/时间戳，不含地址或凭据；随报告提交回
        # 仓库，供下一轮累积（工作流只提交本文件）。
        report["node_history"] = history
    if prescreen_cache is not None:
        # 预筛缓存同理只存端点哈希键与判定/时间戳，供下一轮复用。
        report["prescreen_cache"] = prescreen_cache
    if discovered is not None:
        # 发现源是公开订阅地址（非凭据），可明文保存以便跨轮累积。
        report["discovered_sources"] = discovered
    if discovery_stats is not None:
        report["discovery"] = discovery_stats
    atomic_write_text(QUALITY_REPORT, json.dumps(report, ensure_ascii=False, indent=2) + "\n")


def _empty_resolution_status(host: str) -> str:
    """解析不到公网地址时区分两种情况：域名根本解析不出来记
    unresolved（多为域名失效/无记录），解析得到但全是非公网地址记
    private（真的指向内网）。旧口径一律记 private，排查时会被误导。
    只在空结果路径上多跑一次 getent，正常路径不受影响。"""
    try:
        ipaddress.ip_address(host)
        return "private"
    except ValueError:
        pass
    dns_name = normalize_dns_name(host)
    if not dns_name:
        return "private"
    try:
        completed = subprocess.run(
            ["getent", "ahosts", dns_name],
            check=False, capture_output=True, text=True, timeout=DNS_TIMEOUT,
        )
    except Exception:
        return "unresolved"
    if completed.returncode != 0:
        return "unresolved"
    found = any(line.split() for line in completed.stdout.splitlines())
    return "private" if found else "unresolved"


def _classify_test_exception(exc: BaseException) -> str:
    """节点测试 future 抛出异常时的统计归类：网络类（超时/连接错误）
    记 timeout；其余异常多半是代码 bug，单独记 internal_error，
    避免把程序问题误读成节点不可达、排查时被带偏。"""
    if isinstance(exc, (TimeoutError, OSError)):
        return "timeout"
    return "internal_error"


def test_node(line: str):
    """TCP 节点多次采样；UDP 代理协议不冒充 TCP 可用节点。"""
    import statistics
    protocol, host, port = get_endpoint(line)
    if not protocol or not host or not port or not (1 <= port <= 65535):
        return "invalid", line, None, None, None
    if protocol in ("hysteria", "hysteria2", "hy2", "tuic"):
        return "udp_unverified", line, None, protocol, None
    try:
        addresses = resolve_public_addresses(host)
        if not addresses:
            return _empty_resolution_status(host), line, None, protocol, None
        samples = []
        node_deadline = time.perf_counter() + NODE_DEADLINE
        for _ in range(TCP_SAMPLES):
            if node_deadline <= time.perf_counter():
                break
            for family, socktype, proto, _, sockaddr in addresses:
                remaining = node_deadline - time.perf_counter()
                if remaining <= 0:
                    break
                target = (sockaddr[0], port, *sockaddr[2:]) if family == socket.AF_INET6 else (sockaddr[0], port)
                try:
                    started = time.perf_counter()
                    with socket.socket(family, socktype, proto) as sock:
                        sock.settimeout(min(TIMEOUT, remaining))
                        sock.connect(target)
                    samples.append(time.perf_counter() - started)
                    break
                except OSError:
                    continue
        if len(samples) < MIN_SUCCESSFUL_SAMPLES:
            return "timeout", line, None, protocol, None
        latency = statistics.median(samples)
        jitter = max(samples) - min(samples)
        if latency > MAX_LATENCY:
            return "slow", line, latency, protocol, jitter
        return "ok", line, latency, protocol, jitter
    except (socket.timeout, TimeoutError, DNSResolutionTimeout):
        return "timeout", line, None, protocol, None
    except Exception:
        # 与 _classify_test_exception 同口径（审查整改，2026-12-08）：
        # 非网络异常多半是代码 bug，记 internal_error，不再伪装成
        # 节点超时——否则程序问题会被误读成节点不可达。
        return "internal_error", line, None, protocol, None

# 例外白名单：个别经用户逐个批准的非 GitHub 源主机。保持逐个批准、
# 不开放通配或子域，避免采集器被任意 URL 滥用（SSRF 面不变）。
# aa.mibei77.com：米贝订阅，2026-11-20 用户批准加入（其节点深圳实测
# 大批可连）；链接为按月目录的快照地址，失效后该源自然无产出。
# freeclashnode 两主机：2026-11-22 用户批准加入（普通源）。其节点
# 文件链接带日期、每日更换，由 resolve_freeclashnode_sources 解析。
# sfdr.zaixianyouxi.dpdns.org：TG-NAV/clashnode 每日节点文件主机，
# 2026-12-01 用户批准加入（普通源）。文件链接同样带日期、每日更换，
# 由 resolve_sfdr_sources 按日期规律解析（只要 .txt URI 列表）。
# leidahub.top：免费节点雷达，2026-12-06 用户批准加入（普通源，
# 试跑观察）。实测 v2ray.txt 500 节点、亚洲 106（港 28/新 27/韩 21/
# 台 19/日 11），与 free18 端点重叠仅 12；radarhub.top 是它的镜像，
# 不重复加。只取 v2ray.txt（URI 列表），clash.yaml 是同一批节点。
# fuzhang.net：HackG 自用聚合（自述爬取免费节点、每小时更新），
# 2026-12-09 用户批准加入（普通源，试跑观察）。实测 shadowrocket.txt
# 500 条、去重 477，与节点池历史重叠 39%，亚洲标注 73（其中 35 个
# 系统未见）。只取 shadowrocket.txt（base64 URI 列表）；同目录
# clash.yaml / nodes.txt 是同一批节点的其他格式，不重复加。帖子里的
# cfnext pages.dev 订阅链接已 404，不用。
EXTRA_SOURCE_HOSTS = {"aa.mibei77.com", "tian.zmxoo.xyz",
                      "node.freeclashnode.com", "www.freeclashnode.com",
                      "blog.banyunxiaoxi.icu", "t.me",
                      "sfdr.zaixianyouxi.dpdns.org", "leidahub.top",
                      "fuzhang.net",
                      # jsdelivr：仅作 GitHub 源的镜像备用地址（出现在
                      # source_fallbacks.json 里），2026-12-02 用户批准
                      # 备用地址方案时一并批准。
                      "cdn.jsdelivr.net"}


def is_allowed_source_url(url: str) -> bool:
    """仅允许 raw GitHub 源与逐个批准的例外主机，避免把采集器变成 SSRF 代理。"""
    if not isinstance(url, str) or len(url) > 2_048:
        return False
    try:
        parsed = urllib.parse.urlsplit(url)
        return (
            parsed.scheme == "https"
            and (parsed.hostname == "raw.githubusercontent.com" or parsed.hostname in EXTRA_SOURCE_HOSTS)
            and parsed.port in (None, 443)
            and parsed.username is None
            and parsed.password is None
            and not parsed.fragment
        )
    except (ValueError, TypeError):
        return False


def source_host_is_public(url: str) -> bool:
    """DNS 预检：请求前确认 URL 主机解析到的地址全部为公网。

    主机名白名单只能证明名字可信，攻击者控制 DNS 时仍可把名字解析到
    内网（重绑定）。这里复用 resolve_public_addresses（它拒绝任何含
    非公网地址的解析结果，IP 字面量同样校验）；解析失败、超时或结果
    为空一律拒绝。可单测：测试只需 mock resolve_public_addresses。

    已知取舍（明确接受）：预检与 _fetch_url_bytes 的实际连接是两次
    独立解析，校验结果没有固定到连接层，理论上存在重绑定窗口；
    残留风险靠 requests 按主机名校验 TLS 证书兜底——重绑定到的内网
    地址拿不出该域名的合法证书，连接会失败。不要把本预检表述为
    已完全防住 TOCTOU。
    """
    try:
        host = urllib.parse.urlsplit(url).hostname
    except (ValueError, TypeError):
        return False
    if not host:
        return False
    try:
        return bool(resolve_public_addresses(host))
    except Exception:
        return False


def _fetch_url_bytes(url: str, deadline: float, request_timeout=None) -> bytes:
    """共用抓取实现（fetch_source 与 _fetch_text 共用同一纪律）：
    白名单已由调用方校验；此处负责禁重定向，并把响应读取纪律
    （只接受 200、Content-Length 与流式累计双重 2MB 上限、整轮
    deadline）交给 http_fetch.read_response_bytes——与 discovery
    共用一份实现（审查整改，2026-12-08）。失败以异常抛出，由
    调用方决定重试 (fetch_source) 还是返回 None (_fetch_text)。
    request_timeout 为 None 时按 deadline 剩余时间自行计算。
    注意：此处 requests 按主机名重新解析并连接，与 source_host_is_public
    的预检是两次独立解析（TOCTOU 取舍见该函数注释，靠 TLS 证书兜底）。
    """
    if request_timeout is None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("source deadline exceeded")
        request_timeout = (min(SOURCE_TIMEOUT[0], remaining), min(SOURCE_TIMEOUT[1], remaining))
    with requests.get(url, timeout=request_timeout, headers={"User-Agent": USER_AGENT}, stream=True, allow_redirects=False) as resp:
        # Redirects are disabled above; accept only a successful full response.
        # raise_for_status() does not reject 3xx when redirects are disabled.
        return read_response_bytes(resp, max_bytes=MAX_SOURCE_BYTES,
                                   deadline=deadline,
                                   reject_oversize_length=True)


def fetch_source(url: str) -> list[str]:
    if not is_allowed_source_url(url):
        print('[源拒绝] 仅允许 HTTPS 白名单源（raw.githubusercontent.com 及批准的例外）')
        _record_source_failure(url, "SourceNotAllowed")
        return []
    if not source_host_is_public(url):
        print('[源拒绝] 源主机 DNS 校验失败（解析为空或含非公网地址）')
        _record_source_failure(url, "SourceDnsRejected")
        return []
    last_error = None
    # One deadline covers every attempt and the retry delay; retries never reset the budget.
    deadline = time.monotonic() + SOURCE_DEADLINE
    for attempt in range(1 + SOURCE_RETRIES):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            last_error = "TimeoutError"
            break
        try:
            request_timeout = (min(SOURCE_TIMEOUT[0], remaining), min(SOURCE_TIMEOUT[1], remaining))
            data = _fetch_url_bytes(url, deadline, request_timeout)
            if time.monotonic() >= deadline:
                raise TimeoutError("source deadline exceeded")
            return decode_subscription(data.decode("utf-8-sig", errors="replace"))
        except (requests.RequestException, ValueError, UnicodeError, TimeoutError) as e:
            last_error = type(e).__name__
            if attempt < SOURCE_RETRIES:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(1.0, remaining))
    _record_source_failure(url, str(last_error))
    print(f"[源失败] request failed or response limit exceeded ({last_error})")
    return []


SOURCE_FALLBACKS = ROOT / "config" / "source_fallbacks.json"
FALLBACK_HITS = 0


def _load_source_fallbacks() -> dict[str, list[str]]:
    """读取源备用地址表 {主地址: [备用地址, ...]}：主地址抓到空结果
    时按顺序试备用（多为 jsdelivr 镜像）。文件缺失/损坏时返回空表；
    键与备用地址都必须过同一道白名单校验，不合规的条目整条丢弃。"""
    try:
        data = json.loads(SOURCE_FALLBACKS.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    result: dict[str, list[str]] = {}
    for primary, fallbacks in data.items():
        if not is_allowed_source_url(primary) or not isinstance(fallbacks, list):
            continue
        cleaned = [u for u in fallbacks
                   if is_allowed_source_url(u) and u != primary]
        if cleaned:
            result[primary] = cleaned
    return result


def _fetch_source_with_fallbacks(url: str, fallbacks: dict[str, list[str]]) -> list[str]:
    """先抓主地址；空结果时按顺序试备用地址，命中即停。"""
    global FALLBACK_HITS
    nodes = _fetch_source_safely(url)
    if nodes:
        return nodes
    for fallback in fallbacks.get(url, []):
        nodes = _fetch_source_safely(fallback)
        if nodes:
            FALLBACK_HITS += 1
            print(f"[源备用] 主地址无产出，已切换备用地址: {fallback}")
            return nodes
    return []


def _fetch_source_safely(url: str) -> list[str]:
    """fetch_source 的兜底包装：它内部只捕获预期的异常类型，万一某个
    源触发漏网异常（解析/第三方库等），不能让主线程在 map 迭代处
    重新抛出、带崩整轮采集——异常源记一次失败、按空结果继续。"""
    try:
        return fetch_source(url)
    except Exception as exc:  # noqa: BLE001 - 兜底必须吞所有异常类型
        _record_source_failure(url, type(exc).__name__)
        print(f"[源失败] unexpected error ({type(exc).__name__})")
        return []


FREECLASHNODE_LISTING = "https://www.freeclashnode.com/free-node/"
# 列表页里的文章链接是相对路径（/free-node/日期-...htm），匹配路径后拼主机。
_FCN_POST_RE = re.compile(
    r"/free-node/\d{4}-\d{2}-\d{2}-free-node-subscribe-links\.htm")
_FCN_FILE_RE = re.compile(r"https://node\.freeclashnode\.com/uploads/[\w./-]+\.txt")


def _fetch_text(url: str) -> str | None:
    """按与 fetch_source 相同的安全纪律抓一个文本页（白名单主机、
    DNS 公网校验、不跟随重定向、2MB 上限、总时限），失败返回 None。
    实际抓取走共用的 _fetch_url_bytes。"""
    if not is_allowed_source_url(url):
        return None
    if not source_host_is_public(url):
        return None
    deadline = time.monotonic() + SOURCE_DEADLINE
    try:
        data = _fetch_url_bytes(url, deadline)
    except Exception as e:
        _record_source_failure(url, type(e).__name__)
        return None
    return data.decode("utf-8", "replace")


def extract_freeclashnode_file_urls(html: str) -> list[str]:
    """从 FreeClashNode 文章页提取 V2ray 文本订阅链接（只要 .txt，
    YAML/JSON 格式管线不解析），去重保序并过源白名单。"""
    urls = []
    for url in _FCN_FILE_RE.findall(html or ""):
        if url not in urls and is_allowed_source_url(url):
            urls.append(url)
    return urls


def freeclashnode_fallback_urls(day: datetime.date) -> list[str]:
    """按日期规律拼当天的节点文件地址（文章页抓不到时的兜底）：
    uploads/{年}/{月}/{序号}-{年月日}.txt，序号 0..4。"""
    return [
        f"https://node.freeclashnode.com/uploads/{day:%Y}/{day:%m}/{i}-{day:%Y%m%d}.txt"
        for i in range(5)
    ]


def resolve_freeclashnode_sources(now: datetime.datetime) -> list[str]:
    """解析 FreeClashNode 当天发布的节点文件链接（普通源）。

    该站每天发一篇文章、文件链接带日期，静态地址写不进配置：
    先抓列表页找最新文章、再从文章页提取 .txt 链接；任一步失败
    则按日期规律拼今天与昨天的地址兜底（不存在的文件抓取时自然
    无产出）。整体失败返回空列表，不影响主流程。
    """
    try:
        listing = _fetch_text(FREECLASHNODE_LISTING)
        posts = []
        if listing:
            for path in _FCN_POST_RE.findall(listing):
                url = "https://www.freeclashnode.com" + path
                if url not in posts:
                    posts.append(url)
        for post in posts[:2]:
            html = _fetch_text(post)
            urls = extract_freeclashnode_file_urls(html) if html else []
            if urls:
                return urls[:10]
        urls = []
        for delta in (0, 1):
            day = (now - datetime.timedelta(days=delta)).date()
            urls.extend(freeclashnode_fallback_urls(day))
        return urls
    except Exception:
        return []


def sfdr_fallback_urls(day: datetime.date) -> list[str]:
    """按日期规律拼当天的节点文件地址：uploads/{年}/{月}/{年月日}.txt。

    该站（TG-NAV/clashnode 每日汇总）文件按日发布、无列表页可抓，
    只能按规律拼。月份目录实测为不补零（2026/9/20260913.txt），
    个位月同时给出补零变体兜底；不存在的文件抓取时自然无产出。
    只要 .txt（URI 列表），不取同名 .yaml（同一批节点的 Clash 格式，
    并入只会重复去重）。"""
    urls = [f"https://sfdr.zaixianyouxi.dpdns.org/uploads/"
            f"{day:%Y}/{day.month}/{day:%Y%m%d}.txt"]
    padded = (f"https://sfdr.zaixianyouxi.dpdns.org/uploads/"
              f"{day:%Y}/{day:%m}/{day:%Y%m%d}.txt")
    if padded not in urls:
        urls.append(padded)
    return urls


def resolve_sfdr_sources(now: datetime.datetime) -> list[str]:
    """解析 sfdr 每日节点文件链接（普通源，2026-12-01 用户批准）。

    返回今天与昨天的候选地址（当天文件可能尚未发布，昨天的仍在）；
    纯日期拼接、不做网络探测，整体失败返回空列表，不影响主流程。"""
    try:
        urls = []
        for delta in (0, 1):
            day = (now - datetime.timedelta(days=delta)).date()
            for url in sfdr_fallback_urls(day):
                if url not in urls and is_allowed_source_url(url):
                    urls.append(url)
        return urls
    except Exception:
        return []


# 小汐搬运（Telegram @byxiaoxi，2026-11-22 用户批准，普通源）：节点
# 不在订阅文件里，而是嵌在它博客的每日帖子 HTML 中。解析路径：频道
# 公开页找最新帖子地址 → 抓帖子正文 → 剥标签后提取节点 URI。
BYXIAOXI_CHANNEL_URL = "https://t.me/s/byxiaoxi"
_BYXIAOXI_POST_RE = re.compile(
    r"https://blog\.banyunxiaoxi\.icu/\d{4}/\d{2}/\d{2}/[^\s\"'<>]+")
_PROXY_URI_RE = re.compile(
    r"(?:ss|vmess|vless|trojan|hysteria2|hy2|tuic|anytls|socks5)"
    r"://[^\s<>\"']+")


def extract_byxiaoxi_post_urls(channel_html: str) -> list[str]:
    """从频道页提取博客帖子地址（新到旧、去重，最多 2 篇）。"""
    posts: list[str] = []
    for url in _BYXIAOXI_POST_RE.findall(channel_html or ""):
        # 不能剥尾部斜杠：WordPress 固定链接少了它会 301，而抓取器
        # 按纪律不跟随重定向。频道页按时间正序排列，最新在末尾。
        url = url.rstrip(".,)")
        if url not in posts:
            posts.append(url)
    return posts[-2:][::-1]


def byxiaoxi_post_to_uris(post_html: str) -> list[str]:
    """博客帖子 HTML → 节点 URI：先剥标签、还原实体，再按协议提取。

    同一节点会在帖子里按客户端分区分重复列示，这里先去重；
    有效性与端点去重由后续统一管线负责。
    """
    text = html.unescape(re.sub(r"<[^>]+>", "\n", post_html or ""))
    uris: list[str] = []
    for uri in _PROXY_URI_RE.findall(text):
        uri = uri.rstrip(".,;)")
        if uri and uri not in uris:
            uris.append(uri)
            if len(uris) >= MAX_SOURCE_NODES:
                break
    return uris


def resolve_byxiaoxi_nodes(now: datetime.datetime) -> list[str]:
    """定位小汐搬运最新帖子并提取节点；任何一步失败返回已得部分。

    顶层异常兜底与 FreeClashNode 解析器对齐：解析器内部任何未预料
    的错误都不许冒泡进主流程、拖垮整轮采集。
    """
    try:
        return _resolve_byxiaoxi_nodes(now)
    except Exception:
        return []


def _resolve_byxiaoxi_nodes(now: datetime.datetime) -> list[str]:
    channel_html = _fetch_text(BYXIAOXI_CHANNEL_URL)
    if not channel_html:
        return []
    uris: list[str] = []
    for post_url in extract_byxiaoxi_post_urls(channel_html):
        if not is_allowed_source_url(post_url):
            continue
        post_html = _fetch_text(post_url)
        if post_html:
            for uri in byxiaoxi_post_to_uris(post_html):
                if uri not in uris:
                    uris.append(uri)
    return uris


def main():
    run_now = datetime.datetime.now(datetime.timezone.utc)
    history = load_node_history()
    prescreen_cache = prune_prescreen_cache(load_prescreen_cache(), run_now)
    # 1. 读取源列表
    sources = []
    if SOURCES.exists():
        for line in SOURCES.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                sources.append(line)
                if len(sources) >= MAX_SOURCES:
                    break

    print(f"共 {len(sources)} 个订阅源")

    # 1b. 源发现：从公开渠道找新订阅地址与散装节点；发现到的订阅地址
    # 仍须过源白名单才抓取，存活下来的发现源跨轮保存在质量报告里。
    discovered_state = load_discovered_sources()
    # 与正式源/保送源重复的发现源条目直接剔除：此前 Pawdroid 同时以
    # 正式源和发现源身份被重复抓取、占一份抓取额度（审查整改）。
    configured_urls = set(sources) | load_priority_sources()
    discovered_state = {
        url: entry for url, entry in discovered_state.items()
        if url not in configured_urls
    }
    discovery_stats: dict = {}
    discovered_uris: list[str] = []
    fetch_urls: list[str] = []
    allowed_urls: list[str] = []
    discovery_config = load_discovery_config()
    if discovery_config.get("enable"):
        try:
            from discovery import run_discovery  # python scripts/collector.py
        except ImportError:  # 作为包导入时
            from .discovery import run_discovery
        found = run_discovery(discovery_config)
        discovered_uris = found["uris"]
        allowed_urls = [
            url for url in found["urls"]
            if is_allowed_source_url(url) and url not in configured_urls
        ]
        stored_urls = sorted(
            discovered_state, key=lambda url: -discovered_state[url].get("ok", 0)
        )
        # 本轮新发现的源排在前面先抓：此前老源按 ok 排序长期霸占抓取
        # 额度，新源排不进来、又因未抓取无法证明自己（审查整改）。
        fresh_urls = [url for url in allowed_urls if url not in discovered_state]
        fetch_urls = list(
            dict.fromkeys(fresh_urls + stored_urls + allowed_urls)
        )[:DISCOVERED_MAX_FETCH]
        sources.extend(fetch_urls)
        discovery_stats = {
            "channels": found["channels"],
            "urls_found": len(found["urls"]),
            "urls_allowlisted": len(allowed_urls),
            "uris_found": len(discovered_uris),
            "sources_fetched": len(fetch_urls),
        }
        print(f"源发现: {discovery_stats}")

    # 1c. FreeClashNode 每日源（普通源，2026-11-22 用户批准）：链接
    # 带日期每日更换，先解析出当天的文件地址再并入源列表。
    fcn_urls = [url for url in resolve_freeclashnode_sources(run_now)
                if url not in configured_urls]
    if fcn_urls:
        sources.extend(fcn_urls)
        print(f"FreeClashNode 每日源: 解析到 {len(fcn_urls)} 个文件")

    # 1d. sfdr 每日源（普通源，2026-12-01 用户批准）：链接带日期
    # 每日更换，按日期规律拼今天与昨天的 .txt 文件地址并入源列表。
    sfdr_urls = [url for url in resolve_sfdr_sources(run_now)
                 if url not in configured_urls]
    if sfdr_urls:
        sources.extend(sfdr_urls)
        print(f"sfdr 每日源: 解析到 {len(sfdr_urls)} 个文件")

    # 2. 拉取所有节点（带重试）；优先源单独收集，不受总量截断影响。
    priority_urls = load_priority_sources()
    source_fallbacks = _load_source_fallbacks()
    raw_nodes: list[str] = []
    priority_raw_nodes: list[str] = []
    fetched_counts: dict[str, int] = {}
    for offset in range(0, len(sources), MAX_SOURCE_WORKERS):
        batch = sources[offset:offset + MAX_SOURCE_WORKERS]
        with ThreadPoolExecutor(max_workers=MAX_SOURCE_WORKERS) as source_executor:
            for source_url, nodes in zip(batch, source_executor.map(
                    lambda u: _fetch_source_with_fallbacks(u, source_fallbacks), batch)):
                fetched_counts[source_url] = len(nodes)
                if source_url in priority_urls:
                    priority_raw_nodes.extend(nodes)
                else:
                    raw_nodes.extend(nodes[:max(0, MAX_TOTAL_NODES - len(raw_nodes))])
    if discovered_uris:
        # 与静态源同一道总量闸门，避免发现通道把候选池撑过上限。
        raw_nodes.extend(discovered_uris[:max(0, MAX_TOTAL_NODES - len(raw_nodes))])
    # 小汐搬运（普通源）：解析器直接给 URI，合并进候选池。
    byx_uris = resolve_byxiaoxi_nodes(run_now)
    if byx_uris:
        raw_nodes.extend(byx_uris)
        print(f"小汐搬运: 提取到 {len(byx_uris)} 个节点")
    if discovery_config.get("enable"):
        discovered_state = update_discovered_sources(
            discovered_state,
            {url: fetched_counts.get(url, 0) for url in fetch_urls},
            set(allowed_urls),
            run_now,
        )

    # 3. 初步过滤 + 按端点、凭据和传输参数去重；优先候选不受上限约束。
    stats = {"ok": 0, "slow": 0, "timeout": 0, "invalid": 0, "private": 0, "unresolved": 0, "duplicate": 0, "udp_unverified": 0, "internal_error": 0}
    stats["freeclashnode_sources"] = len(fcn_urls)
    stats["sfdr_sources"] = len(sfdr_urls)
    stats["fallback_hits"] = FALLBACK_HITS
    stats["byxiaoxi_nodes"] = len(byx_uris)
    priority_candidates, other_candidates = collect_candidates(priority_raw_nodes, raw_nodes, stats)
    priority_keys = {history_key(line) for line in priority_candidates}

    unique_candidate_count = len(priority_candidates) + len(other_candidates)
    # 候选按源顺序排列时，测试上限会固定切掉排在后面的源（实测 11k 候选
    # 只测前 5k，后加的源永远轮不到）。按小时种子打散，让每小时一轮的
    # 覆盖范围轮换，长期每个源都有机会被测到。
    random.Random(int(time.time() // 3600)).shuffle(other_candidates)
    candidates = priority_candidates + limit_candidates(other_candidates, stats)
    print(
        f"去重后候选节点: {unique_candidate_count}（优先源保送 {len(priority_candidates)} 个）；"
        f"本轮最多检测 {len(candidates)} 个（超出上限跳过 {stats['skipped_limit']} 个）"
    )

    # 4. 并行测试 + 分类统计
    print(f"开始并行 TCP 多次采样（每节点 {TCP_SAMPLES} 次，至少成功 {MIN_SUCCESSFUL_SAMPLES} 次；UDP 协议单独标记未验证）...")

    alive: list[tuple] = []  # (line, median_latency, protocol, jitter)
    udp_candidates: list[str] = []
    if candidates:
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            futures = [executor.submit(test_node, line) for line in candidates]
            for future in as_completed(futures):
                try:
                    status, line, latency, protocol, jitter = future.result()
                except Exception as exc:
                    bucket = _classify_test_exception(exc)
                    stats[bucket] = stats.get(bucket, 0) + 1
                    continue
                stats[status] = stats.get(status, 0) + 1
                if status == "ok":
                    alive.append((line, latency, protocol, jitter))
                elif status == "udp_unverified":
                    udp_candidates.append(line)

    if not candidates:
        write_quality_report(len(raw_nodes), unique_candidate_count, stats, alive, "preserved_previous",
                             history=update_node_history(history, [], [], run_now),
                             prescreen_cache=prescreen_cache, discovered=discovered_state, discovery_stats=discovery_stats)
        print(f"质量报告已更新: {QUALITY_REPORT}")
        print("没有可用候选节点，保留旧订阅。")
        return

    print("-" * 46)
    print("测试结果统计:")
    print(f"  ✅ 合格节点       : {stats['ok']}")
    print(f"  🐢 延迟过高过滤   : {stats['slow']}  (>{MAX_LATENCY}s)")
    print(f"  ⏰ 超时/不可达    : {stats['timeout']}  (>{TIMEOUT}s 或连接失败)")
    print(f"  🔒 私有IP过滤     : {stats['private']}")
    print(f"  🌐 域名无解析     : {stats['unresolved']}")
    print(f"  ⚠️ 内部错误       : {stats['internal_error']}")
    print(f"  ↪ UDP待协议验证   : {stats['udp_unverified']}")
    print(f"  ❌ 解析失败       : {stats['invalid']}")
    print("-" * 46)

    if not alive and not udp_candidates:
        write_quality_report(len(raw_nodes), unique_candidate_count, stats, alive, "preserved_previous",
                             history=update_node_history(history, [], [], run_now),
                             prescreen_cache=prescreen_cache, discovered=discovered_state, discovery_stats=discovery_stats)
        print(f"质量报告已更新: {QUALITY_REPORT}")
        print("没有可进行协议级测速的节点，保留旧订阅。")
        return

    # 5. TCP 延迟只用于缩小候选范围；测速名单按档位配额选（见
    # select_speed_shortlist），订阅排序先档位、再实测 Mbps。
    alive.sort(key=lambda x: (x[1], x[3], PROTOCOL_WEIGHT.get(x[2], 9)))
    field_networks = load_field_verified_networks()
    tcp_shortlist, udp_shortlist, asia_floor_debug = select_speed_shortlist(alive, udp_candidates, history=history, now=run_now,
                                                          priority_keys=priority_keys,
                                                          field_networks=field_networks)
    veteran_picks = sum(1 for line in tcp_shortlist if is_veteran(history.get(history_key(line)), run_now))
    priority_picks = sum(1 for line in tcp_shortlist if history_key(line) in priority_keys)
    asia_uris = set()
    asia_region_by_uri = {}
    for line in tcp_shortlist:
        region = (history.get(history_key(line)) or {}).get("r")
        if not region:
            inferred = infer_region(line)
            region = inferred if inferred != "OTHER" else None
        if region in ASIA_REGIONS:
            asia_uris.add(line)
            asia_region_by_uri[line] = region
    asia_picks = len(asia_uris)
    stats["asia_shortlist"] = asia_picks
    stats["asia_floor"] = asia_floor_debug
    print(f"本轮历史条目 {len(history)} 个，测速名单含老兵节点 {veteran_picks} 个、优先源节点 {priority_picks} 个、亚洲地区节点 {asia_picks} 个")
    speed_shortlist = tcp_shortlist + udp_shortlist

    import shutil
    try:
        from speedtest import rank_by_speed  # python scripts/collector.py
    except ImportError:  # package-style execution
        from .speedtest import rank_by_speed
    binary = os.environ.get("SING_BOX_PATH") or shutil.which("sing-box")
    if not binary:
        write_quality_report(len(raw_nodes), unique_candidate_count, stats, alive, "preserved_previous",
                             history=update_node_history(history, [e[0] for e in alive], [], run_now),
                             prescreen_cache=prescreen_cache, discovered=discovered_state, discovery_stats=discovery_stats)
        raise RuntimeError("sing-box binary unavailable; refusing to publish a latency-only ranking")

    # 大陆可达性预筛（2026-12-08 用户拍板）：全部测速候选先由
    # Globalping 的大陆探针确认服务器端口从国内可达；不可达的
    # 整组跳过本轮测速——欧美 runner 测得再通，国内用户连不上
    # 也是白搭。初版只筛亚洲候选，当日用户要求所有实测走大陆
    # 通道后扩到全量；亚洲端点排在输入最前，端点额度优先给它
    # 们。asia_uris 随之收缩，漏斗与分阶段统计都按预筛后的口
    # 径走；预筛阶段快照存 prescreen_stage，写 asia_stages 时
    # 排在 speed_ok 之前。
    prescreen_stage = None
    if os.environ.get("CN_PRESCREEN", "1") != "0" and speed_shortlist:
        prescreen_input = sorted(asia_uris) + [
            u for u in speed_shortlist if u not in asia_uris]
        kept_all, prescreen_stats = cn_prescreen(
            prescreen_input, cache=prescreen_cache, now=run_now)
        dropped_uris = set(prescreen_input) - set(kept_all)
        kept_asia = [u for u in kept_all if u in asia_uris]
        prescreen_stats["asia_dropped_nodes"] = len(
            set(asia_uris) - set(kept_asia))
        stats["cn_prescreen"] = prescreen_stats
        if dropped_uris:
            tcp_shortlist = [u for u in tcp_shortlist if u not in dropped_uris]
            udp_shortlist = [u for u in udp_shortlist if u not in dropped_uris]
            speed_shortlist = tcp_shortlist + udp_shortlist
            asia_uris = set(kept_asia)
        prescreen_stage = asia_stage_breakdown(
            [(uri, {}) for uri in kept_asia], history)
        print(f"大陆可达性预筛：端点 {prescreen_stats['endpoints']} 个，"
              f"确认不可达 {prescreen_stats['unreachable_endpoints']} 个端点 / "
              f"{prescreen_stats['dropped_nodes']} 个节点跳过本轮"
              f"（未知 {prescreen_stats['unknown']} 个按保留处理）")

    print(f"开始真实代理隧道下载测速：TCP {len(tcp_shortlist)} 个，UDP {len(udp_shortlist)} 个")
    # limit 显式放行整份短名单：rank_by_speed 的默认上限 200 且带协
    # 议均衡重排，TCP 200 + UDP 40 的名单会被它砍掉尾部并打乱配额
    # （审查整改，2026-11-21）。
    successful_speed_nodes, speed_results = rank_by_speed(
        speed_shortlist, binary, limit=len(speed_shortlist),
        extended_deadline_uris=asia_uris,
        extended_deadline_seconds=ASIA_SPEED_DEADLINE_SECONDS,
    )
    stats["proxy_speed_candidates_considered"] = len(speed_results)
    stats["proxy_speed_unsupported"] = sum(
        1 for _, result in speed_results if result.get("status") == "unsupported"
    )
    stats["proxy_speed_tested"] = sum(
        1 for _, result in speed_results if result.get("status") != "unsupported"
    )
    stats["proxy_speed_ok"] = len(successful_speed_nodes)
    # 连不上复核重试（2026-12-08）：复测条数与挽回条数。挽回率
    # 连看几轮若接近零，说明 proxy_connect_failed 基本是真死，
    # 这道复核就只是白花预算——到时再议去留。
    stats["speed_retry"] = {
        "retried": sum(1 for _, result in speed_results if result.get("attempts") == 2),
        "recovered": sum(1 for _, result in speed_results if result.get("retry_recovered")),
    }
    stats["udp_speed_verified"] = sum(
        1 for uri, result in successful_speed_nodes
        if get_endpoint(uri)[0] in ("hysteria", "hysteria2", "hy2", "tuic")
    )
    stats["udp_unverified"] = max(0, stats.get("udp_unverified", 0) - stats["udp_speed_verified"])
    stats["proxy_speed_failed_or_unsupported"] = len(speed_results) - len(successful_speed_nodes)
    stats["asia_funnel"] = build_asia_funnel(speed_results, asia_uris,
                                             region_by_uri=asia_region_by_uri)

    # 出口 IP 质量检测：测速时经隧道实测到的出口 IP 在此批量分类
    # （数据中心/住宅/移动/已知代理出口＋出口国家）。原始出口 IP 只在
    # 本进程内使用，标注完立即从结果里抹掉，绝不写入公开报告。
    egress_classified = classify_egress_ips(
        result.get("egress_ip") for _, result in successful_speed_nodes
    )
    egress_regions: dict[str, str] = {}
    egress_types: dict[str, str] = {}
    egress_by_type: dict[str, int] = {}
    egress_checked = 0
    label_mismatch = 0
    for uri, result in successful_speed_nodes:
        egress_ip = result.pop("egress_ip", None)
        if not egress_ip:
            continue
        egress_checked += 1
        info = egress_classified.get(egress_ip)
        if not info:
            continue
        egress_by_type[info["type"]] = egress_by_type.get(info["type"], 0) + 1
        egress_types[get_dedup_key(uri)] = info["type"]
        if info["region"]:
            result["egress_region"] = info["region"]
            result["egress_type"] = info["type"]
            egress_regions[get_dedup_key(uri)] = info["region"]
            inferred = infer_region(uri)
            if inferred != "OTHER" and inferred != info["region"]:
                label_mismatch += 1
    egress_summary = {
        "checked": egress_checked,
        "classified": sum(egress_by_type.values()),
        "by_type": egress_by_type,
        "label_region_mismatch": label_mismatch,
    }
    # 漏斗第二段：测速通过者里出口实测真在亚洲的有几个（标签自称
    # 亚洲不算数——本轮量级上约三分之一标签与实测出口不符）。
    stats["asia_funnel"]["egress_measured_asia"] = sum(
        1 for _, result in successful_speed_nodes
        if result.get("egress_region") in ASIA_REGIONS)

    if not successful_speed_nodes:
        write_quality_report(len(raw_nodes), unique_candidate_count, stats, alive, "preserved_previous", speed_results,
                             history=update_node_history(history, [e[0] for e in alive], [], run_now),
                             prescreen_cache=prescreen_cache, discovered=discovered_state, discovery_stats=discovery_stats, egress_summary=egress_summary)
        print("没有节点通过实际代理下载测试，保留上一版订阅。")
        return

    # 本轮结果并入历史（订阅排序与报告的老兵判定都用更新后的历史）。
    history = update_node_history(history, [e[0] for e in alive],
                                  [uri for uri, _ in successful_speed_nodes], run_now)
    # 实测出口地区回写历史（r 字段）：测速名单的亚洲保底靠它识别
    # 「测出来是日/港/台/韩」的节点，不必每轮重新地理定位。
    for uri, result in successful_speed_nodes:
        region = result.get("egress_region")
        if region:
            entry = history.get(history_key(uri))
            if entry is not None:
                entry["r"] = region
    # 亚洲分阶段统计（asia_stages）：每道工序后记一份分地区计数，
    # 定位测速通过的亚洲节点到底死在哪一关（2026-12-07 用户批准）。
    stats["asia_stages"] = {}
    if prescreen_stage is not None:
        stats["asia_stages"]["after_cn_prescreen"] = prescreen_stage
    stats["asia_stages"]["speed_ok"] = asia_stage_breakdown(successful_speed_nodes, history)
    # 订阅排序：CF 前置优先，深圳实测认证网段靠前，再按档位、同档
    # 内老兵靠前、再按出口
    # 类型（住宅>移动>未测>机场>代理——深圳实测住宅出口最耐活，出口
    # 类型测速时已顺带测得）、最后实测 Mbps；然后按服务器去重。
    successful_speed_nodes.sort(key=lambda item: (0 if cdn_fronted(item[0]) else 1,
                                                  0 if is_field_verified(item[0], field_networks) else 1,
                                                  cn_tier(item[0]),
                                                  0 if is_veteran(history.get(history_key(item[0])), run_now) else 1,
                                                  -_history_streak(history.get(history_key(item[0]))),
                                                  egress_rank(item[1]),
                                                  -item[1]["download_mbps"]))
    ranked_nodes, dropped_dupes = dedupe_by_endpoint(successful_speed_nodes)
    stats["asia_stages"]["after_endpoint_dedupe"] = asia_stage_breakdown(ranked_nodes, history)
    if dropped_dupes:
        print(f"按服务器去重：丢弃同 host:端口 的重复节点 {dropped_dupes} 个，保留 {len(ranked_nodes)} 个独立节点")
    pre_dedupe_nodes = ranked_nodes
    ranked_nodes, dropped_concentrated = dedupe_for_subscription(ranked_nodes, priority_keys=priority_keys)
    stats["asia_stages"]["after_diversity_caps"] = asia_stage_breakdown(ranked_nodes, history)
    if dropped_concentrated:
        print(f"多样性闸门：丢弃同服务/同网段超额节点 {dropped_concentrated} 个，保留 {len(ranked_nodes)} 个分散节点")
    # 发布排除：只剩 WS 传输一条（沿革：2026-11-21 深圳实测白名单
    # 只放行五类协议；2026-12-07 用户拍板整表移除「去掉看看」，
    # 亚洲发布随即 3→13；但 2026-12-08 凌晨用户国内实测 30 个节
    # 点 14 个超时，新放进来的 WS 节点大面积阵亡（日本同机场 WS
    # 批次 7 个只活 2 个），用户拍板「只恢复 WS 排除」——协议不再
    # 设白名单，Trojan/VMess/VLESS 裸协议等都可发布，唯独 WS 传
    # 输不分协议排除。认证网段优先（field_verified）不受影响。
    before_ws = len(ranked_nodes)
    ranked_nodes = [(uri, result) for uri, result in ranked_nodes
                    if not is_ws_transport(uri)]
    stats["ws_filtered"] = before_ws - len(ranked_nodes)
    stats["asia_stages"]["after_ws_filter"] = asia_stage_breakdown(ranked_nodes, history)
    if stats["ws_filtered"]:
        print(f"WS 传输排除：滤除 {stats['ws_filtered']} 个，保留 {len(ranked_nodes)} 个")
    # 发布位扩容（PUBLISH_LIST_TARGET）：多样性闸门刷掉的节点已
    # 通过测速，只是同服务/同网段超额——名单不足目标时把这批节
    # 点按原排序补回候选池，随后的整形按合并名单全局计探索位，
    # 最终由发布位配额分配收口到目标长度。补回的节点排在闸门保
    # 留者之后，名单前段的多样性不变。
    backfill = []
    if len(ranked_nodes) < PUBLISH_LIST_TARGET:
        kept_uris = {uri for uri, _ in ranked_nodes}
        backfill = [item for item in pre_dedupe_nodes
                    if item[0] not in kept_uris and not is_ws_transport(item[0])]
        ranked_nodes = ranked_nodes + backfill
    stats["publish_backfill"] = {"pool": len(backfill), "appended": len(backfill)}
    stats["asia_stages"]["after_backfill"] = asia_stage_breakdown(ranked_nodes, history)
    if backfill:
        print(f"发布位补位：多样性闸门刷掉的节点补回 {len(backfill)} 个，候选池 {len(ranked_nodes)} 个（目标 {PUBLISH_LIST_TARGET}）")
    # 大陆实测整形：Vision 出口门槛 + HY2 封顶（见整形函数的实测依据）。
    ranked_nodes, shaping_stats = apply_field_evidence_shaping(ranked_nodes, field_networks)
    stats.update(shaping_stats)
    stats["asia_stages"]["after_shaping"] = asia_stage_breakdown(ranked_nodes, history)
    if any(shaping_stats.values()):
        print(f"大陆实测整形：未达标 Vision 超探索位滤除 {shaping_stats['vision_exploration_dropped']} 个、"
              f"HY2 超封顶滤除 {shaping_stats['hy2_capped']} 个、"
              f"未认证 SS 超探索位滤除 {shaping_stats['ss_exploration_dropped']} 个，保留 {len(ranked_nodes)} 个")
    # 稳定性门槛（2026-12-08 用户拍板，2026-12-11 修订）：最近
    # 3 轮至少 2 轮通过测速才发布——免费节点最大的死法是「昙花
    # 一现」，单轮通过就上架等于把出勤率赌在运气上。但新节点桶
    # 豁免（见 apply_stability_gate）：探索席连续为 0 证明门槛
    # 把新血掐死在门口，亚洲与老兵仍严格执行。门槛后若不足发
    # 布下限，本轮放宽为全量并记 relaxed：门槛不能把订阅冻死
    # 在旧版上，残缺名单另有发布下限兜底。
    gate_kept, gate_held, gate_exempted = apply_stability_gate(
        ranked_nodes, history, run_now)
    gate_relaxed = False
    if len(gate_kept) >= MIN_PUBLISH_NODES:
        ranked_nodes = gate_kept
    elif gate_held:
        gate_relaxed = True
    stats["stability_gate"] = {"held": gate_held, "relaxed": gate_relaxed,
                               "new_exempted": gate_exempted}
    stats["asia_stages"]["after_stability_gate"] = asia_stage_breakdown(ranked_nodes, history)
    if gate_held or gate_exempted:
        print(f"稳定性门槛：暂扣 {gate_held} 个、新节点豁免 {gate_exempted} 个"
              f"（{'本轮供给不足已放宽' if gate_relaxed else '保留 ' + str(len(ranked_nodes)) + ' 个'}）")
    pre_slot_nodes = list(ranked_nodes)
    # 发布位配额分配（2026-12-07 用户拍板，2026-12-08 调整）：
    # 30 个发布位按亚洲 15 / 老兵 10 / 新节点 5 分配；整形后的完整排序名单都是候选
    # （含补位补回的多样性超额节点），某类缺货时按总排序补满。
    ranked_nodes, slot_stats = allocate_publish_slots(ranked_nodes, history, run_now)
    stats["publish_slots"] = slot_stats
    stats["asia_stages"]["published"] = asia_stage_breakdown(ranked_nodes, history)
    print(f"发布位配额：亚洲 {slot_stats['asia']}/{PUBLISH_ASIA_SLOTS}"
          f"（可用 {slot_stats['asia_available']}）、"
          f"老兵 {slot_stats['veterans']}/{PUBLISH_VETERAN_SLOTS}"
          f"（可用 {slot_stats['veterans_available']}）、"
          f"新节点 {slot_stats['new']}/{PUBLISH_NEW_SLOTS}"
          f"（可用 {slot_stats['new_available']}），"
          f"补位 {slot_stats['backfill']}，共 {len(ranked_nodes)} 个")
    # ranked_nodes 已由 allocate_publish_slots 封顶到发布位目标
    # 数，此处全量即最终名单（旧 MAX_NODES=150 截断永不触发、
    # 纯属误导，审查整改 2026-12-08 删除）。
    selected = [uri for uri, _ in ranked_nodes]
    # 发布前复检（2026-12-08 用户拍板）：主预筛在测速前做，名单
    # 选完已隔十几分钟，临发布再让大陆探针扫一遍最终名单；刚死
    # 的剔掉，从配额分配前的候选池按原规则重新分配补位（只补
    # 一波——补进的节点本轮已过主预筛与测速，不再重复复检）。
    if os.environ.get("CN_PRESCREEN", "1") != "0" and selected:
        kept_final, final_stats = cn_prescreen(
            selected, cache=prescreen_cache, now=run_now)
        dropped_final = [u for u in selected if u not in set(kept_final)]
        if dropped_final:
            refill_pool = [item for item in pre_slot_nodes
                           if item[0] not in set(dropped_final)]
            ranked_nodes, _ = allocate_publish_slots(refill_pool, history, run_now)
            selected = [uri for uri, _ in ranked_nodes]
            stats["asia_stages"]["published"] = asia_stage_breakdown(ranked_nodes, history)
        final_stats["dropped_final"] = len(dropped_final)
        final_stats["refilled"] = len(selected) - len(kept_final)
        stats["final_prescreen"] = final_stats
        if dropped_final:
            print(f"发布前复检：最终名单 {final_stats['dropped_final']} 个节点大陆探针"
                  f"已不可达，剔除并补位 {final_stats['refilled']} 个")
    # 漏斗末段：最终发布名单里的亚洲数（口径与发布位配额一致：
    # 本轮实测出口 → 历史实测 → 备注推测）。
    stats["asia_funnel"]["published_asia"] = sum(
        1 for uri in selected
        if egress_regions.get(get_dedup_key(uri)) in ASIA_REGIONS
        or (history.get(history_key(uri)) or {}).get("r") in ASIA_REGIONS
        or infer_region(uri) in ASIA_REGIONS)
    stats["field_verified"] = sum(1 for uri in selected if is_field_verified(uri, field_networks))
    if _below_publish_floor(len(selected)):
        # 发布下限门槛：零产出之外还要防「只剩个位数」的退化轮次——
        # 往常每轮 24 个上下，骤降到个位数基本是上游大面积异常，
        # 拿残缺订阅覆盖健康版只会让所有用户一起掉线。
        stats["degraded_below_floor"] = len(selected)
        write_quality_report(len(raw_nodes), unique_candidate_count, stats, alive, "preserved_previous", speed_results,
                             history=history, prescreen_cache=prescreen_cache, discovered=discovered_state, discovery_stats=discovery_stats, egress_summary=egress_summary)
        print(f"本轮仅 {len(selected)} 个节点通过全部筛选，低于发布下限 {MIN_PUBLISH_NODES}，保留上一版订阅。")
        _print_source_failure_counts()
        return
    print("订阅排序（前置 / 档位 / Mbps）:")
    for rank, (uri, result) in enumerate(ranked_nodes[:10], 1):
        protocol, host, port = get_endpoint(uri)
        fronted_mark = "CF前置 " if cdn_fronted(uri) else ""
        print(f"  #{rank} {fronted_mark}{'ABC'[cn_tier(uri)]}档 {result['download_mbps']:.2f} Mbps  {protocol}://{host}:{port}")

    # 6. 只发布已完成代理隧道下载测试的节点；发布名统一为中文地区标记。
    labelled = label_subscription(selected, egress_regions=egress_regions, egress_types=egress_types)
    content = base64.b64encode("\n".join(labelled).encode("utf-8")).decode("ascii")
    atomic_write_text(OUTPUT, content + "\n")
    # 同一批节点同步生成 Clash YAML（FIClash 等 Mihomo 客户端用）；
    # 转不出任何节点时不覆盖旧文件，与订阅保留逻辑一致。
    clash_config = build_clash_config(labelled)
    stats["clash_proxies"] = len(clash_config["proxies"]) if clash_config else 0
    clash_text = dump_clash_config(labelled)
    if clash_text:
        atomic_write_text(CLASH_OUTPUT, clash_text)
        print(f"  → {CLASH_OUTPUT} (Clash YAML, {stats['clash_proxies']} 个节点)")
    write_quality_report(len(raw_nodes), unique_candidate_count, stats, alive, "updated", speed_results, selected=selected, history=history, prescreen_cache=prescreen_cache, discovered=discovered_state, discovery_stats=discovery_stats, egress_summary=egress_summary)
    print(f"质量报告已更新: {QUALITY_REPORT}")

    _print_source_failure_counts()
    print(f"\n已生成真实测速节点: {len(selected)} 个")
    print(f"  → {OUTPUT}")
    print("订阅仅包含已通过实际代理下载测试的节点，CF 前置优先、再按档位和 Mbps 排序；不会提交节点 URI。")
    print(f"  → {QUALITY_REPORT} (仅含哈希节点 ID 与聚合测速数据)")


if __name__ == "__main__":
    main()
