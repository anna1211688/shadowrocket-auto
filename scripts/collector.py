"""collector: 节点采集主流程。

模块划分（2026-11-25 重构，行为不变）：
  - scripts/uri_parse.py：URI 解析原语（decode_base64 / get_protocol /
    get_endpoint / get_dedup_key / first_query_value），本模块 re-export
    全部名字，保持既有导入与测试 patch 边界不变。
  - scripts/clash.py：Clash <-> URI 互转与 Clash 配置生成
    （clash_proxy_to_uri / uri_to_clash_proxy / build_clash_config /
    dump_clash_config / CLASH_* 常量），同样由本模块 re-export。
  本文件保留：配置常量、订阅解码、DNS 解析与地区推断 / GeoIP、
  节点历史与候选筛选、质量报告、TCP 测活、源白名单与源抓取、
  特殊源解析（FreeClashNode / 小汐搬运）与 main 主流程。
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
    sys.modules["collector"] = sys.modules[__name__]

try:
    from .uri_parse import (
        _get_dedup_key_cached,
        _get_dedup_key_impl,
        _get_endpoint_cached,
        _get_endpoint_impl,
        decode_base64,
        get_dedup_key,
        get_endpoint,
        get_protocol,
    )
    from .clash import (
        CLASH_FRONT_FILTER,
        CLASH_REGION_FILTERS,
        CLASH_RULE_PROVIDERS,
        CLASH_RULES,
        CLASH_SERVICE_GROUPS,
        _CLASH_REGIONS,
        _clash_query,
        build_clash_config,
        clash_proxy_to_uri,
        clash_yaml_to_uris,
        dump_clash_config,
        extract_display_name,
        uri_to_clash_proxy,
    )
except ImportError:
    from uri_parse import (
        _get_dedup_key_cached,
        _get_dedup_key_impl,
        _get_endpoint_cached,
        _get_endpoint_impl,
        decode_base64,
        get_dedup_key,
        get_endpoint,
        get_protocol,
    )
    from clash import (
        CLASH_FRONT_FILTER,
        CLASH_REGION_FILTERS,
        CLASH_RULE_PROVIDERS,
        CLASH_RULES,
        CLASH_SERVICE_GROUPS,
        _CLASH_REGIONS,
        _clash_query,
        build_clash_config,
        clash_proxy_to_uri,
        clash_yaml_to_uris,
        dump_clash_config,
        extract_display_name,
        uri_to_clash_proxy,
    )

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
MAX_NODES = 180               # 最终保留节点数（2026-12-06 扩大）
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
MAX_SOURCES = 60
MAX_SOURCE_WORKERS = 10
MAX_TEST_CANDIDATES = 5_000
USER_AGENT = "shadowrocket-auto/1.0"

# NOTE: This is a partial restore for critical constants. Full file restoration required.
# Please run local restore or contact for full push.
