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
