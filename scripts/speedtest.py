"""Bounded, real proxy-tunnel download tests using a pinned sing-box binary.

Only explicitly supported share-link forms are tested. Unsupported formats are
reported as skipped; they are never treated as successful or assigned fake Mbps.
"""
import ipaddress
import json
import os
import secrets
import socket
import statistics
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path

try:
    from . import collector, uri_parse
except ImportError:  # direct execution from scripts/collector.py
    import collector
    import uri_parse

SPEED_TEST_LIMIT = 200
# 并行测速路数：每个节点各自起一个 sing-box 进程，互不干扰；并行让
# 一轮在同样的 10 分钟预算内测约 200 个节点（串行时只能测约 80 个）。
# 代价是同一出口带宽被分摊，Mbps 数值比串行略低——排名只作粗排，
# 通过/不通过的判定不受影响。
SPEED_TEST_WORKERS = 4
SPEED_TEST_TOTAL_SECONDS = 600
SPEED_TEST_BYTES = 262144
SPEED_TEST_SAMPLES = 3  # 3 个样本取中位数才有统计意义（2 个时中位数即平均，抗噪声差）
SPEED_TEST_TIMEOUT = 12
# 单个节点的绝对截止（秒）：所有地址尝试、采样与出口探测共享这一份
# 预算，杜绝滴流节点把整轮测速拖死（审查整改，2026-11-21）。
NODE_TEST_DEADLINE_SECONDS = 45
DOWNLOAD_URL = f"https://speed.cloudflare.com/__down?bytes={SPEED_TEST_BYTES}"
# 亚洲通道的下载目标（2026-12-08 用户拍板）：大陆托管文件
# （npmmirror 是阿里 CDN 上的 Node 官方镜像，版本钉死不会下线；
# 测速代码每样本只读 SPEED_TEST_BYTES 就收尾，文件大小无所谓）。
# 亚洲节点出口回大陆是强项、到 Cloudflare 反而可能绕路或被限，
# 换成大陆目标测的才是用户实际使用方向（节点出口→大陆）。
CN_DOWNLOAD_URL = "https://npmmirror.com/mirrors/node/v20.18.0/node-v20.18.0-linux-x64.tar.xz"


class UnsupportedNode(ValueError):
    pass


def _query(parsed):
    return urllib.parse.parse_qs(parsed.query, keep_blank_values=True)


def _first(query, *keys, default=""):
    # 与 collector._clash_query 共用 uri_parse.first_query_value 一份实现。
    return uri_parse.first_query_value(query, *keys, default=default)


def _tls(query, host, security=""):
    if security not in ("tls", "reality"):
        return None
    result = {
        "enabled": True,
        "server_name": _first(query, "sni", "peer", default=host),
    }
    # 整改：忽略节点自带的 allowInsecure/insecure 标记。节点是不可信
    # 输入，让它自行关闭证书校验会使到节点的 TLS 可被中间人冒充；
    # 一律保持证书校验，不再向 sing-box 输出 insecure=True。
    fingerprint = _first(query, "fp")
    if fingerprint:
        result["utls"] = {"enabled": True, "fingerprint": fingerprint}
    if security == "reality":
        public_key = _first(query, "pbk", "publicKey")
        if not public_key:
            raise UnsupportedNode("Reality public key missing")
        reality = {"enabled": True, "public_key": public_key}
        short_id = _first(query, "sid", "shortId")
        if short_id:
            reality["short_id"] = short_id
        result["reality"] = reality
    alpn = _first(query, "alpn")
    if alpn:
        result["alpn"] = [part for part in alpn.split(",") if part]
    return result


def _transport(query):
    kind = _first(query, "type", "network", default="tcp").lower()
    if kind in ("", "tcp", "raw"):
        return None
    if kind == "ws":
        transport = {"type": "ws"}
        path = _first(query, "path")
        host = _first(query, "host")
        if path:
            transport["path"] = path
        if host:
            transport["headers"] = {"Host": host}
        return transport
    if kind in ("grpc", "gun"):
        return {"type": "grpc", "service_name": _first(query, "serviceName", "service_name")}
    if kind in ("httpupgrade", "http-upgrade"):
        transport = {"type": "httpupgrade"}
        path = _first(query, "path")
        host = _first(query, "host")
        if path:
            transport["path"] = path
        if host:
            transport["host"] = host
        return transport
    if kind in ("h2", "http"):
        transport = {"type": "http"}
        path = _first(query, "path")
        host = _first(query, "host")
        if path:
            transport["path"] = path
        if host:
            transport["host"] = [host]
        return transport
    # 已知但暂不支持的传输可以带名字（便于诊断）；不在已知集合里的
    # 一律固定文案——kind 来自节点链接的查询参数，是不受信文本，
    # 原样带出会进公开质量报告与 CI 日志（审查整改，2026-11-21）。
    if kind in ("xhttp", "splithttp", "h2", "quic", "httpupgrade"):
        raise UnsupportedNode(f"transport {kind} not yet supported")
    raise UnsupportedNode("unsupported transport")


def build_outbound(uri):
    protocol, host, port = collector.get_endpoint(uri)
    if not protocol:
        raise UnsupportedNode("invalid share URI")
    parsed = urllib.parse.urlsplit(uri)
    query = _query(parsed)
    outbound = {"tag": "proxy", "server": host, "server_port": port}

    if protocol == "vless":
        if not parsed.username:
            raise UnsupportedNode("VLESS UUID missing")
        outbound.update({"type": "vless", "uuid": urllib.parse.unquote(parsed.username)})
        flow = _first(query, "flow")
        if flow:
            outbound["flow"] = flow
        security = _first(query, "security", default="none").lower()
        tls = _tls(query, host, security)
        if tls:
            outbound["tls"] = tls
        transport = _transport(query)
        if transport:
            outbound["transport"] = transport
        return outbound

    if protocol == "trojan":
        password = urllib.parse.unquote(parsed.password or parsed.username or "")
        if not password:
            raise UnsupportedNode("Trojan password missing")
        outbound.update({"type": "trojan", "password": password})
        security = _first(query, "security", default="tls").lower()
        tls = _tls(query, host, security)
        if tls:
            outbound["tls"] = tls
        transport = _transport(query)
        if transport:
            outbound["transport"] = transport
        return outbound

    if protocol == "ss":
        if _first(query, "plugin"):
            raise UnsupportedNode("Shadowsocks plugins are not yet supported")
        userinfo = parsed.username or ""
        if parsed.password is not None:
            decoded = urllib.parse.unquote(userinfo) + ":" + urllib.parse.unquote(parsed.password)
        else:
            # 收敛到 uri_parse.decode_base64（审查整改，2026-12-08）：
            # 它失败返回空串，`or` 后落到原有的 raw userinfo 兜底，
            # 语义与旧 try/except 一致；差别是它严格校验字母表，
            # 混杂非法字符的畸形 userinfo 不再被宽容解码蒙混。
            decoded = collector.decode_base64(userinfo) or urllib.parse.unquote(userinfo)
        if ":" not in decoded:
            raise UnsupportedNode("Shadowsocks method/password missing")
        method, password = decoded.split(":", 1)
        if not method or not password:
            raise UnsupportedNode("Shadowsocks method/password missing")
        outbound.update({"type": "shadowsocks", "method": method, "password": password})
        return outbound

    if protocol == "vmess":
        raw = collector.decode_base64(uri[8:].split("#", 1)[0].split("?", 1)[0])
        try:
            data = json.loads(raw)
        except (ValueError, TypeError):
            raise UnsupportedNode("invalid VMess JSON")
        if not isinstance(data, dict) or not data.get("id"):
            raise UnsupportedNode("VMess UUID missing")
        try:
            alter_id = int(data.get("aid", 0) or 0)
        except (TypeError, ValueError):
            raise UnsupportedNode("VMess alter_id is not a number")
        outbound.update({
            "type": "vmess",
            "uuid": str(data["id"]),
            "alter_id": alter_id,
            "security": str(data.get("scy") or "auto"),
        })
        network = str(data.get("net") or "tcp").lower()
        vmess_query = {"type": [network]}
        if data.get("path"):
            vmess_query["path"] = [str(data["path"])]
        if data.get("host"):
            vmess_query["host"] = [str(data["host"])]
        transport = _transport(vmess_query)
        if transport:
            outbound["transport"] = transport
        security = str(data.get("tls") or "").lower()
        tls_query = {"sni": [str(data.get("sni") or data.get("host") or host)]}
        if data.get("fp"):
            tls_query["fp"] = [str(data["fp"])]
        tls = _tls(tls_query, host, "tls" if security in ("tls", "reality") else "")
        if tls:
            outbound["tls"] = tls
        return outbound

    if protocol in ("hysteria2", "hy2"):
        password = urllib.parse.unquote(parsed.password or parsed.username or "")
        if not password:
            raise UnsupportedNode("Hysteria2 password missing")
        outbound.update({"type": "hysteria2", "password": password})
        tls = _tls(query, host, _first(query, "security", default="tls").lower())
        if not tls:
            tls = {"enabled": True, "server_name": _first(query, "sni", default=host)}
        outbound["tls"] = tls
        obfs = _first(query, "obfs")
        if obfs:
            outbound["obfs"] = {"type": obfs, "password": _first(query, "obfs-password", "obfs_password")}
        return outbound

    if protocol == "tuic":
        uuid = urllib.parse.unquote(parsed.username or "")
        password = urllib.parse.unquote(parsed.password or "")
        if not uuid or not password:
            raise UnsupportedNode("TUIC UUID/password missing")
        outbound.update({
            "type": "tuic",
            "uuid": uuid,
            "password": password,
            "congestion_control": _first(query, "congestion_control", default="bbr"),
            "udp_relay_mode": _first(query, "udp_relay_mode", default="native"),
        })
        tls = _tls(query, host, _first(query, "security", default="tls").lower())
        outbound["tls"] = tls or {"enabled": True, "server_name": _first(query, "sni", default=host)}
        return outbound

    if protocol == "hysteria":
        # Hysteria v1：sing-box 的 type=hysteria；auth 在查询参数里。
        outbound.update({"type": "hysteria"})
        auth = _first(query, "auth")
        if auth:
            outbound["auth_str"] = auth
        for field, key in (("upmbps", "up_mbps"), ("downmbps", "down_mbps")):
            raw_value = _first(query, field)
            if raw_value:
                try:
                    outbound[key] = int(float(raw_value))
                except ValueError:
                    pass
        obfs = _first(query, "obfsParam", "obfsparam")
        if obfs:
            outbound["obfs"] = obfs
        tls = {"enabled": True, "server_name": _first(query, "peer", "sni", default=host)}
        # 同 _tls：忽略节点自带的 insecure 标记，保持证书校验。
        outbound["tls"] = tls
        return outbound

    if protocol == "anytls":
        auth_secret = urllib.parse.unquote(parsed.username or "")
        if not auth_secret:
            raise UnsupportedNode("AnyTLS password missing")
        outbound.update({"type": "anytls", "password": auth_secret})
        outbound["tls"] = _tls(query, host, "tls") or {
            "enabled": True,
            "server_name": _first(query, "sni", default=host),
        }
        return outbound

    if protocol in ("http", "https"):
        outbound.update({"type": "http"})
        auth_user = urllib.parse.unquote(parsed.username or "")
        if auth_user:
            outbound.update({
                "username": auth_user,
                "password": urllib.parse.unquote(parsed.password or ""),
            })
        if protocol == "https":
            outbound["tls"] = {"enabled": True, "server_name": host}
        return outbound

    if protocol == "socks5":
        outbound.update({"type": "socks", "version": "5"})
        auth_user = urllib.parse.unquote(parsed.username or "")
        auth_secret = urllib.parse.unquote(parsed.password) if parsed.password else None
        if auth_secret is None and auth_user:
            # 米贝等分享把 user:pass 整体 base64 后放进 userinfo；
            # 解不出冒号分隔的凭据时按原样当用户名用。解码收敛到
            # uri_parse.decode_base64（失败返回空串，与旧 except
            # 分支的 decoded="" 语义一致，审查整改 2026-12-08）。
            decoded = collector.decode_base64(auth_user)
            if ":" in decoded:
                auth_user, _, auth_secret = decoded.partition(":")
        if auth_user:
            outbound.update({"username": auth_user, "password": auth_secret or ""})
        return outbound

    raise UnsupportedNode(f"{protocol} is not yet supported by the speed tester")


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait_local(port, process):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def _singbox_error_kind(output):
    """Return a coarse, non-sensitive diagnostic label; never publish raw sing-box output."""
    message = (output or "").lower()
    labels = (
        ("unknown_field", ("unknown field", "unknown key", "extra field")),
        ("unsupported_option", ("unsupported", "not supported")),
        ("tls_error", ("tls", "certificate", "x509")),
        ("reality_error", ("reality", "public key", "short id")),
        ("authentication_error", ("authentication", "unauthorized", "invalid user", "invalid password")),
        ("config_error", ("invalid", "parse", "decode", "configuration")),
        ("network_error", ("connection refused", "timeout", "network is unreachable", "no route")),
    )
    for label, needles in labels:
        if any(needle in message for needle in needles):
            return label
    return "no_detail"


def _exception_diagnostic(exc):
    """Expose safe error categories and numeric codes, never raw URLs or credentials."""
    import urllib.error

    reason = getattr(exc, "reason", None)
    nested = reason if isinstance(reason, BaseException) else exc
    errno = getattr(nested, "errno", None) or getattr(exc, "errno", None)
    detail = {"error_type": type(exc).__name__}
    if isinstance(exc, urllib.error.HTTPError):
        detail["http_status"] = int(exc.code)
        detail["reason"] = "http_error"
    elif isinstance(errno, int):
        detail["errno"] = errno
        detail["reason"] = {
            104: "connection_reset",
            111: "connection_refused",
            110: "connection_timeout",
            101: "network_unreachable",
            113: "no_route_to_host",
            99: "address_not_available",
        }.get(errno, "socket_error")
    elif isinstance(exc, (TimeoutError, socket.timeout)):
        detail["reason"] = "timeout"
    elif isinstance(exc, urllib.error.URLError):
        detail["reason"] = "proxy_or_tls_connection_error"
    else:
        detail["reason"] = type(exc).__name__.lower()
    return detail


EGRESS_TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"


def _probe_egress_ip(opener) -> str | None:
    """经隧道读 Cloudflare trace 得到节点真实出口 IP；失败返回 None。

    只在测速成功后顺带做（sing-box 还开着），失败不影响测速结果。
    出口 IP 只用于内存中的质量分类与地区校验，不写进任何报告。
    """
    try:
        request = urllib.request.Request(
            EGRESS_TRACE_URL,
            headers={"User-Agent": "shadowrocket-auto-speedtest/1.0"},
        )
        with opener.open(request, timeout=4) as response:
            text = response.read(4096).decode("utf-8", "replace")
    except Exception:
        return None
    for line in text.splitlines():
        if line.startswith("ip="):
            candidate = line[3:].strip()
            try:
                return str(ipaddress.ip_address(candidate))
            except ValueError:
                return None
    return None


def measure_node(uri, binary, deadline_seconds=NODE_TEST_DEADLINE_SECONDS,
                 download_url=DOWNLOAD_URL):
    """测一个节点：DNS 校验过的地址逐个尝试，直到连通或用完。

    每个节点有绝对截止（默认 NODE_TEST_DEADLINE_SECONDS）：单次
    socket 超时只是空闲超时，慢慢滴数据的节点曾能把整轮测速拖到
    被工作流强杀；现在每阶段都用剩余时间收紧，过期即放弃。首个
    地址连不上时换下一个已校验地址（首地址 IPv6 不通、次地址可用
    的情况不再误杀）。deadline_seconds 由调用方按通道放宽——亚洲
    独立测速通道（2026-12-07）从欧美 runner 测亚洲出口，建隧道
    本就更慢，单独给 75 秒。
    """
    started = time.monotonic()
    deadline = started + deadline_seconds
    try:
        outbound = build_outbound(uri)
    except UnsupportedNode as exc:
        return {"status": "unsupported", "stage": "build_outbound", "reason": str(exc)}

    try:
        _, original_host, _ = collector.get_endpoint(uri)
        addresses = collector.resolve_public_addresses(original_host)
    except Exception as exc:
        return {"status": "download_failed", "stage": "dns_validation",
                **_exception_diagnostic(exc)}
    if not addresses:
        return {"status": "dns_rejected", "stage": "dns_validation",
                "reason": "no_validated_public_address"}
    candidate_ips: list[str] = []
    for entry in addresses:
        ip = entry[4][0]
        if ip not in candidate_ips:
            candidate_ips.append(ip)
    last_result: dict = {}
    for ip in candidate_ips[:3]:
        if time.monotonic() >= deadline:
            return {"status": "download_failed", "stage": "node_deadline",
                    "reason": "node_deadline_exceeded"}
        attempt_outbound = dict(outbound)
        attempt_outbound["server"] = ip
        result = _attempt_download(uri, attempt_outbound, binary, started, deadline,
                                   download_url=download_url)
        if result.get("status") == "ok":
            return result
        last_result = result
        # 只有连接层失败才值得换地址重试；协议/内容层失败换地址也没用。
        if result.get("status") not in ("handshake_failed", "proxy_connect_failed"):
            return result
    return last_result


def _attempt_download(uri, outbound, binary, started, deadline, download_url=DOWNLOAD_URL):
    process = None
    stage = "config_check"
    try:
        port = _free_port()
        # 回环入站设随机凭据：防止本机其他进程（或抢占了端口的另一个
        # sing-box）冒充本节点出网，也避免测速结果张冠李戴。
        local_user = "sb" + secrets.token_hex(4)
        local_pass = secrets.token_hex(8)
        config = {
            "log": {"disabled": False, "level": "warn", "timestamp": False},
            "inbounds": [{
                "type": "mixed",
                "tag": "local-in",
                "listen": "127.0.0.1",
                "listen_port": port,
                "users": [{"username": local_user, "password": local_pass}],
            }],
            "outbounds": [outbound],
            "route": {"final": "proxy"},
        }
        with tempfile.TemporaryDirectory(prefix="node-speed-") as directory:
            config_path = Path(directory) / "config.json"
            stderr_path = Path(directory) / "sing-box.stderr"
            config_path.write_text(json.dumps(config), encoding="utf-8")
            os.chmod(config_path, 0o600)

            check = subprocess.run(
                [binary, "check", "-c", str(config_path)],
                capture_output=True, text=True, timeout=4,
            )
            if check.returncode != 0:
                return {
                    "status": "invalid_config",
                    "stage": stage,
                    "reason": _singbox_error_kind(check.stderr or check.stdout),
                }

            stage = "singbox_start"
            with stderr_path.open("w+", encoding="utf-8") as stderr_file:
                process = subprocess.Popen(
                    [binary, "run", "-c", str(config_path)],
                    stdout=subprocess.DEVNULL, stderr=stderr_file,
                )
                if not _wait_local(port, process) or process.poll() is not None:
                    stderr_file.flush()
                    stderr_file.seek(0)
                    diagnostic = _singbox_error_kind(stderr_file.read())
                    return {
                        "status": "handshake_failed",
                        "stage": stage,
                        "reason": diagnostic,
                    }

                proxy_url = (
                    f"http://{urllib.parse.quote(local_user, safe='')}:"
                    f"{urllib.parse.quote(local_pass, safe='')}@127.0.0.1:{port}"
                )
                proxy = urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
                opener = urllib.request.build_opener(proxy)
                rates = []
                for sample_index in range(SPEED_TEST_SAMPLES):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return {"status": "download_failed", "stage": "node_deadline",
                                "reason": "node_deadline_exceeded"}
                    request = urllib.request.Request(
                        download_url,
                        headers={"User-Agent": "shadowrocket-auto-speedtest/1.0", "Cache-Control": "no-cache"},
                    )
                    sample_start = time.monotonic()
                    stage = "proxy_tunnel_connect"
                    try:
                        response = opener.open(request, timeout=min(SPEED_TEST_TIMEOUT, remaining))
                    except Exception as exc:
                        diagnostic = _exception_diagnostic(exc)
                        stderr_file.flush()
                        stderr_file.seek(0)
                        diagnostic["singbox_error"] = _singbox_error_kind(stderr_file.read())
                        return {
                            "status": "proxy_connect_failed",
                            "stage": stage,
                            "sample": sample_index + 1,
                            **diagnostic,
                        }
                    with response:
                        stage = "http_response"
                        if response.status != 200:
                            return {
                                "status": "http_status_failed",
                                "stage": stage,
                                "sample": sample_index + 1,
                                "http_status": int(response.status),
                            }
                        stage = "proxy_download_read"
                        payload = bytearray()
                        try:
                            # 只取前 SPEED_TEST_BYTES 字节计速：目标文件
                            # 可能比这大得多（npmmirror 是整包 tarball），
                            # 读满即停。旧代码读到 SPEED_TEST_BYTES+1
                            # 字节再以「长度不等」判失败，导致 05:00 轮
                            # 亚洲 31 个已连通节点全被记成
                            # incomplete_download——Cloudflare 端点恰好
                            # 只返回 262144 字节才一直没暴露。
                            while len(payload) < SPEED_TEST_BYTES:
                                if time.monotonic() >= deadline:
                                    return {"status": "download_failed", "stage": "node_deadline",
                                            "reason": "node_deadline_exceeded"}
                                chunk = response.read(min(65536, SPEED_TEST_BYTES - len(payload)))
                                if not chunk:
                                    break
                                payload.extend(chunk)
                        except Exception as exc:
                            diagnostic = _exception_diagnostic(exc)
                            stderr_file.flush()
                            stderr_file.seek(0)
                            diagnostic["singbox_error"] = _singbox_error_kind(stderr_file.read())
                            return {
                                "status": "download_read_failed",
                                "stage": stage,
                                "sample": sample_index + 1,
                                **diagnostic,
                            }
                    elapsed = time.monotonic() - sample_start
                    if len(payload) < SPEED_TEST_BYTES or elapsed <= 0:
                        return {
                            "status": "incomplete_download",
                            "stage": "download_validation",
                            "sample": sample_index + 1,
                            "reason": "payload_size_mismatch",
                        }
                    rates.append((len(payload) * 8) / elapsed / 1_000_000)
                rates.sort()
                median = statistics.median(rates)
                egress_ip = _probe_egress_ip(opener)
                return {
                    "status": "ok",
                    "stage": "complete",
                    "download_mbps": round(median, 2),
                    "samples_mbps": [round(rate, 2) for rate in rates],
                    "elapsed_seconds": round(time.monotonic() - started, 2),
                    **({"egress_ip": egress_ip} if egress_ip else {}),
                }
    except Exception as exc:
        return {
            "status": "download_failed",
            "stage": stage,
            **_exception_diagnostic(exc),
        }
    finally:
        if process is not None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)


def _balanced_speed_shortlist(nodes, limit):
    """Round-robin protocols so one popular protocol cannot consume every test slot."""
    buckets = {}
    unsupported = []
    for uri in nodes:
        try:
            build_outbound(uri)
        except (UnsupportedNode, ValueError, TypeError) as exc:
            # One malformed share link must never abort the whole round:
            # build_outbound historically leaked plain ValueError/TypeError
            # for bad fields (e.g. a non-numeric VMess alter_id).
            unsupported.append((uri, {
                "status": "unsupported",
                "stage": "preflight",
                "reason": str(exc) if isinstance(exc, UnsupportedNode) else "malformed share link",
            }))
            continue
        protocol = collector.get_endpoint(uri)[0] or "unknown"
        buckets.setdefault(protocol, []).append(uri)

    selected = []
    protocols = sorted(buckets)
    while len(selected) < limit and protocols:
        remaining = []
        for protocol in protocols:
            if buckets[protocol] and len(selected) < limit:
                selected.append(buckets[protocol].pop(0))
            if buckets[protocol]:
                remaining.append(protocol)
        protocols = remaining
    return selected, unsupported


def _report_result(result):
    if result.get("status") == "ok":
        print(f"[实测测速] {result['download_mbps']:.2f} Mbps")
    else:
        print(
            f"[测速失败] status={result.get('status')} "
            f"stage={result.get('stage', 'unknown')} "
            f"reason={result.get('reason', 'n/a')} "
            f"error_type={result.get('error_type', 'n/a')} "
            f"http_status={result.get('http_status', 'n/a')} "
            f"errno={result.get('errno', 'n/a')}"
        )


def rank_by_speed(nodes, binary, limit=SPEED_TEST_LIMIT, workers=SPEED_TEST_WORKERS,
                  extended_deadline_uris=frozenset(),
                  extended_deadline_seconds=NODE_TEST_DEADLINE_SECONDS):
    """Speed-test a bounded, protocol-balanced shortlist; return URI/result pairs.

    Nodes are measured in parallel (each spawns its own sing-box process);
    nodes not started before the round deadline are reported skipped_budget.

    extended_deadline_uris 里的节点（亚洲独立测速通道）用
    extended_deadline_seconds 作为单节点截止，并在协议均衡后被
    稳定地提到队首先测——整轮预算耗尽时先饿到的是普通通道尾部，
    不是保留通道。亚洲通道的下载目标同时换成大陆托管文件
    （CN_DOWNLOAD_URL，2026-12-08 用户拍板）：测的是节点出口→
    大陆方向，与用户的实际使用方向一致；其余节点仍从
    Cloudflare 下载。两组 Mbps 口径不同只影响粗排，发布分桶
    （亚洲独立席位）不跨组比速度。
    """
    shortlist, results = _balanced_speed_shortlist(nodes, limit)
    results = list(results)
    if extended_deadline_uris:
        shortlist.sort(key=lambda uri: uri not in extended_deadline_uris)
    deadline = time.monotonic() + SPEED_TEST_TOTAL_SECONDS

    def wait_batch(in_flight):
        """等任一在测节点完成；总预算耗尽且无一完成时返回 None，
        调用方把剩余在测节点记 skipped_budget 收尾。wait 不带超
        时曾可被单个意外阻塞的 worker 无限挂住整轮——单节点路径
        虽都有截止兜底，调度层自己也该有界（审查整改，2026-12-08）。"""
        done, _ = wait(in_flight, return_when=FIRST_COMPLETED,
                       timeout=max(0.0, deadline - time.monotonic()))
        return done or None

    queue = list(shortlist)
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        in_flight = {}

        def submit(uri):
            if uri in extended_deadline_uris:
                future = pool.submit(measure_node, uri, binary,
                                     deadline_seconds=extended_deadline_seconds,
                                     download_url=CN_DOWNLOAD_URL)
            else:
                future = pool.submit(measure_node, uri, binary,
                                     deadline_seconds=NODE_TEST_DEADLINE_SECONDS)
            in_flight[future] = uri

        while queue and len(in_flight) < max(1, workers) and time.monotonic() < deadline:
            submit(queue.pop(0))
        while in_flight:
            done = wait_batch(in_flight)
            if done is None:
                for future, uri in list(in_flight.items()):
                    future.cancel()
                    results.append((uri, {"status": "skipped_budget", "stage": "scheduler", "reason": "round_budget_exhausted"}))
                in_flight.clear()
                break
            for future in done:
                uri = in_flight.pop(future)
                try:
                    result = future.result()
                except Exception as exc:  # measure_node should not raise; never lose a slot
                    result = {"status": "download_failed", "stage": "scheduler",
                              "reason": type(exc).__name__}
                results.append((uri, result))
                _report_result(result)
            while queue and len(in_flight) < max(1, workers) and time.monotonic() < deadline:
                submit(queue.pop(0))
    for uri in queue:
        results.append((uri, {"status": "skipped_budget", "stage": "scheduler", "reason": "round_budget_exhausted"}))
    # 连不上复核重试（2026-12-08 用户拍板）：首测 proxy_connect_failed
    # 的节点在总预算内统一复测一次。这类失败近两轮占亚洲失败约
    # 八成，其中一部分是瞬时抖动/对端限流而非真死。复测成功以复
    # 测结果为准并标记 retry_recovered；仍失败保留复测结果。复测
    # 条目带 attempts=2，collector 据此记 stats["speed_retry"]；
    # 预算耗尽没轮到复测的条目保留首测结果（attempts 不标记）。
    retry_positions = {idx for idx, (_, result) in enumerate(results)
                       if result.get("status") == "proxy_connect_failed"}
    if retry_positions and time.monotonic() < deadline:
        retry_queue = [results[idx][0] for idx in sorted(retry_positions)]
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            in_flight = {}

            def submit_retry(uri):
                if uri in extended_deadline_uris:
                    future = pool.submit(measure_node, uri, binary,
                                         deadline_seconds=extended_deadline_seconds,
                                         download_url=CN_DOWNLOAD_URL)
                else:
                    future = pool.submit(measure_node, uri, binary,
                                         deadline_seconds=NODE_TEST_DEADLINE_SECONDS)
                in_flight[future] = uri

            while retry_queue and len(in_flight) < max(1, workers) and time.monotonic() < deadline:
                submit_retry(retry_queue.pop(0))
            while in_flight:
                done = wait_batch(in_flight)
                if done is None:
                    # 预算耗尽：在测的复测按「没轮到复测」处理，
                    # 保留首测结果、不打 attempts 标记。
                    for future in in_flight:
                        future.cancel()
                    in_flight.clear()
                    break
                for future in done:
                    uri = in_flight.pop(future)
                    try:
                        result = future.result()
                    except Exception as exc:  # measure_node should not raise; never lose a slot
                        result = {"status": "download_failed", "stage": "scheduler",
                                  "reason": type(exc).__name__}
                    result["attempts"] = 2
                    if result.get("status") == "ok":
                        result["retry_recovered"] = True
                    for idx in sorted(retry_positions):
                        if results[idx][0] == uri:
                            results[idx] = (uri, result)
                            retry_positions.discard(idx)
                            break
                    _report_result(result)
                while retry_queue and len(in_flight) < max(1, workers) and time.monotonic() < deadline:
                    submit_retry(retry_queue.pop(0))
    successful = [(uri, result) for uri, result in results if result.get("status") == "ok"]
    successful.sort(key=lambda item: item[1]["download_mbps"], reverse=True)
    return successful, results
