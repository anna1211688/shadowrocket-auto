"""共用 HTTP 响应读取纪律（collector 与 discovery 的唯一实现）。

抓取纪律只有一份：只接受 200、可选的 Content-Length 预检、
逐块累计字节上限、逐块复查 deadline。失败以异常表达
（ValueError = 状态异常/体积超限，TimeoutError = 超过
deadline），由调用方决定重试还是吞成 None——纪律共用，
失败策略各归其主（审查整改，2026-12-08：此前 collector 的
_fetch_url_bytes 与 discovery 的 _fetch_bytes 各写一份，
上限与异常风格已漂移，且 discovery 版读体时不复查 deadline，
慢滴漏能拖过整轮发现预算）。

requests.get 本身仍留在各调用方：超时计算与请求头各有口径，
且测试替身按模块 patch requests.get，调用点不能搬。
"""
import time


def read_response_bytes(resp, *, max_bytes: int, deadline: float | None = None,
                        truncate: bool = False,
                        reject_oversize_length: bool = False) -> bytes:
    """按统一纪律读完一个流式响应体并返回字节。

    truncate=True 时超限不抛错，返回已读的前 max_bytes 字节
    （文本抓取只需要前段）；其余情况超限抛 ValueError。
    """
    if resp.status_code != 200:
        raise ValueError(f"unexpected HTTP status: {resp.status_code}")
    if reject_oversize_length:
        length = resp.headers.get("Content-Length")
        try:
            declared = int(length) if length else None
        except ValueError:
            # 非数字 Content-Length 是坏头不是坏源：忽略它，流式计数兜底。
            declared = None
        if declared is not None and declared > max_bytes:
            raise ValueError("response too large")
    chunks, total = [], 0
    for chunk in resp.iter_content(chunk_size=16384):
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("fetch deadline exceeded")
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            if truncate:
                keep = len(chunk) - (total - max_bytes)
                if keep > 0:
                    chunks.append(chunk[:keep])
                return b"".join(chunks)
            raise ValueError("response too large")
        chunks.append(chunk)
    return b"".join(chunks)
