# D2签名、规范JSON及本地mTLS边界；网络证书身份与业务Scope授权须分层核对。
"""Small cryptographic and mTLS transport boundary for the approved D2 profile."""
from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import ssl
import threading
from urllib.parse import urlsplit
from uuid import uuid4

from cryptography.hazmat.primitives import serialization


# 传输与契约共用稳定错误码，避免把密钥或底层异常文本写进公开回执。
class D2Error(ValueError):
    # 保留可机器读取的code字段，外层可按码拒绝而不泄露异常栈。
    def __init__(self, code):
        self.code = code
        super().__init__(code)


# 事实时间统一带UTC时区；耗时和期限的单调计时由业务调用方另管。
def utcnow():
    return datetime.now(timezone.utc).isoformat()


# 排序键、紧凑分隔符且禁NaN，让签名与摘要对同一JSON值取得确定UTF-8字节。
def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


# 直接核文件字节，路径或文件名本身不构成内容身份。
def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# 对解析后的证书做SHA256指纹，区别于PEM文本的文件摘要。
def fingerprint(cert):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    return x509.load_pem_x509_certificate(Path(cert).read_bytes()).fingerprint(hashes.SHA256()).hex()


# 同目录独占临时文件、flush／fsync后replace；这是可替换状态写入工具，不是只追加证据API。
def write_json(path, body):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name("." + uuid4().hex + ".tmp")
    try:
        with temporary.open("xb") as stream:
            stream.write(canonical(body) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


# 用本地私钥签规范正文，输出base64签名；正文不能在签名后再补字段。
def sign(body, key_path):
    key = serialization.load_pem_private_key(Path(key_path).read_bytes(), password=None)
    return {"body": body, "signature": base64.b64encode(key.sign(canonical(body))).decode("ascii")}


# 封闭信封字段、严格base64及公钥验签均成功才返回正文；任何失败统一SIGNATURE_INVALID。
def verify(envelope, public_key_path):
    try:
        if set(envelope) != {"body", "signature"} or not isinstance(envelope["body"], dict):
            raise ValueError
        key = serialization.load_pem_public_key(Path(public_key_path).read_bytes())
        key.verify(base64.b64decode(envelope["signature"], validate=True), canonical(envelope["body"]))
        return envelope["body"]
    except Exception:
        raise D2Error("SIGNATURE_INVALID") from None


# 仅允许HTTPS回环基址，加载客户端证书及受信CA；响应上限256KiB，连接最终总会关闭。
# 非200作为明确拒绝，网络／解码故障作为不可用；该函数不会自动重试可能已提交的动作。
def mtls_post(url, path, payload, cert, key, ca):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname != "127.0.0.1" or parsed.path not in ("", "/"):
        raise D2Error("GATEWAY_ADDRESS_DENIED")
    context = ssl.create_default_context(cafile=str(ca))
    context.load_cert_chain(str(cert), str(key))
    connection = http.client.HTTPSConnection(parsed.hostname, parsed.port, context=context, timeout=30)
    try:
        connection.request("POST", path, body=canonical(payload), headers={"Content-Type": "application/json"})
        response = connection.getresponse()
        raw = response.read(256 * 1024 + 1)
        if len(raw) > 256 * 1024:
            raise D2Error("GATEWAY_RESPONSE_TOO_LARGE")
        result = json.loads(raw)
        if response.status != 200:
            raise D2Error(result.get("error", "GATEWAY_REJECTED"))
        if not isinstance(result, dict):
            raise D2Error("GATEWAY_RESPONSE_INVALID")
        return result
    except D2Error:
        raise
    except Exception:
        raise D2Error("GATEWAY_UNAVAILABLE") from None
    finally:
        connection.close()


# 只在127.0.0.1提供唯一TLS适配入口，客户端身份来自已验CA的socket证书而非HTTP头。
def serve_mtls(app, host, port, cert, key, ca, allowed_fingerprints):
    """Expose ASGI only through a bounded TLS adapter; identity is from the socket.

    A caller-supplied header never sets tls_fingerprint. The ASGI application
    has no separate listener, and no production proxy identity is assumed.
    """
    if host != "127.0.0.1":
        raise D2Error("GATEWAY_MUST_BE_LOOPBACK")
    allowed = frozenset(allowed_fingerprints)

    # 同步HTTP桥接到ASGI；本层只接有界POST正文，不开放另一个无TLS应用端口。
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        # 连接读超时10秒，防止客户端永远不提交完整请求。
        def setup(self):
            self.request.settimeout(10)
            super().setup()

        # 关闭默认访问日志，避免请求路径或身份细节被无意记到通用stderr。
        def log_message(self, *_args):
            pass

        # 证书指纹再核允许集合，拒绝Transfer-Encoding和带查询参数路径；完整读到声明长度才交给ASGI。
        def do_POST(self):
            try:
                peer = self.connection.getpeercert(binary_form=True)
                fp = hashlib.sha256(peer).hexdigest()
                if fp not in allowed:
                    raise D2Error("CERTIFICATE_NOT_AUTHORIZED")
                length = int(self.headers.get("Content-Length", "-1"))
                if not 0 <= length <= 256 * 1024 or self.headers.get("Transfer-Encoding"):
                    raise D2Error("REQUEST_SIZE_INVALID")
                self.connection.settimeout(10)
                raw = self.rfile.read(length)
                if len(raw) != length or "?" in self.path:
                    raise D2Error("REQUEST_INVALID")
                messages = []
                delivered = False

                # 正文只交付一次，之后返回disconnect；不把同一请求循环重放给应用。
                async def receive():
                    nonlocal delivered
                    if not delivered:
                        delivered = True
                        return {"type": "http.request", "body": raw, "more_body": False}
                    return {"type": "http.disconnect"}

                # 收集本次ASGI响应消息，HTTP响应由外层统一写出。
                async def send(message):
                    messages.append(message)

                scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
                         "method": "POST", "scheme": "https", "path": self.path,
                         "raw_path": self.path.encode("ascii"), "query_string": b"", "root_path": "",
                         "headers": [(b"content-type", b"application/json")],
                         "server": (host, port), "client": self.client_address,
                         "tls_fingerprint": fp}
                asyncio.run(app(scope, receive, send))
                start = next(m for m in messages if m["type"] == "http.response.start")
                body = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")
                self.send_response(start["status"])
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except Exception as exc:
                body = canonical({"ok": False, "error": getattr(exc, "code", "REQUEST_REJECTED")})
                self.send_response(403)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(cert), str(key))
    context.load_verify_locations(str(ca))
    context.verify_mode = ssl.CERT_REQUIRED
    # 给接受的socket附读时限；TLS握手延迟到请求处理线程，不堵唯一accept循环。
    class BoundedTLSServer(ThreadingHTTPServer):
        # 包装socket失败须关闭刚接受的连接，避免失败握手留下未归属句柄。
        def get_request(self):
            accepted,address=super().get_request()
            accepted.settimeout(10)
            try:
                # TLS handshake occurs on the request thread's bounded read,
                # never while the only accept loop waits for an unready peer.
                return context.wrap_socket(accepted,server_side=True,do_handshake_on_connect=False),address
            except Exception:
                accepted.close()
                raise

    server = BoundedTLSServer((host, port), Handler)
    server.daemon_threads = True
    app.state.shutdown_callback = lambda: threading.Thread(target=server.shutdown, daemon=True).start()
    try:
        server.serve_forever(poll_interval=0.1)
    finally:
        server.server_close()
