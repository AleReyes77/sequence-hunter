"""De dónde salen las secuencias: la grabadora local, un archivo de Burp Suite o un HAR."""

from __future__ import annotations

import base64
import binascii
import json
import re
import threading
import xml.etree.ElementTree as ElementTree
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .client import MAX_BODY, Client, Exchange, Request, Response
from .scope import Scope, is_loopback

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te",
       "trailer", "transfer-encoding", "upgrade", "host", "accept-encoding", "content-length"}


class CaptureError(ValueError):
    """El archivo no tiene el formato esperado."""


def _exchange(url: str, method: str, headers: list, body: bytes, response: Response) -> tuple[str, Exchange]:
    parts = urlsplit(url)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    request = Request(method.upper(), path, tuple((k, v) for k, v in headers if k.lower() not in HOP), body)
    return f"{parts.scheme}://{parts.netloc}", Exchange("", "", "step", request, response)


# ---- Burp Suite: Proxy > HTTP history > Save items ------------------------

def _split_message(raw: bytes) -> tuple[str, list[tuple[str, str]], bytes]:
    """Separa un mensaje HTTP en primera línea, cabeceras y cuerpo."""
    head, mark, body = raw.partition(b"\r\n\r\n")
    if not mark:
        head, _, body = raw.partition(b"\n\n")
    lines = head.decode("latin-1").splitlines()
    pairs = [line.split(":", 1) for line in lines[1:] if ":" in line]
    return (lines[0] if lines else ""), [(key.strip(), value.strip()) for key, value in pairs], body


def _content(item: ElementTree.Element, name: str) -> bytes:
    node = item.find(name)
    if node is None or not node.text:
        return b""
    return base64.b64decode(node.text) if node.get("base64") == "true" else node.text.encode()


def from_burp(text: str) -> list[tuple[str, Exchange]]:
    if "<!ENTITY" in text:
        raise CaptureError("el XML trae entidades: no es un archivo guardado por Burp")
    try:
        items = ElementTree.fromstring(text).findall("item")
        found = []
        for item in items:
            _, headers, body = _split_message(_content(item, "request"))
            first, back, content = _split_message(_content(item, "response"))
            status = int(first.split()[1]) if len(first.split()) > 1 else 0
            found.append(_exchange(item.findtext("url", ""), item.findtext("method", "GET"), headers, body,
                                   Response(status, tuple(back), content)))
        return found
    except (ElementTree.ParseError, binascii.Error, ValueError) as error:
        raise CaptureError(f"no parece un archivo de Burp: {error}") from None


# ---- HAR: lo que guarda la pestaña Red de cualquier navegador -------------

def from_har(text: str) -> list[tuple[str, Exchange]]:
    try:
        found = []
        for entry in json.loads(text)["log"]["entries"]:
            sent, got = entry["request"], entry["response"]
            content = got.get("content", {})
            body = content.get("text", "").encode()
            if content.get("encoding") == "base64":
                body = base64.b64decode(body)
            pairs = [(h["name"], h["value"]) for h in sent["headers"] if not h["name"].startswith(":")]
            back = tuple((h["name"], h["value"]) for h in got["headers"])
            found.append(_exchange(sent["url"], sent["method"], pairs,
                                   sent.get("postData", {}).get("text", "").encode(),
                                   Response(int(got["status"]), back, body)))
        return found
    except (KeyError, TypeError, ValueError) as error:
        raise CaptureError(f"no parece un archivo HAR: {error}") from None


def read_capture(text: str) -> list[tuple[str, Exchange]]:
    """Reconoce el formato por su contenido."""
    return from_har(text) if text.lstrip("\ufeff \r\n\t").startswith("{") else from_burp(text)


# ---- La grabadora: un espejo local de la aplicación -----------------------

class Recorder:
    """Abre la aplicación en otro puerto y anota cada petición mientras la usas."""

    def __init__(self, target: str, scope: Scope, port: int) -> None:
        self.target, self.client = target.rstrip("/"), Client(target, scope)
        self.items: list[tuple[str, Exchange]] = []
        handler = type("MirrorHandler", (_Mirror,), {"recorder": self})
        self.server = ThreadingHTTPServer(("127.0.0.1", port), handler)
        self.server.daemon_threads = True
        self.address = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self) -> list[tuple[str, Exchange]]:
        self.server.shutdown()
        self.server.server_close()
        return self.items


class _Mirror(BaseHTTPRequestHandler):
    recorder: Recorder
    protocol_version = "HTTP/1.1"

    def _forward(self) -> None:
        mirror = self.recorder
        size = int(self.headers.get("Content-Length") or 0)
        if not is_loopback(urlsplit(f"//{self.headers.get('Host', '')}").hostname or "") or size > MAX_BODY:
            return self.send_error(403)
        body = self.rfile.read(size)
        headers = [(key, value.replace(mirror.address, mirror.target))
                   for key, value in self.headers.items() if key.lower() not in HOP]
        request = Request(self.command, self.path, tuple(headers), body)
        response = mirror.client.send(request)
        mirror.items.append(_exchange(mirror.target + self.path, self.command, headers, body, response))
        self.send_response(response.status or 502)
        for key, value in response.headers:
            if key.lower() == "set-cookie":
                value = re.sub(r";\s*(secure|domain=[^;]*)", "", value, flags=re.I)
            if key.lower() == "location":
                value = value.replace(mirror.target, mirror.address)
            if key.lower() not in HOP | {"strict-transport-security"}:
                self.send_header(key, value)
        self.send_header("Content-Length", str(len(response.body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(response.body)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _forward

    def log_message(self, *args: object) -> None:
        """La grabación se guarda aparte; no hace falta escribirla en la terminal."""
