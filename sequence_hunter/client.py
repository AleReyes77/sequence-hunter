"""Envía peticiones HTTP exactas y guarda lo que respondió el servidor."""

from __future__ import annotations

import ssl
import time
from dataclasses import dataclass
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from urllib.parse import urlsplit

from .scope import Scope

MAX_BODY = 2_000_000


@dataclass(frozen=True)
class Request:
    method: str
    path: str
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes = b""


@dataclass(frozen=True)
class Response:
    status: int
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes = b""
    ms: float = 0.0

    def header(self, name: str) -> str:
        return next((value for key, value in self.headers if key.lower() == name.lower()), "")

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


@dataclass(frozen=True)
class Exchange:
    """Una petición con su respuesta, y qué papel tuvo en la secuencia."""
    step: str
    actor: str
    do: str
    request: Request
    response: Response
    shot: bool = False


class Client:
    """Habla con un solo servidor. No sigue redirecciones: podrían salir de lo autorizado."""

    def __init__(self, target: str, scope: Scope, proxy: str | None = None, timeout: float = 10.0) -> None:
        scope.check(target)
        self.target, self.scope, self.timeout = urlsplit(target), scope, timeout
        self.proxy = urlsplit(proxy) if proxy else None

    def _connect(self) -> HTTPConnection:
        host, port, secure = self.target.hostname, self.target.port, self.target.scheme == "https"
        first = (self.proxy.hostname, self.proxy.port or 8080) if self.proxy else (host, port)
        if not secure:
            return HTTPConnection(*first, timeout=self.timeout)
        connection = HTTPSConnection(*first, timeout=self.timeout, context=ssl.create_default_context())
        if self.proxy:
            connection.set_tunnel(host, port or 443)
        return connection

    def send(self, request: Request) -> Response:
        """Una conexión por petición: así ninguna se reenvía sola a mitad de un experimento."""
        self.scope.spend()
        path = request.path
        if self.proxy and self.target.scheme == "http":
            path = f"http://{self.target.netloc}{path}"
        connection, start = self._connect(), time.perf_counter()
        try:
            headers = {"Host": self.target.netloc, **dict(request.headers)}
            connection.request(request.method, path, body=request.body or None, headers=headers)
            raw = connection.getresponse()
            body = raw.read(MAX_BODY)
            return Response(raw.status, tuple(raw.getheaders()), body, (time.perf_counter() - start) * 1000)
        except (OSError, HTTPException, ValueError) as error:
            return Response(0, (), f"sin respuesta: {error}".encode(), (time.perf_counter() - start) * 1000)
        finally:
            connection.close()
