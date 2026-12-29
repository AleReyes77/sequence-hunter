"""El límite de lo que se puede probar. Sin autorización escrita, solo tu propia computadora."""

from __future__ import annotations

import ipaddress
import threading
import time
from dataclasses import dataclass, field
from datetime import date
from urllib.parse import urlsplit


class ScopeError(PermissionError):
    """Se intentó salir de lo autorizado."""


def is_loopback(host: str) -> bool:
    """¿Es esta misma computadora?"""
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass
class Scope:
    authorization: dict = field(default_factory=dict)
    budget: int = 60_000
    spent: int = 0

    def __post_init__(self) -> None:
        self._lock = threading.Lock()
        self._next = 0.0
        self._pause = 0.0

    def check(self, url: str) -> None:
        """Deja pasar lo local; para lo demás exige servidor, referencia y fecha vigente."""
        parts = urlsplit(url)
        host = parts.hostname or ""
        if parts.scheme not in ("http", "https") or not host:
            raise ScopeError(f"«{url}» no es una dirección http o https")
        if is_loopback(host):
            return
        permit = self.authorization
        if host not in permit.get("hosts", []):
            raise ScopeError(f"{host} no está autorizado. Agrega authorization.hosts al escenario "
                             "solo si tienes permiso escrito de su dueño")
        if not str(permit.get("reference", "")).strip():
            raise ScopeError("falta authorization.reference: el contrato o correo que da el permiso")
        try:
            until = date.fromisoformat(str(permit.get("until")))
        except ValueError:
            raise ScopeError("falta authorization.until con la fecha en que vence, como 2027-03-31") from None
        if until < date.today():
            raise ScopeError(f"la autorización venció el {until}")
        self._pause = 1 / max(0.2, min(float(permit.get("per_second", 5)), 50))

    def spend(self) -> None:
        """Descuenta una petición del presupuesto y, fuera de lo local, respeta el ritmo."""
        with self._lock:
            if self.spent >= self.budget:
                raise ScopeError(f"se agotó el presupuesto de {self.budget} peticiones")
            self.spent += 1
            now = time.monotonic()
            wait = max(0.0, self._next - now)
            self._next = max(now, self._next) + self._pause
        if wait:
            time.sleep(wait)
