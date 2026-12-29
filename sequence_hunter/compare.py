"""Lee una respuesta y decide: ¿el servidor permitió la acción o la negó?"""

from __future__ import annotations

import json
import re
from http.cookies import CookieError, SimpleCookie

from .client import Response

ALLOW, DENY, OTHER, ERROR = "permite", "niega", "otro", "error"

# Valores que cambian solos en cada respuesta: fechas, identificadores y firmas largas.
VOLATILE = re.compile(
    r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d[\d:.]*(?:Z|[+-]\d\d:?\d\d)?"
    r"|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"|\b(?=\w*\d)[\w-]{24,}\b", re.I)
LOGIN_PAGE = re.compile(r"log-?in|sign-?in|auth|entrar|acceso", re.I)


def flatten(response: Response) -> dict[str, object]:
    """Aplana el cuerpo en pares «ruta: valor», para comparar campo por campo."""
    try:
        data = json.loads(response.body)
    except ValueError:
        return {f"línea {n}": line.strip() for n, line in enumerate(response.text.splitlines(), 1) if line.strip()}
    flat: dict[str, object] = {}

    def walk(value: object, path: str) -> None:
        if isinstance(value, dict) and value:
            for key, item in value.items():
                walk(item, f"{path}.{key}" if path else str(key))
        elif isinstance(value, list) and value:
            for index, item in enumerate(value):
                walk(item, f"{path}.{index}" if path else str(index))
        else:
            flat[path or "valor"] = value

    walk(data, "")
    return flat


def _masked(response: Response) -> set[tuple[str, str]]:
    return {(path, VOLATILE.sub("·", str(value))) for path, value in flatten(response).items()}


def similarity(one: Response, two: Response) -> float:
    """De 0 a 1: qué parte del contenido es la misma, sin contar fechas ni identificadores."""
    a, b = _masked(one), _masked(two)
    return len(a & b) / len(a | b) if a | b else 1.0


def difference(one: Response, two: Response) -> list[dict]:
    """Los campos que cambiaron entre dos respuestas."""
    a, b = flatten(one), flatten(two)
    return [{"field": key, "before": a.get(key), "after": b.get(key)}
            for key in sorted(a.keys() | b.keys()) if a.get(key) != b.get(key)]


def decide(response: Response, anonymous: Response | None = None) -> str:
    """Traduce una respuesta a una decisión. Si es igual a la de un desconocido, no es acceso."""
    status = response.status
    if status == 0 or status >= 500:
        return ERROR
    if status in (401, 403, 404, 410):
        return DENY
    if 300 <= status < 400:
        return DENY if LOGIN_PAGE.search(response.header("Location")) else OTHER
    if not 200 <= status < 300:
        return OTHER
    try:
        data = json.loads(response.body)
    except ValueError:
        data = None
    if isinstance(data, dict) and (data.get("error") or data.get("ok") is False or data.get("success") is False):
        return DENY
    if anonymous and anonymous.status == status and response.body and similarity(response, anonymous) >= 0.97:
        return DENY
    return ALLOW


def extract(spec: str, response: Response) -> object | None:
    """Saca un dato de la respuesta: json:campo.sub, header:Nombre, cookie:nombre o regex:patrón."""
    kind, _, where = spec.partition(":")
    if kind == "json":
        try:
            value = json.loads(response.body)
            for key in where.split("."):
                value = value[int(key)] if isinstance(value, list) else value[key]
            return value
        except (ValueError, KeyError, IndexError, TypeError):
            return None
    if kind == "header":
        return response.header(where) or None
    if kind == "cookie":
        return cookies(response).get(where)
    if kind == "regex":
        found = re.search(where, response.text)
        return found.group(1) if found and found.groups() else None
    return None


def cookies(response: Response) -> dict[str, str]:
    """Las cookies que el servidor pide guardar. Una cookie vacía significa «bórrala»."""
    jar: dict[str, str] = {}
    for key, value in response.headers:
        if key.lower() == "set-cookie":
            try:
                jar.update({name: item.value for name, item in SimpleCookie(value).items()})
            except CookieError:
                continue
    return jar
