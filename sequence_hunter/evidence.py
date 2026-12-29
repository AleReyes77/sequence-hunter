"""La evidencia: oculta las claves y sella cada paso para que se note si alguien la cambia."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable

SEED = "sequence-hunter"
LIMIT = 4_000


class Hider:
    """Cambia cada secreto conocido por una etiqueta corta. La misma clave da la misma etiqueta."""

    def __init__(self, secrets: dict[str, str]) -> None:
        self.labels = {secret: f"‹{name} #{hashlib.sha256(secret.encode()).hexdigest()[:6]}›"
                       for secret, name in secrets.items() if len(secret) >= 4}

    def __call__(self, text: str) -> str:
        for secret in sorted(self.labels, key=len, reverse=True):
            text = text.replace(secret, self.labels[secret])
        return text


def seal(previous: str, record: dict) -> str:
    """La huella de este paso incluye la del anterior: forman una cadena."""
    text = json.dumps(record, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(f"{previous}\n{text}".encode()).hexdigest()


def pack(world, verdict: Callable) -> list[dict]:
    """Convierte lo que pasó en un mundo en una lista de pasos legible y sellada."""
    records, previous = [], hashlib.sha256(SEED.encode()).hexdigest()
    for number, item in enumerate(world.log, 1):
        record = {
            "n": number, "step": item.step, "actor": item.actor, "do": item.do, "shot": item.shot,
            "request": world.hide(_request_text(item.request)),
            "status": item.response.status, "decision": verdict(item),
            "response": world.hide(item.response.text[:LIMIT]), "ms": round(item.response.ms, 1),
        }
        previous = seal(previous, record)
        records.append({**record, "seal": previous})
    return records


def _request_text(request) -> str:
    lines = [f"{request.method} {request.path} HTTP/1.1", *(f"{key}: {value}" for key, value in request.headers)]
    body = request.body.decode("utf-8", "replace")
    return "\n".join(lines) + (f"\n\n{body}" if body else "")


def verify(records: list[dict]) -> int | None:
    """Vuelve a calcular la cadena. Devuelve el número del primer paso alterado, o None."""
    previous = hashlib.sha256(SEED.encode()).hexdigest()
    for record in records:
        plain = {key: value for key, value in record.items() if key != "seal"}
        previous = seal(previous, plain)
        if previous != record.get("seal"):
            return record.get("n", 0)
    return None
