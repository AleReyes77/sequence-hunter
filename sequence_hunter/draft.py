"""Convierte tráfico grabado en un escenario: reconoce personas, credenciales y eventos."""

from __future__ import annotations

import json
import re
import unicodedata

from .client import Exchange
from .compare import ALLOW, cookies, decide, flatten

STATIC = re.compile(r"\.(?:css|js|mjs|map|png|jpe?g|webp|avif|gif|svg|ico|woff2?|ttf|mp4|txt)(?:\?|$)", re.I)
USER_FIELD = re.compile(r"^(?:user(?:name)?|usuario|email|correo|login)$", re.I)
PASSWORD_FIELD = re.compile(r"^(?:pass(?:word|wd)?|clave|contrase(?:n|ñ)a)$", re.I)
ONCE = re.compile(r"redeem|coupon|cupon|claim|canje|voucher", re.I)
GUESSES = [
    ("session_revoked", re.compile(r"revoke|revocar|invalidate", re.I)),
    ("role_change", re.compile(r"/(?:role|rol|permissions?|permisos?)s?\b", re.I)),
    ("logout", re.compile(r"log-?out|sign-?out|salir|cerrar-sesion", re.I)),
    ("password_change", re.compile(r"password|passwd|contrasena|clave", re.I)),
    ("ownership_transfer", re.compile(r"transfer|ceder", re.I)),
    ("account_disabled", re.compile(r"disable|suspend|deactivate|desactivar|bloquear", re.I)),
    ("undo", re.compile(r"refund|reembols|cancel", re.I)),
    ("state_change", re.compile(r"archive|archivar|publish|publicar", re.I)),
]


def slug(text: str) -> str:
    plain = unicodedata.normalize("NFD", text.split("@")[0].lower()).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]+", "-", plain).strip("-")[:60] or "paso"


def _json(raw: bytes) -> object | None:
    try:
        return json.loads(raw)
    except ValueError:
        return None


class Drafter:
    def __init__(self, target: str, name: str) -> None:
        self.target, self.name = target, name
        self.vars: dict[str, str] = {}
        self.actors: dict[str, dict] = {}
        self.tokens: dict[str, tuple[str, str]] = {}
        self.values: dict[str, str] = {}
        self.steps: list[dict] = []
        self.review: list[str] = []

    def build(self, exchanges: list[Exchange]) -> dict:
        useful = [item for item in exchanges if not STATIC.search(item.request.path)
                  and item.request.method != "OPTIONS" and decide(item.response) == ALLOW]
        for item in useful:
            body = _json(item.request.body)
            fields = body if isinstance(body, dict) else {}
            password = next((key for key in fields if PASSWORD_FIELD.match(key)), None)
            user = next((key for key in fields if USER_FIELD.match(key)), None)
            if password and user:
                self._login(item, fields, user, password)
            elif not (item.request.method == "GET" and "text/html" in item.response.header("Content-Type")):
                self._step(item, body)
        return {"name": self.name, "target": self.target, "vars": self.vars, "actors": self.actors,
                "review": self.review, "reset": [], "steps": self.steps}

    def _unique(self, text: str) -> str:
        base, used, number = slug(text), {step["id"] for step in self.steps}, 2
        name = base
        while name in used:
            name, number = f"{base}-{number}", number + 1
        return name

    def _login(self, item: Exchange, fields: dict, user: str, password: str) -> None:
        """Un inicio de sesión: de aquí salen la persona, su clave y su credencial."""
        actor = slug(str(fields[user]))
        secret = f"clave_{actor.replace('-', '_')}"
        self.vars[secret] = str(fields[password])
        known = actor in self.actors
        self.actors.setdefault(actor, {"role": "", "headers": {}})
        capture = {}
        for path, value in flatten(item.response).items():
            if isinstance(value, str) and len(value) >= 12 and " " not in value:
                name = slug(path.split(".")[-1]).replace("-", "_")
                capture[name], self.tokens[value] = f"json:{path}", (actor, name)
        for value in cookies(item.response).values():
            self.tokens[value] = (actor, "")
        if not known:
            self.steps.append({
                "id": self._unique(f"entra-{actor}"), "actor": actor, "label": f"{actor.capitalize()} inicia sesión",
                "request": f"{item.request.method} {item.request.path}",
                "body": {**fields, password: "${" + secret + "}"}, "login": True, "capture": capture})

    def _owner(self, item: Exchange) -> str:
        """Quién hizo la petición: lo delata su credencial."""
        for key, value in item.request.headers:
            for token, (actor, name) in self.tokens.items():
                if token and token in value:
                    if name and key.lower() != "cookie":
                        self.actors[actor]["headers"][key] = value.replace(token, "${" + name + "}")
                    return actor
        self.actors.setdefault("visita", {"role": "sin sesión"})
        return "visita"

    def _link(self, text: str) -> str:
        """Cambia los datos que entregó un paso anterior por su ${nombre}."""
        for value, name in self.values.items():
            text = re.sub(rf"(?<![\w-]){re.escape(value)}(?![\w-])", "${" + name + "}", text)
        return text

    def _step(self, item: Exchange, body: object) -> None:
        actor, request = self._owner(item), item.request
        path = self._link(request.path)
        step = {"id": self._unique(f"{request.method}-{path.split('?')[0]}"), "actor": actor,
                "label": f"{request.method} {path}", "request": f"{request.method} {path}"}
        if body is not None:
            step["body"] = json.loads(self._link(json.dumps(body)))
        elif request.body:
            step["body"] = self._link(request.body.decode("utf-8", "replace"))
            step["headers"] = {"Content-Type": next((v for k, v in request.headers if k.lower() == "content-type"),
                                                    "text/plain")}
        if request.method == "POST":
            for where, value in flatten(item.response).items():
                name = slug(where.split(".")[-1]).replace("-", "_")
                if re.fullmatch(r"[\w-]*\d[\w-]*", str(value)) and re.search(r"id$|order|number|codigo|code", name):
                    step.setdefault("capture", {})[name], self.values[str(value)] = f"json:{where}", name
        self._guess(step, actor, body)
        self.steps.append(step)

    def _guess(self, step: dict, actor: str, body: object) -> None:
        """Propone qué pasos cambian permisos. La persona confirma: lo dudoso queda en review."""
        if step["request"].startswith(("GET", "HEAD")):
            return
        text = step["request"]
        kind = next((kind for kind, pattern in GUESSES if pattern.search(text)), None)
        if kind is None:
            if ONCE.search(text):
                step["once"] = True
                self.review.append(f"{step['id']}: parece de un solo uso. Agrega effect si cambia un saldo.")
            return
        event = {"type": kind}
        if kind == "undo":
            previous = [s["id"] for s in self.steps if re.search(r"pay|pag|checkout|purchase", s["request"], re.I)]
            if not previous:
                return
            event["of"] = previous[-1]
        elif kind != "state_change":
            words = set(re.findall(r"[\w-]+", text))
            event["subject"] = next((name for name in self.actors if name in words), actor)
        if kind == "password_change" and isinstance(body, dict):
            new = next((v for k, v in body.items() if re.search(r"new|nueva", k, re.I)), None)
            if new:
                event["then"] = {f"clave_{actor.replace('-', '_')}": str(new)}
        step["event"] = event
        self.review.append(f"{step['id']}: marcado como {kind}. Comprueba a quién le quita acceso.")


def to_scenario(captured: list[tuple[str, Exchange]], name: str = "Secuencia grabada") -> dict:
    """Usa el servidor con más peticiones y deja fuera el resto (analítica, imágenes, terceros)."""
    if not captured:
        raise ValueError("la captura está vacía")
    origins = [origin for origin, _ in captured]
    target = max(set(origins), key=origins.count)
    return Drafter(target, name).build([item for origin, item in captured if origin == target])
