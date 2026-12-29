"""El vocabulario del laboratorio: qué es un paso, un evento y un escenario."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

# Tras uno de estos eventos, la credencial anterior ya no debe servir para nada.
REVOKING = {"session_revoked", "logout", "password_change", "account_disabled"}
# Tras uno de estos, la credencial sigue viva, pero con menos permisos.
PERMISSION = {"role_change", "permission_removed", "membership_removed", "ownership_transfer"}
# "undo" deshace un paso anterior (un pago, por ejemplo); "state_change" cambia un objeto.
EVENT_TYPES = REVOKING | PERMISSION | {"undo", "state_change"}

VARIABLE = re.compile(r"\$\{([a-zA-Z_][\w-]*)\}")


class ScenarioError(ValueError):
    """El archivo del escenario tiene un error que la persona puede corregir."""


@dataclass(frozen=True)
class Event:
    type: str
    subject: str | None = None
    of: str | None = None
    grants: tuple[str, ...] = ()
    then: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Step:
    id: str
    actor: str
    method: str
    path: str
    label: str
    headers: dict = field(default_factory=dict)
    body: object = None
    capture: dict = field(default_factory=dict)
    login: bool = False
    event: Event | None = None
    requires: tuple[str, ...] = ()
    once: bool = False
    effect: dict | None = None
    only: tuple[str, ...] = ()

    @property
    def safe(self) -> bool:
        """Una lectura: repetirla no cambia nada en el servidor."""
        return self.method in ("GET", "HEAD")

    def variables(self) -> set[str]:
        """Los nombres ${así} que este paso necesita para poder enviarse."""
        return set(VARIABLE.findall(json.dumps([self.path, self.headers, self.body])))


@dataclass(frozen=True)
class Scenario:
    name: str
    target: str
    actors: dict
    steps: tuple[Step, ...]
    reset: tuple[Step, ...] = ()
    vars: dict = field(default_factory=dict)
    authorization: dict = field(default_factory=dict)

    def step(self, step_id: str) -> Step:
        return next(step for step in self.steps if step.id == step_id)

    @property
    def flow(self) -> list[str]:
        """El recorrido normal: todos los pasos, sin los eventos que cambian permisos."""
        return [step.id for step in self.steps if not step.event]

    @property
    def events(self) -> list[Step]:
        return [step for step in self.steps if step.event]

    def logins(self, actor: str) -> list[Step]:
        return [step for step in self.steps if step.login and step.actor == actor]


def _step(data: dict, actors: dict) -> Step:
    where = f"paso «{data.get('id', '?')}»"
    try:
        method, path = data["request"].split(" ", 1)
        actor, step_id = data["actor"], data["id"]
    except (KeyError, ValueError, AttributeError):
        raise ScenarioError(f"{where}: necesita id, actor y request, como \"GET /api/me\"") from None
    if not re.fullmatch(r"[\w-]{1,80}", str(step_id)):
        raise ScenarioError(f"{where}: el id solo puede llevar letras, números y guiones")
    if actor not in actors:
        raise ScenarioError(f"{where}: el actor «{actor}» no está en la lista de actores")
    if not path.startswith("/") or path.startswith("//"):
        raise ScenarioError(f"{where}: la ruta debe empezar con una sola barra")
    event = None
    if raw := data.get("event"):
        if raw.get("type") not in EVENT_TYPES:
            raise ScenarioError(f"{where}: evento desconocido «{raw.get('type')}»")
        event = Event(raw["type"], raw.get("subject"), raw.get("of"), tuple(raw.get("grants", ())), raw.get("then", {}))
        if event.type in REVOKING | PERMISSION and event.subject not in actors:
            raise ScenarioError(f"{where}: el evento necesita subject, el actor que pierde acceso")
    return Step(
        id=step_id, actor=actor, method=method.upper(), path=path, label=data.get("label", step_id),
        headers=data.get("headers", {}), body=data.get("body"), capture=data.get("capture", {}),
        login=bool(data.get("login")), event=event, requires=tuple(data.get("requires", ())),
        once=bool(data.get("once")), effect=data.get("effect"), only=tuple(data.get("only", ())),
    )


def parse(data: dict) -> Scenario:
    """Convierte el JSON en un escenario y rechaza las referencias que no existen."""
    if not isinstance(data, dict) or not data.get("steps") or not data.get("target"):
        raise ScenarioError("el escenario necesita target, actors y steps")
    actors = data.get("actors", {})
    steps = tuple(_step(item, actors) for item in data["steps"])
    ids = [step.id for step in steps]
    if repeated := {name for name in ids if ids.count(name) > 1}:
        raise ScenarioError(f"hay pasos con el mismo id: {', '.join(sorted(repeated))}")
    for step in steps:
        links = [*step.requires, *([step.effect["step"]] if step.effect else [])]
        if step.event and step.event.type == "undo":
            links.append(step.event.of)
        if lost := [link for link in links if link not in ids]:
            raise ScenarioError(f"paso «{step.id}»: menciona un paso que no existe: {lost[0]}")
        if strangers := [name for name in step.only if name not in actors]:
            raise ScenarioError(f"paso «{step.id}»: only menciona a «{strangers[0]}», que no es un actor")
    reset = tuple(_step({"actor": next(iter(actors)), **item}, actors) for item in data.get("reset", ()))
    return Scenario(data.get("name", "Sin nombre"), data["target"].rstrip("/"), actors, steps, reset,
                    data.get("vars", {}), data.get("authorization", {}))


def load(path: str | Path) -> Scenario:
    try:
        return parse(json.loads(Path(path).read_text(encoding="utf-8")))
    except json.JSONDecodeError as error:
        raise ScenarioError(f"{path}: el JSON está mal escrito en la línea {error.lineno}") from None
    except OSError as error:
        raise ScenarioError(f"no se pudo abrir {path}: {error.strerror}") from None
