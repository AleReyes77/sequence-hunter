"""El reproductor: ejecuta una secuencia de acciones en un mundo limpio y anota todo."""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from urllib.parse import quote

from .client import Client, Exchange, Request, Response
from .compare import ALLOW, cookies, decide, extract
from .evidence import Hider
from .model import VARIABLE, Scenario, ScenarioError, Step


class MissingValue(LookupError):
    """Falta un dato que otro paso debía entregar: la secuencia no se puede armar así."""


@dataclass(frozen=True)
class Action:
    """Qué hacer con un paso. do: step, freeze, replay, fresh, anon, as, race u observe."""
    do: str
    step: str
    actor: str | None = None
    times: int = 1
    shot: bool = False


class World:
    """Un mundo empieza de cero: sin sesiones, sin cookies y con el servidor reiniciado."""

    def __init__(self, scenario: Scenario, client: Client) -> None:
        self.scenario, self.client = scenario, client
        self.vars = dict(scenario.vars)
        self.shared: dict[str, str] = {}
        self.own: dict[str, dict[str, str]] = {name: {} for name in scenario.actors}
        self.jars: dict[str, dict[str, str]] = {name: {} for name in scenario.actors}
        self.frozen: dict[str, Request] = {}
        self.log: list[Exchange] = []
        self.seen: list[float] = []
        self.secrets: dict[str, str] = {str(value): name for name, value in scenario.vars.items()}
        self.broken = ""
        self.refused = ""

    # ---- armar peticiones -------------------------------------------------

    def _fill(self, template: str, actor: str, anonymous: bool = False, in_path: bool = False) -> str:
        """Cambia cada ${nombre} por su valor: primero el del actor, luego el compartido."""
        def value(match) -> str:
            name = match.group(1)
            if name in self.own[actor]:
                found = "nadie" if anonymous else self.own[actor][name]
            elif name in self.shared:
                found = self.shared[name]
            elif name in self.vars:
                found = self.vars[name]
            else:
                raise MissingValue(name)
            return quote(str(found), safe="") if in_path else str(found)
        return VARIABLE.sub(value, template)

    def _fill_body(self, body: object, actor: str, anonymous: bool) -> object:
        if isinstance(body, str):
            return self._fill(body, actor, anonymous)
        if isinstance(body, dict):
            return {key: self._fill_body(item, actor, anonymous) for key, item in body.items()}
        if isinstance(body, list):
            return [self._fill_body(item, actor, anonymous) for item in body]
        return body

    def render(self, step: Step, actor: str | None = None, anonymous: bool = False) -> Request:
        """Escribe la petición exacta que se va a enviar, con la credencial de quien la hace."""
        actor = actor or step.actor
        headers: dict[str, str] = {}
        if not step.login and not anonymous:
            headers.update(self.scenario.actors[actor].get("headers", {}))
        headers.update(step.headers)
        headers = {key: self._fill(str(value), actor, anonymous) for key, value in headers.items()}
        if self.jars[actor] and not anonymous:
            headers["Cookie"] = "; ".join(f"{name}={value}" for name, value in self.jars[actor].items())
        body = b""
        if step.body is not None:
            filled = self._fill_body(step.body, actor, anonymous)
            body = filled.encode() if isinstance(filled, str) else json.dumps(filled, ensure_ascii=False).encode()
            headers.setdefault("Content-Type", "application/json")
        path = self._fill(step.path, actor, anonymous, in_path=True)
        return Request(step.method, path, tuple(headers.items()), body)

    # ---- enviar y aprender de la respuesta --------------------------------

    def _send(self, step: Step, request: Request, action: Action, actor: str) -> Response:
        response = self.client.send(request)
        self.log.append(Exchange(step.id, actor, action.do, request, response, action.shot))
        return response

    def _learn(self, step: Step, response: Response, actor: str) -> None:
        """Guarda lo que la respuesta entrega: cookies, credenciales y datos para otros pasos."""
        for name, value in cookies(response).items():
            if value:
                self.jars[actor][name] = value
                self.secrets[value] = f"cookie de {actor}"
            else:
                self.jars[actor].pop(name, None)
        for name, spec in step.capture.items():
            value = extract(spec, response)
            if value is None:
                continue
            if step.login:
                self.own[actor][name] = str(value)
                self.secrets[str(value)] = f"{name} de {actor}"
            else:
                self.shared[name] = str(value)

    def _step(self, step: Step, action: Action) -> None:
        request = self.render(step)
        self.frozen[step.id] = request
        response = self._send(step, request, action, step.actor)
        allowed = decide(response) == ALLOW
        if allowed:
            self._learn(step, response, step.actor)
            if step.event:
                self.vars.update(step.event.then)
                self.secrets.update({str(value): name for name, value in step.event.then.items()})
        elif step.event:
            self.refused = step.id
        if action.do == "observe":
            self._observe(step, response, action.actor or "")

    def _observe(self, step: Step, response: Response, spec: str) -> None:
        """Mide un número antes y después, como un saldo, para saber si algo ocurrió dos veces."""
        try:
            self.seen.append(float(extract(spec, response)))
        except (TypeError, ValueError):
            raise ScenarioError(f"effect de «{step.id}»: {spec} no entregó un número") from None

    def _race(self, step: Step, action: Action) -> None:
        """Suelta varias copias de la misma petición en el mismo instante."""
        request = self.render(step)
        gate = threading.Barrier(action.times)

        def shoot() -> None:
            gate.wait()
            self._send(step, request, action, step.actor)

        threads = [threading.Thread(target=shoot) for _ in range(action.times)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

    def _fresh_login(self, actor: str) -> None:
        """El gemelo fresco: la misma persona, con una sesión recién abierta."""
        self.own[actor], self.jars[actor] = {}, {}
        for login in self.scenario.logins(actor):
            response = self._send(login, self.render(login), Action("login", login.id), actor)
            if decide(response) == ALLOW:
                self._learn(login, response, actor)

    # ---- la secuencia completa --------------------------------------------

    def play(self, actions: list[Action]) -> World:
        """Ejecuta las acciones en orden. Si no se puede armar un paso, el mundo queda «roto»."""
        try:
            for step in self.scenario.reset:
                self.client.send(self.render(step, anonymous=True))
            for action in actions:
                step = self.scenario.step(action.step)
                if action.do in ("step", "observe"):
                    self._step(step, action)
                elif action.do == "freeze":
                    self.frozen[step.id] = self.render(step)
                elif action.do == "replay":
                    if step.id not in self.frozen:
                        raise MissingValue(step.id)
                    self._send(step, self.frozen[step.id], action, step.actor)
                elif action.do == "race":
                    self._race(step, action)
                else:
                    if action.do == "fresh":
                        self._fresh_login(step.actor)
                    who = action.actor or step.actor
                    request = self.render(step, who, anonymous=action.do == "anon")
                    self._send(step, request, action, "nadie" if action.do == "anon" else who)
        except MissingValue as missing:
            self.broken = str(missing)
        return self

    def hide(self, text: str) -> str:
        """El mismo texto, sin las claves y credenciales de este mundo."""
        return Hider(self.secrets)(text)

    @property
    def shots(self) -> list[Exchange]:
        """Las respuestas que deciden el experimento."""
        return [exchange for exchange in self.log if exchange.shot]
