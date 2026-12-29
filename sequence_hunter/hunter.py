"""El detector: hace los experimentos, descarta falsas alarmas y reduce cada fallo a lo mínimo."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import asdict
from datetime import UTC, datetime

from . import __version__
from .client import Client, Exchange, Response
from .compare import ALLOW, DENY, decide, difference, similarity
from .evidence import pack
from .model import REVOKING, Scenario, ScenarioError
from .player import Action, World
from .rules import RULES
from .variations import Experiment, arrange, control, plan, possible_orders


class Hunter:
    def __init__(self, scenario: Scenario, client: Client, depth: int = 2, tries: int = 3,
                 notify: Callable[[dict], None] = lambda event: None) -> None:
        self.scenario, self.client = scenario, client
        self.depth, self.tries, self.notify = depth, tries, notify
        self.anonymous: dict[str, Response] = {}
        self.public: set[str] = set()
        self.hits: set[Experiment] = set()
        self.single: dict[str, float] = {}
        self.stats = {"experiments": 0, "not_applicable": 0, "worlds": 0}

    # ---- piezas básicas ---------------------------------------------------

    def play(self, actions: list[Action]) -> World:
        self.stats["worlds"] += 1
        return World(self.scenario, self.client).play(actions)

    def verdict(self, exchange: Exchange) -> str:
        return decide(exchange.response, self.anonymous.get(exchange.step))

    def baseline(self) -> None:
        """Comprueba que el recorrido normal funciona y averigua qué acciones son públicas."""
        flow = self.scenario.flow
        world = self.play([Action("step", name) for name in flow])
        if world.broken:
            raise ScenarioError(f"el recorrido normal necesita «{world.broken}» y ningún paso lo entrega")
        for exchange in world.log:
            if self.verdict(exchange) != ALLOW:
                raise ScenarioError(f"el recorrido normal falla en «{exchange.step}»: respondió "
                                    f"{exchange.response.status or exchange.response.text}")
        for name in flow:
            if self.scenario.step(name).login:
                continue
            shot = self.play(control(Experiment("stale", name), self.scenario, flow, "anon")).shots
            if shot and decide(shot[0].response) == ALLOW:
                self.public.add(name)
            elif shot:
                self.anonymous[name] = shot[0].response

    # ---- un experimento ---------------------------------------------------

    def attempt(self, exp: Experiment, flow: list[str]) -> World | None:
        """Hace el experimento. Devuelve el mundo solo si el servidor permitió lo que no debía."""
        world = self.play(arrange(exp, self.scenario, flow))
        if world.broken or world.refused or not world.shots:
            self.stats["not_applicable"] += 1
            return None
        if exp.kind in ("repeat", "race"):
            return world if self._happened_twice(exp, world) else None
        if self.verdict(world.shots[-1]) != ALLOW:
            return None
        if exp.kind == "stale" and not self._revokes(exp.chain):
            twin = self.play(control(exp, self.scenario, flow, "fresh"))
            if twin.broken or not twin.shots or self.verdict(twin.shots[-1]) != DENY:
                return None
        return world

    def _revokes(self, chain: tuple[str, ...]) -> bool:
        return any(self.scenario.step(name).event.type in REVOKING for name in chain)

    def _happened_twice(self, exp: Experiment, world: World) -> bool:
        allowed = sum(self.verdict(shot) == ALLOW for shot in world.shots)
        if not self.scenario.step(exp.probe).effect:
            return allowed > 1
        if exp.kind == "repeat":
            before, first, second = world.seen
            self.single[exp.probe] = first - before
            return first != before and second != first
        before, after = world.seen
        return allowed > 1 and abs(after - before) > abs(self.single.get(exp.probe, 0))

    def shrink(self, exp: Experiment, flow: list[str]) -> list[str]:
        """Quita un paso cada vez. Si el fallo sigue ahí, ese paso sobraba."""
        for name in reversed(list(flow)):
            smaller = [other for other in flow if other != name]
            if self.attempt(exp, smaller):
                flow = smaller
        return flow

    # ---- la caza completa -------------------------------------------------

    def run(self) -> dict:
        started, clock = datetime.now(UTC), time.perf_counter()
        self.notify({"type": "phase", "text": "Comprobando el recorrido normal"})
        self.baseline()
        self.notify({"type": "phase", "text": "Probando otros órdenes"})
        trials: list[dict] = []
        for exp in plan(self.scenario, self.depth, self.hits, self.public):
            self.stats["experiments"] += 1
            world = self.attempt(exp, self.scenario.flow)
            if world:
                self.hits.add(exp)
            trials.append({**asdict(exp), "chain": list(exp.chain), "hit": bool(world)})
            self.notify({"type": "trial", **trials[-1]})
        groups = self._group()
        findings = []
        for key, members in groups.items():
            self.notify({"type": "phase", "text": f"Confirmando y reduciendo: {RULES[key[0]].title}"})
            findings.append(self._finding(key, members))
        findings.sort(key=lambda item: (item["severity"] != "crítica", item["rule"], item["where"]))
        self.notify({"type": "phase", "text": "Comparando personas y roles"})
        table = self.matrix()
        return {
            "tool": "sequence-hunter", "version": __version__, "scenario": self.scenario.name,
            "target": self.scenario.target, "started": started.isoformat(timespec="seconds"),
            "seconds": round(time.perf_counter() - clock, 1), "depth": self.depth,
            "stats": {**self.stats, "requests": self.client.scope.spent,
                      "possible_orders": possible_orders(self.scenario)},
            "public": sorted(self.public),
            "actors": {name: data.get("role", "") for name, data in self.scenario.actors.items()},
            "steps": [self._describe(step.id) for step in self.scenario.steps],
            "findings": findings, "matrix": table, "trials": trials,
        }

    def _describe(self, name: str) -> dict:
        step = self.scenario.step(name)
        return {"id": step.id, "actor": step.actor, "label": step.label, "request": f"{step.method} {step.path}",
                "login": step.login, "event": step.event.type if step.event else None,
                "subject": step.event.subject if step.event else None}

    # ---- de aciertos sueltos a hallazgos ----------------------------------

    def _rule(self, exp: Experiment) -> str:
        if exp.kind != "stale":
            return {"skip": "SH-04", "undo": "SH-05", "repeat": "SH-06", "race": "SH-07", "cross": "SH-08"}[exp.kind]
        if not self._revokes(exp.chain):
            return "SH-02"
        return "SH-03" if len(exp.chain) > 1 else "SH-01"

    def _group(self) -> dict[tuple[str, str], list[Experiment]]:
        """Junta los aciertos que comparten causa.

        Si tras un evento falla todo lo que se probó, la causa es el evento.
        Si solo falla una acción, la causa está en esa acción.
        """
        stale = [hit for hit in self.hits if hit.kind == "stale"]
        tested = {step.id for step in self.scenario.steps
                  if not step.login and not step.event and step.id not in self.public}
        place = {step.id: number for number, step in enumerate(self.scenario.steps)}
        groups: dict[tuple[str, str], list[Experiment]] = {}
        for hit in sorted(self.hits, key=lambda h: (len(h.chain), h.mode != "warm", place[h.probe],
                                                    [place[name] for name in h.chain], h.actor or "")):
            rule, where = self._rule(hit), hit.probe
            if rule == "SH-03":
                where = hit.chain[-1]
            elif rule == "SH-01" and len(tested) > 1:
                same_actor = {name for name in tested
                              if self.scenario.step(name).actor == self.scenario.step(hit.probe).actor}
                if same_actor <= {other.probe for other in stale if other.chain == hit.chain}:
                    where = hit.chain[0]
            groups.setdefault((rule, where), []).append(hit)
        return groups

    def _finding(self, key: tuple[str, str], members: list[Experiment]) -> dict:
        rule, exp = RULES[key[0]], members[0]
        flow = self.shrink(exp, self.scenario.flow)
        worlds = [world for _ in range(self.tries) if (world := self.attempt(exp, flow))]
        proof = worlds[-1] if worlds else self.attempt(exp, self.scenario.flow)
        if proof is None:
            proof = self.play(arrange(exp, self.scenario, flow))
        actions = arrange(exp, self.scenario, flow)
        readings = self._readings(exp, flow, proof)
        probe = self.scenario.step(exp.probe)
        return {
            "id": f"{rule.id}-{key[1]}", "rule": rule.id, "title": rule.title, "severity": rule.severity,
            "cwe": rule.cwe, "where": key[1],
            "where_label": self.scenario.step(key[1]).label, "probe": exp.probe,
            "endpoint": f"{probe.method} {probe.path}",
            "summary": self._summary(exp), "cause": self._cause(key, members), "expected": rule.expected,
            "fix": rule.fix, "confirmed": len(worlds), "tries": self.tries,
            "chains": sorted({" + ".join(self.scenario.step(n).label for n in m.chain) for m in members if m.chain}),
            "affected": sorted({self.scenario.step(member.probe).label for member in members}),
            "actors": sorted({member.actor for member in members if member.actor}),
            "original_steps": len(self.scenario.flow), "minimal_steps": len(actions),
            "actions": [{"do": a.do, "step": a.step, "actor": a.actor, "times": a.times, "shot": a.shot}
                        for a in actions],
            "omitted": exp.chain[0] if exp.kind == "skip" else None, "kind": exp.kind,
            "readings": readings, "seen": proof.seen, "single": self.single.get(exp.probe, 0),
            "experiment": {**asdict(exp), "chain": list(exp.chain)}, "flow": flow,
            "evidence": pack(proof, self.verdict),
        }

    def _summary(self, exp: Experiment) -> str:
        label = f"«{self.scenario.step(exp.probe).label}»"
        chain = " y después ".join(f"«{self.scenario.step(name).label}»" for name in exp.chain)
        return {
            "stale": f"Tras {chain}, la petición vieja de {label} todavía funciona.",
            "skip": f"{label} funciona sin haber hecho antes {chain}.",
            "undo": f"Tras {chain}, {label} sigue funcionando.",
            "repeat": f"{label} tiene efecto otra vez al repetir la misma petición.",
            "race": f"Al enviar {label} varias veces en el mismo instante, cuenta más de una vez.",
            "cross": f"{(exp.actor or '').capitalize()} puede hacer {label}"
                     + (f" después de {chain}." if chain else "."),
        }[exp.kind]

    def _cause(self, key: tuple[str, str], members: list[Experiment]) -> str:
        """Compara variantes parecidas para señalar dónde está el error."""
        rule, where = key
        first = members[0]
        modes = {m.mode for m in members if m.chain == first.chain and m.probe == first.probe}
        if rule == "SH-01" and self.scenario.step(where).event:
            return "Falla en todas las acciones probadas: el evento no cierra las sesiones que ya estaban abiertas."
        if rule == "SH-01":
            return "Otras acciones sí rechazan la petición vieja. Solo esta olvida comprobar si la sesión sigue viva."
        if rule == "SH-02" and modes == {"warm"}:
            return ("Solo falla si la acción se usó antes del cambio. Es la señal de una caché: "
                    "se guardó la primera decisión y se repite.")
        if rule == "SH-02":
            return ("Falla aunque la acción nunca se haya usado antes. El permiso viaja dentro de la credencial "
                    "y nadie vuelve a consultarlo.")
        if rule == "SH-03":
            chain = members[0].chain
            backwards = any(hit.chain == chain[::-1] and hit.probe == members[0].probe for hit in self.hits)
            tail = "." if backwards else ", y en el orden contrario tampoco."
            return ("Por separado, ninguno de estos eventos lo provoca" + tail
                    + " El último evento borra la revocación.")
        if rule == "SH-08" and members[0].chain:
            return ("Antes del evento el acceso se rechaza. "
                    "El control de dueño se pierde al cambiar el estado del objeto.")
        return {"SH-04": "El servidor no comprueba el paso previo: confía en que la pantalla lo impida.",
                "SH-05": "Sin el requisito se rechaza, pero al deshacerlo queda un rastro que todavía cuenta.",
                "SH-06": "El servidor no anota que la acción ya se hizo.",
                "SH-07": "Una repetición tranquila se rechaza. Entre comprobar y guardar hay un hueco de tiempo.",
                "SH-08": "El servidor no comprueba quién es el dueño."}[rule]

    def replay(self, finding: dict) -> dict:
        """Repite un hallazgo guardado para saber si ya se corrigió."""
        self.baseline()
        exp = Experiment(**{**finding["experiment"], "chain": tuple(finding["experiment"]["chain"])})
        self.single[exp.probe] = finding["single"]
        world = self.attempt(exp, finding["flow"])
        shown = world or self.play(arrange(exp, self.scenario, finding["flow"]))
        return {"id": finding["id"], "open": bool(world), "evidence": pack(shown, self.verdict),
                "readings": self._readings(exp, finding["flow"], shown) if shown.shots else []}

    # ---- las lecturas que prueban el fallo --------------------------------

    def _readings(self, exp: Experiment, flow: list[str], proof: World) -> list[dict]:
        """Pone lado a lado el fallo y sus controles."""
        def look(title: str, exchange: Exchange | None, expected: str) -> dict | None:
            if exchange is None:
                return None
            return {"title": title, "decision": self.verdict(exchange), "status": exchange.response.status,
                    "expected": expected, "body": proof.hide(exchange.response.text[:600]),
                    "ms": round(exchange.response.ms, 1)}

        def shot(kind: Experiment, do: str) -> Exchange | None:
            world = self.play(control(kind, self.scenario, flow, do))
            for secret, name in world.secrets.items():
                proof.secrets.setdefault(secret, name)
            return world.shots[-1] if world.shots else None

        last, plain = proof.shots[-1], Experiment("stale", exp.probe)
        nobody = look("Sin credencial", shot(plain, "anon"), DENY)
        if exp.kind == "stale":
            before = shot(plain, "fresh")
            rows = [look("Antes del cambio", before, ALLOW), nobody,
                    look("Sesión nueva", shot(exp, "fresh"), "referencia"), look("Petición vieja", last, DENY)]
            if before:
                rows[-1]["same"] = round(similarity(before.response, last.response) * 100)
                rows[-1]["changes"] = [{**change, "before": proof.hide(str(change["before"])),
                                        "after": proof.hide(str(change["after"]))}
                                       for change in difference(before.response, last.response)[:8]]
        elif exp.kind == "cross":
            rows = [look("Su dueño", shot(plain, "fresh"), ALLOW), nobody]
            if exp.chain:
                early = self.play(arrange(Experiment("cross", exp.probe, actor=exp.actor), self.scenario, flow))
                rows.append(look(f"{exp.actor.capitalize()}, antes", early.shots[-1] if early.shots else None, DENY))
            rows.append(look(f"{exp.actor.capitalize()}, después" if exp.chain else exp.actor.capitalize(), last, DENY))
        elif exp.kind in ("repeat", "race"):
            rows = [nobody, look("Primera vez" if exp.kind == "repeat" else "Primera copia", proof.shots[0], ALLOW),
                    look("Segunda vez" if exp.kind == "repeat" else "Última copia", last, "sin efecto")]
        else:
            title = "Sin el requisito" if exp.kind == "skip" else "Tras deshacerlo"
            normal = self.play([Action("step", name) for name in self.scenario.flow])
            done = next((e for e in normal.log if e.step == exp.probe), None)
            rows = [look("Con el requisito", done, ALLOW), nobody, look(title, last, DENY)]
        return [row for row in rows if row]

    # ---- comparador entre personas y roles --------------------------------

    def matrix(self) -> list[dict]:
        """Qué puede leer cada persona, en el recorrido normal y después de cada evento."""
        reads = [s for s in self.scenario.steps if s.safe and not s.login and not s.event]
        people = [name for name in self.scenario.actors if self.scenario.logins(name)]
        tables, normal = [], {}
        for event in [None, *self.scenario.events]:
            head = [Action("step", name) for name in self.scenario.flow] + ([Action("step", event.id)] if event else [])
            shots = [Action("as", step.id, actor=name, shot=True) for step in reads for name in people]
            world = self.play(head + shots)
            cells = {f"{shot.step}/{shot.actor}": self.verdict(shot) for shot in world.shots}
            normal = normal or cells
            tables.append({"after": event.label if event else "Recorrido normal", "cells": cells,
                           "changed": [key for key in cells if cells[key] != normal.get(key)]})
        return tables
