"""El generador: de una secuencia normal saca los órdenes en que un permiso debería perderse."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from itertools import permutations
from math import factorial

from .model import PERMISSION, REVOKING, Scenario
from .player import Action

RACERS = 8


@dataclass(frozen=True)
class Experiment:
    """Una pregunta concreta. kind: stale, skip, undo, repeat, race o cross."""
    kind: str
    probe: str
    chain: tuple[str, ...] = ()
    mode: str = "cold"
    actor: str | None = None


def dependents(scenario: Scenario, flow: list[str], step_id: str) -> set[str]:
    """El paso y todo lo que no puede existir sin él, porque usa sus datos o lo requiere."""
    gone, given = {step_id}, set()
    if not scenario.step(step_id).login:
        given = set(scenario.step(step_id).capture)
    for name in flow:
        step = scenario.step(name)
        if name not in gone and (gone & set(step.requires) or given & step.variables()):
            gone.add(name)
            given |= set(step.capture)
    return gone


def _steps(names: list[str]) -> list[Action]:
    return [Action("step", name) for name in names]


def arrange(exp: Experiment, scenario: Scenario, flow: list[str]) -> list[Action]:
    """Escribe la secuencia del experimento, acción por acción."""
    probe = scenario.step(exp.probe)
    gone = dependents(scenario, flow, exp.probe)
    lean = [name for name in flow if name not in gone]
    if exp.kind == "stale":
        if exp.mode == "warm":
            head = _steps(flow)
        else:
            head = [Action("freeze" if name == exp.probe else "step", name)
                    for name in flow if name == exp.probe or name not in gone]
        return head + _steps(list(exp.chain)) + [Action("replay", exp.probe, shot=True)]
    if exp.kind == "skip":
        without = dependents(scenario, flow, exp.chain[0]) | gone
        return _steps([name for name in flow if name not in without]) + [Action("step", exp.probe, shot=True)]
    if exp.kind == "undo":
        return _steps(lean) + _steps(list(exp.chain)) + [Action("step", exp.probe, shot=True)]
    if exp.kind == "cross":
        head = _steps(flow if probe.safe else lean)
        return head + _steps(list(exp.chain)) + [Action("as", exp.probe, actor=exp.actor, shot=True)]
    look = [Action("observe", probe.effect["step"], actor=probe.effect["read"])] if probe.effect else []
    if exp.kind == "repeat":
        shots = [Action("step", exp.probe, shot=True), *look, Action("replay", exp.probe, shot=True)]
    else:
        shots = [Action("race", exp.probe, times=RACERS, shot=True)]
    return _steps(lean) + look + shots + look


def control(exp: Experiment, scenario: Scenario, flow: list[str], do: str) -> list[Action]:
    """El mismo mundo, pero la última acción la hace otro: una sesión nueva o un desconocido."""
    gone = set() if scenario.step(exp.probe).safe else dependents(scenario, flow, exp.probe)
    head = _steps([name for name in flow if name not in gone])
    return head + _steps(list(exp.chain)) + [Action(do, exp.probe, shot=True)]


def _inside(short: tuple[str, ...], long: tuple[str, ...]) -> bool:
    """¿Está la cadena corta dentro de la larga, en el mismo orden?"""
    rest = iter(long)
    return all(name in rest for name in short)


def plan(scenario: Scenario, depth: int, hits: set[Experiment], public: set[str]) -> Iterator[Experiment]:
    """Entrega los experimentos de lo simple a lo complejo.

    Mira los hallazgos ya hechos (hits) mientras avanza: si una cadena corta ya falla,
    no gasta peticiones en las largas que la contienen.
    """
    probes = [step for step in scenario.steps if not step.login and not step.event and step.id not in public]
    for size in range(1, depth + 1):
        for step in probes:
            own = [e.id for e in scenario.events if e.event.subject == step.actor
                   and e.event.type in REVOKING | PERMISSION]
            for chain in permutations(own, size):
                modes = ("warm", "cold") if step.safe and size == 1 else ("warm",) if step.safe else ("cold",)
                for mode in modes:
                    known = (h for h in hits if h.kind == "stale" and h.probe == step.id and h.chain != chain)
                    if not any(_inside(h.chain, chain) for h in known):
                        yield Experiment("stale", step.id, chain, mode)
    for step in probes:
        for needed in step.requires:
            skip = Experiment("skip", step.id, (needed,))
            yield skip
            for event in scenario.events:
                if event.event.type == "undo" and event.event.of == needed and skip not in hits:
                    yield Experiment("undo", step.id, (event.id,))
    for step in probes:
        if step.once:
            repeat = Experiment("repeat", step.id)
            yield repeat
            if repeat not in hits:
                yield Experiment("race", step.id)
    for step in probes:
        strangers = [name for name in scenario.actors if name not in step.only and scenario.logins(name)]
        for actor in strangers if step.only else ():
            plain = Experiment("cross", step.id, actor=actor)
            yield plain
            for event in scenario.events:
                if plain not in hits and event.event.type != "undo" and actor not in event.event.grants:
                    yield Experiment("cross", step.id, (event.id,), actor=actor)


def possible_orders(scenario: Scenario) -> int:
    """Cuántos órdenes existen si se mezclan todos los pasos. Sirve para medir lo que se ahorra."""
    return factorial(len(scenario.steps))
