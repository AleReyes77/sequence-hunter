"""El escenario se lee bien y rechaza lo que está mal escrito."""

from __future__ import annotations

import unittest

from sequence_hunter.model import ScenarioError, Step, parse
from tests.helpers import BASE


def minimal(**extra: object) -> dict:
    return {"name": "x", "target": "http://127.0.0.1:1", "actors": {"ana": {}},
            "steps": [{"id": "a", "actor": "ana", "request": "GET /x"}], **extra}


class TestModel(unittest.TestCase):
    def test_real_scenario_parses(self) -> None:
        self.assertEqual("ana", BASE.steps[0].actor)
        self.assertTrue(BASE.events)

    def test_flow_leaves_out_events(self) -> None:
        self.assertNotIn("cambiar-rol", BASE.flow)
        self.assertIn("ver-informe", BASE.flow)

    def test_rejects_unknown_actor(self) -> None:
        with self.assertRaises(ScenarioError):
            parse(minimal(steps=[{"id": "a", "actor": "zzz", "request": "GET /x"}]))

    def test_rejects_dangling_reference(self) -> None:
        with self.assertRaises(ScenarioError):
            parse(minimal(steps=[{"id": "a", "actor": "ana", "request": "GET /x", "requires": ["ghost"]}]))

    def test_rejects_duplicate_ids(self) -> None:
        with self.assertRaises(ScenarioError):
            parse(minimal(steps=[{"id": "a", "actor": "ana", "request": "GET /x"},
                                 {"id": "a", "actor": "ana", "request": "GET /y"}]))

    def test_rejects_absolute_url_in_path(self) -> None:
        with self.assertRaises(ScenarioError):
            parse(minimal(steps=[{"id": "a", "actor": "ana", "request": "GET http://evil/x"}]))

    def test_variables_are_detected(self) -> None:
        step = Step(id="a", actor="ana", method="GET", path="/u/${id}", label="")
        self.assertEqual({"id"}, step.variables())

    def test_safe_only_for_reads(self) -> None:
        self.assertTrue(BASE.step("ver-perfil").safe)
        self.assertFalse(BASE.step("pagar").safe)
