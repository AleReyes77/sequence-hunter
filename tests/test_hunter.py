"""La prueba grande: el detector encuentra los diez fallos y no inventa ninguno."""

from __future__ import annotations

import json
import unittest

from tests.helpers import ROOT, hunt


class TestHunter(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vulnerable = hunt(fixed=False)
        cls.fixed = hunt(fixed=True)
        cls.truth = json.loads((ROOT / "lab/truth.json").read_text(encoding="utf-8"))

    def found(self, run: dict) -> set[tuple[str, str]]:
        return {(item["rule"], item["where"]) for item in run["findings"]}

    def test_finds_every_planted_bug(self) -> None:
        expected = {(bug["rule"], bug["where"]) for bug in self.truth}
        self.assertEqual(expected, self.found(self.vulnerable))

    def test_no_false_alarms_on_fixed_app(self) -> None:
        self.assertEqual([], self.fixed["findings"])

    def test_every_finding_was_confirmed(self) -> None:
        for item in self.vulnerable["findings"]:
            self.assertGreaterEqual(item["confirmed"], 1, item["id"])

    def test_minimises_the_sequence(self) -> None:
        for item in self.vulnerable["findings"]:
            self.assertLessEqual(item["minimal_steps"], item["original_steps"], item["id"])

    def test_critical_bug_needs_two_events_in_order(self) -> None:
        revived = next(item for item in self.vulnerable["findings"] if item["rule"] == "SH-03")
        self.assertEqual("crítica", revived["severity"])
        self.assertTrue(revived["chains"])

    def test_readings_show_denial_without_credentials(self) -> None:
        for item in self.vulnerable["findings"]:
            anon = [row for row in item["readings"] if row["title"] == "Sin credencial"]
            self.assertTrue(all(row["decision"] == "niega" for row in anon), item["id"])

    def test_cheaper_than_brute_force(self) -> None:
        stats = self.vulnerable["stats"]
        self.assertLess(stats["requests"], stats["possible_orders"])
        self.assertLess(stats["experiments"], 1000)


if __name__ == "__main__":
    unittest.main()
