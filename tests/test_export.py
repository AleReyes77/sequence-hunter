"""Cada formato de salida sale bien formado y los programas de repetición no llevan claves."""

from __future__ import annotations

import json
import unittest
import xml.etree.ElementTree as ElementTree

from sequence_hunter.export import to_junit, to_markdown, to_repro, to_sarif
from tests.helpers import BASE, hunt


class TestExport(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = hunt(fixed=False)

    def test_sarif_is_valid_json_with_results(self) -> None:
        sarif = json.loads(to_sarif(self.report))
        self.assertEqual("2.1.0", sarif["version"])
        self.assertTrue(sarif["runs"][0]["results"])

    def test_junit_is_valid_xml(self) -> None:
        tree = ElementTree.fromstring(to_junit(self.report))
        self.assertEqual(len(self.report["findings"]), int(tree.get("failures")))

    def test_markdown_mentions_every_finding(self) -> None:
        text = to_markdown(self.report)
        for item in self.report["findings"]:
            self.assertIn(item["title"], text)

    def test_repro_has_no_passwords(self) -> None:
        for item in self.report["findings"]:
            program = to_repro(item, BASE)
            self.assertNotIn("practica", program)
            self.assertIn("SH_", program)
