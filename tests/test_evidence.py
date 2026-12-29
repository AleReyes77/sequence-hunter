"""La evidencia oculta las claves y delata cualquier cambio posterior."""

from __future__ import annotations

import unittest

from sequence_hunter.client import Exchange, Request, Response
from sequence_hunter.evidence import Hider, pack, verify


class FakeWorld:
    def __init__(self) -> None:
        self.hide = Hider({"secreto-de-ana-123": "token de ana"})
        self.log = [Exchange("a", "ana", "step",
                             Request("GET", "/x", (("Authorization", "Bearer secreto-de-ana-123"),)),
                             Response(200, (), b'{"user": "ana"}'), shot=True)]


class TestEvidence(unittest.TestCase):
    def setUp(self) -> None:
        self.records = pack(FakeWorld(), lambda exchange: "permite")

    def test_secret_is_hidden(self) -> None:
        text = self.records[0]["request"]
        self.assertNotIn("secreto-de-ana-123", text)
        self.assertIn("token de ana", text)

    def test_chain_verifies(self) -> None:
        self.assertIsNone(verify(self.records))

    def test_tampering_is_caught(self) -> None:
        self.records[0]["status"] = 403
        self.assertEqual(1, verify(self.records))

    def test_same_secret_same_label(self) -> None:
        hide = Hider({"abcdefgh1": "x", "zyxwvut2": "y"})
        self.assertEqual(hide("abcdefgh1 abcdefgh1"), hide("abcdefgh1") + " " + hide("abcdefgh1"))
