"""El límite de alcance: lo local pasa, lo remoto exige permiso escrito y vigente."""

from __future__ import annotations

import unittest

from sequence_hunter.scope import Scope, ScopeError, is_loopback


class TestScope(unittest.TestCase):
    def test_loopback_is_recognised(self) -> None:
        self.assertTrue(is_loopback("127.0.0.1"))
        self.assertTrue(is_loopback("localhost"))
        self.assertFalse(is_loopback("example.com"))

    def test_local_always_allowed(self) -> None:
        Scope().check("http://127.0.0.1:8080/x")

    def test_remote_without_authorization_blocked(self) -> None:
        with self.assertRaises(ScopeError):
            Scope().check("https://example.com/x")

    def test_remote_needs_reference_and_future_date(self) -> None:
        with self.assertRaises(ScopeError):
            Scope({"hosts": ["example.com"], "until": "2020-01-01"}).check("https://example.com/x")
        Scope({"hosts": ["example.com"], "reference": "contrato-1", "until": "2999-01-01"}).check("https://example.com/x")

    def test_budget_runs_out(self) -> None:
        scope = Scope(budget=2)
        scope.spend()
        scope.spend()
        with self.assertRaises(ScopeError):
            scope.spend()
