"""El juez traduce respuestas a decisiones y no confunde el ruido con cambios."""

from __future__ import annotations

import unittest

from sequence_hunter.client import Response
from sequence_hunter.compare import ALLOW, DENY, OTHER, decide, difference, extract, similarity


def answer(status: int, body: str = "", location: str = "") -> Response:
    headers = (("Location", location),) if location else ()
    return Response(status, headers, body.encode())


class TestCompare(unittest.TestCase):
    def test_success_allows(self) -> None:
        self.assertEqual(ALLOW, decide(answer(200, '{"ok": true}')))

    def test_forbidden_denies(self) -> None:
        self.assertEqual(DENY, decide(answer(403, "no")))

    def test_json_error_body_denies_even_with_200(self) -> None:
        self.assertEqual(DENY, decide(answer(200, '{"error": "nel"}')))

    def test_redirect_to_login_denies(self) -> None:
        self.assertEqual(DENY, decide(answer(302, location="/login")))
        self.assertEqual(OTHER, decide(answer(302, location="/home")))

    def test_same_as_anonymous_is_denial(self) -> None:
        page = answer(200, "<h1>Entra</h1>")
        self.assertEqual(DENY, decide(page, anonymous=answer(200, "<h1>Entra</h1>")))

    def test_similarity_ignores_dates_and_ids(self) -> None:
        one = answer(200, '{"at": "2026-01-01T00:00:00Z", "name": "Ana"}')
        two = answer(200, '{"at": "2027-09-09T12:00:00Z", "name": "Ana"}')
        self.assertEqual(1.0, similarity(one, two))

    def test_difference_lists_changed_fields(self) -> None:
        changes = difference(answer(200, '{"role": "analista"}'), answer(200, '{"role": "lector"}'))
        self.assertEqual([{"field": "role", "before": "analista", "after": "lector"}], changes)

    def test_extract_reads_json_and_headers(self) -> None:
        self.assertEqual("abc", extract("json:token", answer(200, '{"token": "abc"}')))
        self.assertEqual("/next", extract("header:Location", answer(302, location="/next")))
