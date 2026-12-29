"""Leer Burp y HAR, y convertir tráfico grabado en un escenario con eventos."""

from __future__ import annotations

import base64
import json
import unittest

from sequence_hunter.capture import CaptureError, from_burp, from_har, read_capture
from sequence_hunter.draft import to_scenario


def enc(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def burp_item(url: str, method: str, request: str, response: str) -> str:
    return (f'<item><url>{url}</url><method>{method}</method>'
            f'<request base64="true">{enc(request)}</request>'
            f'<response base64="true">{enc(response)}</response></item>')


LOGIN_REQUEST = ("POST /api/login HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"
                 '{"user": "ana", "password": "x"}')
LOGIN_RESPONSE = ('HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n'
                  '{"token": "abcdefabcdef"}')
SAMPLE_BURP = ("<items>"
               + burp_item("http://t.test/api/login", "POST", LOGIN_REQUEST, LOGIN_RESPONSE)
               + burp_item("http://t.test/api/me", "GET",
                           "GET /api/me HTTP/1.1\r\nAuthorization: Bearer abcdefabcdef\r\n\r\n",
                           'HTTP/1.1 200 OK\r\n\r\n{"user": "ana"}')
               + "</items>")


class TestCapture(unittest.TestCase):
    def test_reads_burp(self) -> None:
        items = from_burp(SAMPLE_BURP)
        self.assertEqual("http://t.test", items[0][0])
        self.assertEqual("POST", items[0][1].request.method)

    def test_reads_har(self) -> None:
        har = {"log": {"entries": [{"request": {"method": "GET", "url": "http://t.test/x", "headers": []},
                                    "response": {"status": 200, "headers": [], "content": {"text": "ok"}}}]}}
        items = from_har(json.dumps(har))
        self.assertEqual(200, items[0][1].response.status)

    def test_detects_format(self) -> None:
        self.assertTrue(read_capture(SAMPLE_BURP))

    def test_login_becomes_actor_and_token(self) -> None:
        scenario = to_scenario(read_capture(SAMPLE_BURP))
        self.assertIn("ana", scenario["actors"])
        login = scenario["steps"][0]
        self.assertTrue(login["login"])
        self.assertEqual("json:token", login["capture"]["token"])

    def test_authorization_header_uses_captured_token(self) -> None:
        scenario = to_scenario(read_capture(SAMPLE_BURP))
        self.assertEqual("Bearer ${token}", scenario["actors"]["ana"]["headers"]["Authorization"])

    def test_rejects_xml_entities(self) -> None:
        with self.assertRaises(CaptureError):
            from_burp('<!DOCTYPE x [<!ENTITY a "b">]><items></items>')
