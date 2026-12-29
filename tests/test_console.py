"""La consola rechaza a otras páginas web y acepta las órdenes propias."""

from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request

from sequence_hunter.console import Console, samples, serve
from tests.helpers import ROOT, free_port, open_lab


class TestConsole(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.lab, _ = open_lab()
        cls.lab_fixed, _ = open_lab(fixed=True)
        port = free_port()
        cls.base = f"http://127.0.0.1:{port}"
        lab_port = int(cls.lab.server_address[1])
        console = Console(ROOT / "tests/.data", {"boveda": list(samples(lab_port, lab_port).values())[0]})
        cls.server = serve(console, port)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.lab.shutdown()
        cls.lab_fixed.shutdown()

    def get(self, path: str, headers: dict | None = None):
        request = urllib.request.Request(self.base + path, headers=headers or {})
        return urllib.request.urlopen(request, timeout=5)

    def test_serves_the_page(self) -> None:
        self.assertIn(b"Sequence Hunter", self.get("/").read())

    def test_state_is_json(self) -> None:
        self.assertIn("samples", json.loads(self.get("/api/state").read()))

    def test_rejects_other_origins(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.get("/api/state", {"Origin": "http://evil.example"})
        self.assertEqual(403, caught.exception.code)

    def test_post_needs_own_header(self) -> None:
        request = urllib.request.Request(self.base + "/api/hunt", b"{}", method="POST")
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(request, timeout=5)
        self.assertEqual(403, caught.exception.code)
