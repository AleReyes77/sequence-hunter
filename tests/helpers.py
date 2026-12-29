"""Piezas comunes a las pruebas: abre un laboratorio en un puerto libre y lo cierra al final."""

from __future__ import annotations

import dataclasses
import socket
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from lab import app as lab  # noqa: E402
from sequence_hunter.client import Client  # noqa: E402
from sequence_hunter.hunter import Hunter  # noqa: E402
from sequence_hunter.model import load  # noqa: E402
from sequence_hunter.scope import Scope  # noqa: E402

BASE = load(ROOT / "lab/scenario.json")


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def open_lab(fixed: bool = False):
    port = free_port()
    server = lab.start(port, fixed)
    scenario = dataclasses.replace(BASE, target=f"http://127.0.0.1:{port}")
    return server, scenario


def hunt(fixed: bool = False, depth: int = 2) -> dict:
    server, scenario = open_lab(fixed)
    try:
        return Hunter(scenario, Client(scenario.target, Scope()), depth).run()
    finally:
        server.shutdown()
