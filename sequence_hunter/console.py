"""La consola: un servidor pequeño, solo para esta computadora, que maneja la interfaz."""

from __future__ import annotations

import dataclasses
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import __version__
from .capture import Recorder, read_capture
from .client import Client
from .draft import slug, to_scenario
from .export import FORMATS, NAMES, to_repro
from .hunter import Hunter
from .model import Scenario, load, parse
from .scope import Scope, is_loopback

WEB = Path(__file__).parent / "web"
FILES = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
         "/styles.css": ("styles.css", "text/css"), "/icon.svg": ("icon.svg", "image/svg+xml")}
POLICY = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
          "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
MAX_UPLOAD = 30_000_000


class Console:
    """Lo que la consola recuerda mientras está abierta."""

    def __init__(self, folder: Path, samples: dict[str, Scenario], proxy: str | None = None,
                 mirror_port: int = 5623) -> None:
        self.folder, self.samples, self.proxy, self.mirror_port = folder, samples, proxy, mirror_port
        self.lock = threading.Lock()
        self.events: list[dict] = []
        self.running = False
        self.run: dict | None = None
        self.scenario: Scenario | None = None
        self.recorder: Recorder | None = None

    # ---- escenarios -------------------------------------------------------

    def _path(self, name: str) -> Path:
        return self.folder / f"{slug(name)}.json"

    def scenario_text(self, name: str) -> dict:
        if name in self.samples:
            data = json.loads((Path(__file__).parent.parent / "lab/scenario.json").read_text(encoding="utf-8"))
            return {**data, "target": self.samples[name].target, "name": self.samples[name].name}
        return json.loads(self._path(name).read_text(encoding="utf-8"))

    def find(self, name: str) -> Scenario:
        return self.samples.get(name) or load(self._path(name))

    def save(self, data: dict) -> str:
        """Guarda un escenario propio después de comprobar que está bien escrito."""
        parse(data)
        name = slug(str(data.get("name", "")))
        if name in self.samples:
            name += "-copia"
        self.folder.mkdir(parents=True, exist_ok=True)
        self._path(name).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        return name

    def state(self) -> dict:
        mine = sorted(path.stem for path in self.folder.glob("*.json")) if self.folder.exists() else []
        return {"version": __version__, "running": self.running, "ready": bool(self.run),
                "samples": {key: value.name for key, value in self.samples.items()}, "mine": mine,
                "recording": self.recorder and {"address": self.recorder.address, "target": self.recorder.target,
                                                "count": len(self.recorder.items)}}

    # ---- cazar y repetir --------------------------------------------------

    def _hunter(self, scenario: Scenario, depth: int = 2) -> Hunter:
        client = Client(scenario.target, Scope(scenario.authorization), self.proxy)
        return Hunter(scenario, client, depth, notify=self.events.append)

    def hunt(self, name: str, depth: int) -> None:
        """Lanza la búsqueda por detrás. Solo puede haber una a la vez."""
        scenario = self.find(name)
        hunter = self._hunter(scenario, max(1, min(depth, 3)))
        with self.lock:
            if self.running:
                raise ValueError("ya hay una búsqueda en marcha")
            self.running, self.run, self.scenario = True, None, scenario
            self.events.clear()

        def work() -> None:
            try:
                self.run = hunter.run()
                self.events.append({"type": "done"})
            except Exception as error:  # el hilo no debe morir en silencio: se muestra en la pantalla
                self.events.append({"type": "failed", "text": str(error)})
            finally:
                self.running = False

        threading.Thread(target=work, daemon=True).start()

    def finding(self, finding_id: str) -> dict:
        found = next((f for f in (self.run or {}).get("findings", ()) if f["id"] == finding_id), None)
        if not found:
            raise ValueError("ese hallazgo no está en el último resultado")
        return found

    def replay(self, finding_id: str) -> dict:
        if self.running:
            raise ValueError("espera a que termine la búsqueda")
        hunter = self._hunter(self.scenario)
        hunter.notify = lambda event: None
        return hunter.replay(self.finding(finding_id))

    # ---- grabar e importar ------------------------------------------------

    def record(self, target: str | None) -> dict:
        if target:
            if self.recorder:
                raise ValueError("ya hay una grabación en marcha")
            self.recorder = Recorder(target, Scope(), self.mirror_port)
            return {"address": self.recorder.address}
        if not self.recorder:
            raise ValueError("no hay ninguna grabación en marcha")
        items, self.recorder = self.recorder.stop(), None
        return {"name": self.save(to_scenario(items))}


class Handler(BaseHTTPRequestHandler):
    console: Console
    protocol_version = "HTTP/1.1"

    def _reply(self, status: int, body: bytes, kind: str, name: str | None = None) -> None:
        self.send_response(status)
        for key, value in {"Content-Type": f"{kind}; charset=utf-8", "Content-Length": str(len(body)),
                           "Content-Security-Policy": POLICY, "X-Content-Type-Options": "nosniff",
                           "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"}.items():
            self.send_header(key, value)
        if name:
            self.send_header("Content-Disposition", f'attachment; filename="{name}"')
        self.end_headers()
        self.wfile.write(body)

    def _json(self, data: object, status: int = 200) -> None:
        self._reply(status, json.dumps(data, ensure_ascii=False).encode(), "application/json")

    def _trusted(self) -> bool:
        """Rechaza a otras páginas web: solo la propia consola puede dar órdenes."""
        host = self.headers.get("Host", "")
        if not is_loopback(urlsplit(f"//{host}").hostname or ""):
            return False
        origin = self.headers.get("Origin")
        if origin and origin != f"http://{host}":
            return False
        return self.command == "GET" or self.headers.get("X-Sequence-Hunter") == "1"

    def _serve(self) -> None:
        size = int(self.headers.get("Content-Length") or 0)
        if not self._trusted() or size > MAX_UPLOAD:
            self.close_connection = True
            return self._json({"error": "petición rechazada"}, 403)
        raw = self.rfile.read(size)
        url = urlsplit(self.path)
        try:
            if self.command == "GET":
                return self._get(url.path, {key: value[0] for key, value in parse_qs(url.query).items()})
            return self._json(self._post(url.path, raw))
        except (ValueError, KeyError, OSError) as error:
            return self._json({"error": str(error)}, 400)

    def _get(self, path: str, query: dict) -> None:
        console = self.console
        if path in FILES:
            name, kind = FILES[path]
            return self._reply(200, (WEB / name).read_bytes(), kind)
        if path == "/api/state":
            return self._json(console.state())
        if path == "/api/scenario":
            return self._json(console.scenario_text(query["name"]))
        if path == "/api/progress":
            start = int(query.get("since", 0))
            return self._json({"events": console.events[start:], "running": console.running})
        if path.startswith("/api/") and not console.run:
            return self._json({"error": "todavía no hay un resultado"}, 404)
        if path == "/api/run":
            return self._json(console.run)
        if path == "/api/export" and query.get("format") in FORMATS:
            kind, render = FORMATS[query["format"]]
            return self._reply(200, render(console.run).encode(), kind, NAMES[query["format"]])
        if path == "/api/repro":
            finding = console.finding(query["id"])
            return self._reply(200, to_repro(finding, console.scenario).encode(), "text/x-python",
                               f"repetir-{finding['id']}.py".encode("ascii", "ignore").decode())
        self._json({"error": "no existe"}, 404)

    def _post(self, path: str, raw: bytes) -> dict:
        console = self.console
        if path == "/api/import":
            items = read_capture(raw.decode("utf-8", "replace"))
            return {"name": console.save(to_scenario(items, "Secuencia importada"))}
        data = json.loads(raw or b"{}")
        if path == "/api/hunt":
            console.hunt(data["name"], int(data.get("depth", 2)))
            return {"started": True}
        if path == "/api/replay":
            return console.replay(data["id"])
        if path == "/api/scenario":
            return {"name": console.save(data)}
        if path == "/api/record":
            return console.record(data.get("target"))
        raise ValueError("no existe")

    do_GET = do_POST = _serve

    def log_message(self, *args: object) -> None:
        """La consola no escribe cada clic en la terminal."""


def samples(lab_port: int, fixed_port: int) -> dict[str, Scenario]:
    """Los dos laboratorios de práctica: el que falla y el corregido."""
    base = load(Path(__file__).parent.parent / "lab/scenario.json")
    return {"boveda": dataclasses.replace(base, name="Bóveda con fallos", target=f"http://127.0.0.1:{lab_port}"),
            "boveda-corregida": dataclasses.replace(base, name="Bóveda corregida", target=f"http://127.0.0.1:{fixed_port}")}


def serve(console: Console, port: int) -> ThreadingHTTPServer:
    handler = type("ConsoleHandler", (Handler,), {"console": console})
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    server.daemon_threads = True
    return server
