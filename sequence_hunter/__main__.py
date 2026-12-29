"""Los comandos de la terminal:  python3 -m sequence_hunter <comando>"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .capture import CaptureError, Recorder, read_capture
from .client import Client
from .console import Console, samples, serve
from .draft import to_scenario
from .evidence import verify
from .export import write_all
from .hunter import Hunter
from .model import ScenarioError, load
from .scope import Scope, ScopeError

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
from lab import app as lab  # noqa: E402  (el laboratorio vive fuera del paquete)


def show(event: dict) -> None:
    if event["type"] == "phase":
        print(f"  {event['text']}…", file=sys.stderr)


def report(run: dict) -> None:
    stats = run["stats"]
    print(f"\n{run['scenario']}: {len(run['findings'])} hallazgos. {stats['experiments']} experimentos, "
          f"{stats['requests']} peticiones, {run['seconds']} s.\n")
    for item in run["findings"]:
        print(f"  {item['rule']}  {item['severity']:<8} {item['title']}")
        print(f"         {item['summary']}")
        print(f"         De {item['original_steps']} pasos a {item['minimal_steps']}. "
              f"Confirmado {item['confirmed']} de {item['tries']}.\n")


def hunt(args: argparse.Namespace) -> int:
    scenario = load(args.scenario)
    client = Client(scenario.target, Scope(scenario.authorization, budget=args.budget), args.proxy)
    run = Hunter(scenario, client, args.depth, notify=show).run()
    report(run)
    if args.out:
        for path in write_all(run, scenario, Path(args.out)):
            print(f"  {path}")
    return 1 if run["findings"] else 0


def demo(args: argparse.Namespace) -> int:
    """Caza en los dos laboratorios y compara el resultado con la lista de fallos sembrados."""
    lab.start(args.lab_port)
    lab.start(args.lab_port + 1, fixed=True)
    planted = json.loads((ROOT / "lab/truth.json").read_text(encoding="utf-8"))
    truth = {(bug["rule"], bug["where"]): bug for bug in planted}
    found = {}
    for name, scenario in samples(args.lab_port, args.lab_port + 1).items():
        print(f"\n{scenario.name}", file=sys.stderr)
        run = Hunter(scenario, Client(scenario.target, Scope()), args.depth, notify=show).run()
        found[name] = {(item["rule"], item["where"]) for item in run["findings"]}
        report(run)
        if args.out:
            write_all(run, scenario, Path(args.out) / name)
    hits, extra = found["boveda"] & truth.keys(), found["boveda"] - truth.keys()
    for key, bug in truth.items():
        print(f"  {'✓' if key in hits else '✗'} fallo {bug['bug']:>2}: {bug['text']}")
    print(f"\nEncontrados {len(hits)} de {len(truth)}. Falsas alarmas: {len(extra)} en la versión con fallos "
          f"y {len(found['boveda-corregida'])} en la corregida.")
    return 0 if len(hits) == len(truth) and not extra and not found["boveda-corregida"] else 1


def replay(args: argparse.Namespace) -> int:
    scenario, run = load(args.scenario), json.loads(Path(args.result).read_text(encoding="utf-8"))
    chosen = [item for item in run["findings"] if args.id in (None, item["id"])]
    still = 0
    for item in chosen:
        client = Client(scenario.target, Scope(scenario.authorization), args.proxy)
        opened = Hunter(scenario, client).replay(item)["open"]
        still += opened
        print(f"  {'SIGUE ABIERTO' if opened else 'corregido    '}  {item['id']}")
    return 1 if still else 0


def check(args: argparse.Namespace) -> int:
    run, bad = json.loads(Path(args.result).read_text(encoding="utf-8")), 0
    for item in run["findings"]:
        broken = verify(item["evidence"])
        bad += broken is not None
        print(f"  {'íntegra ' if broken is None else f'ALTERADA en el paso {broken}'}  {item['id']}")
    return 1 if bad else 0


def record(args: argparse.Namespace) -> int:
    recorder = Recorder(args.target, Scope(), args.port)
    print(f"Usa la aplicación en {recorder.address}. Pulsa Ctrl+C para terminar.")
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        data = json.dumps(to_scenario(recorder.stop()), ensure_ascii=False, indent=2)
        Path(args.out).write_text(data, encoding="utf-8")
        print(f"\nEscenario guardado en {args.out}. Revisa la lista review antes de usarlo.")
    return 0


def draft(args: argparse.Namespace) -> int:
    data = to_scenario(read_capture(Path(args.capture).read_text(encoding="utf-8")), Path(args.capture).stem)
    Path(args.out).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"{len(data['steps'])} pasos y {len(data['actors'])} personas en {args.out}.")
    for note in data["review"]:
        print(f"  Revisa {note}")
    return 0


def console(args: argparse.Namespace) -> int:
    lab.start(args.lab_port)
    lab.start(args.lab_port + 1, fixed=True)
    console = Console(ROOT / "data", samples(args.lab_port, args.lab_port + 1), args.proxy, args.lab_port + 2)
    server = serve(console, args.port)
    print(f"Sequence Hunter listo en http://127.0.0.1:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()
    return 0


def build() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sequence_hunter", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name: str, action, text: str) -> argparse.ArgumentParser:
        command = commands.add_parser(name, help=text)
        command.set_defaults(action=action)
        return command

    for name, action, text in (("serve", console, "abre la consola web y los dos laboratorios"),
                               ("demo", demo, "caza en los laboratorios y mide los aciertos")):
        command = add(name, action, text)
        command.add_argument("--lab-port", type=int, default=5621)
        if name == "serve":
            command.add_argument("--port", type=int, default=5620)
            command.add_argument("--proxy", help="pasa el tráfico por Burp, como http://127.0.0.1:8080")
        else:
            command.add_argument("--depth", type=int, default=2)
            command.add_argument("--out", help="carpeta para los informes")
    command = add("hunt", hunt, "busca fallos en un escenario")
    command.add_argument("scenario")
    command.add_argument("--out", help="carpeta para los informes")
    command.add_argument("--depth", type=int, default=2, help="cuántos eventos seguidos se combinan")
    command.add_argument("--budget", type=int, default=60_000, help="máximo de peticiones")
    command.add_argument("--proxy", help="pasa el tráfico por Burp, como http://127.0.0.1:8080")
    command = add("replay", replay, "repite los hallazgos guardados")
    command.add_argument("scenario")
    command.add_argument("result", help="el archivo resultado.json")
    command.add_argument("--id", help="solo este hallazgo")
    command.add_argument("--proxy")
    command = add("verify", check, "comprueba que nadie cambió la evidencia")
    command.add_argument("result")
    command = add("record", record, "graba una secuencia mientras usas la aplicación")
    command.add_argument("target")
    command.add_argument("--port", type=int, default=5623)
    command.add_argument("--out", default="escenario.json")
    command = add("draft", draft, "convierte un archivo de Burp o HAR en escenario")
    command.add_argument("capture")
    command.add_argument("--out", default="escenario.json")
    return parser


def main() -> int:
    args = build().parse_args()
    try:
        return args.action(args)
    except (ScenarioError, ScopeError, CaptureError, ValueError, OSError) as error:
        print(f"No se pudo: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
