"""Los resultados, en los formatos que usa cada quien: personas, GitHub, CI y programas."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

from .model import Scenario

HERE = Path(__file__).parent
LEVEL = {"crítica": "9.3", "alta": "8.0"}


def to_json(run: dict) -> str:
    return json.dumps(run, ensure_ascii=False, indent=2)


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_markdown(run: dict) -> str:
    """Un informe para pegar en un issue o en un pull request."""
    stats, labels = run["stats"], {step["id"]: step for step in run["steps"]}
    lines = [f"# {run['scenario']}", "",
             f"{len(run['findings'])} hallazgos en {run['target']}. {stats['experiments']} experimentos y "
             f"{stats['requests']} peticiones en {run['seconds']} s.", ""]
    for item in run["findings"]:
        lines += [f"## {item['title']}: {item['endpoint']}", "",
                  f"**{item['rule']}**, gravedad {item['severity']}, {item['cwe']}. "
                  f"Confirmado {item['confirmed']} de {item['tries']} veces.", "",
                  item["summary"], "", f"**Causa probable.** {item['cause']}", "",
                  f"**Qué se esperaba.** {item['expected']}", "", "**Pasos mínimos**", ""]
        for number, action in enumerate((a for a in item["actions"] if a["do"] != "freeze"), 1):
            step = labels[action["step"]]
            note = {"replay": " (se repite la petición guardada)", "race": f" ({action['times']} copias a la vez)",
                    "as": f" (con la sesión de {action['actor']})"}.get(action["do"], "")
            lines.append(f"{number}. {step['label']}{note}: `{step['request']}`")
        lines += ["", "| Lectura | Respuesta | Decisión | Se esperaba |", "|---|---|---|---|"]
        lines += [f"| {r['title']} | {r['status']} | {r['decision']} | {r['expected']} |" for r in item["readings"]]
        lines += ["", f"**Cómo corregirlo.** {item['fix']}", ""]
    return "\n".join(lines)


def to_sarif(run: dict) -> str:
    """Para la pestaña Security de GitHub y otros visores de análisis."""
    rules = {item["rule"]: item for item in run["findings"]}
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Sequence Hunter", "version": run["version"],
                "rules": [{"id": key, "shortDescription": {"text": item["title"]}, "help": {"text": item["fix"]},
                           "properties": {"security-severity": LEVEL[item["severity"]],
                                          "tags": ["security", item["cwe"]]}}
                          for key, item in sorted(rules.items())]}},
            "results": [{
                "ruleId": item["rule"], "level": "error",
                "message": {"text": f"{item['summary']} {item['cause']}"},
                "partialFingerprints": {"sequence/v1": item["id"]},
                "locations": [{"physicalLocation": {"artifactLocation":
                                                   {"uri": item["endpoint"].split(" ", 1)[1].lstrip("/")}},
                               "logicalLocations": [{"fullyQualifiedName": item["endpoint"], "kind": "resource"}]}],
            } for item in run["findings"]],
        }]}, ensure_ascii=False, indent=2)


def to_junit(run: dict) -> str:
    """Para que una tubería de CI muestre cada hallazgo como una prueba fallida."""
    cases = [f'  <testcase classname="sequence-hunter" name={quoteattr(item["title"] + ": " + item["endpoint"])}>\n'
             f'    <failure message={quoteattr(item["summary"])}>'
             f'{escape(item["cause"] + " " + item["fix"])}</failure>\n'
             "  </testcase>" for item in run["findings"]]
    cases = cases or ['  <testcase classname="sequence-hunter" name="Sin hallazgos"/>']
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<testsuite name={quoteattr(run["scenario"])} tests="{len(cases)}" '
            f'failures="{len(run["findings"])}" time="{run["seconds"]}">\n' + "\n".join(cases) + "\n</testsuite>\n")


def to_html(run: dict) -> str:
    """El informe es la misma consola con los datos dentro: un solo archivo que se abre sin servidor."""
    page = (HERE / "web/index.html").read_text(encoding="utf-8")
    style = (HERE / "web/styles.css").read_text(encoding="utf-8")
    script = (HERE / "web/app.js").read_text(encoding="utf-8")
    data = json.dumps(run, ensure_ascii=False).replace("<", "\\u003c")
    mark = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    policy = f"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{mark}'"
    page = page.replace("<!-- informe -->", f'<meta http-equiv="Content-Security-Policy" content="{policy}">')
    page = page.replace('<link rel="stylesheet" href="/styles.css">', f"<style>{style}</style>")
    page = page.replace('<script src="/app.js" defer></script>', "")
    return page.replace("</body>", f'<script type="application/json" id="run">{data}</script>\n'
                                   f"<script>{script}</script>\n</body>")


def to_repro(finding: dict, scenario: Scenario) -> str:
    """Un programa suelto que repite el fallo, sin instalar Sequence Hunter y sin claves dentro."""
    def plain(step) -> dict:
        return {"id": step.id, "actor": step.actor, "label": step.label, "method": step.method, "path": step.path,
                "headers": step.headers, "body": step.body, "capture": step.capture, "login": step.login}

    used = {action["step"] for action in finding["actions"]}
    steps = {name: plain(scenario.step(name)) for name in sorted(used)}
    work = {"kind": finding["kind"], "target": scenario.target, "actors": scenario.actors, "steps": steps,
            "reset": [plain(step) for step in scenario.reset], "actions": finding["actions"],
            "single": finding["single"]}
    text = json.dumps(work, ensure_ascii=True, indent=1)
    template = (HERE / "repro_template.py").read_text(encoding="utf-8")
    return template.replace("__TITLE__", finding["id"]).replace("__PLAN__", text)


FORMATS = {"json": ("application/json", to_json), "md": ("text/markdown", to_markdown),
           "html": ("text/html", to_html), "sarif": ("application/json", to_sarif),
           "junit": ("application/xml", to_junit)}
NAMES = {"json": "resultado.json", "md": "informe.md", "html": "informe.html",
         "sarif": "resultado.sarif", "junit": "junit.xml"}


def write_all(run: dict, scenario: Scenario, folder: Path) -> list[Path]:
    folder.mkdir(parents=True, exist_ok=True)
    made = []
    for key, (_, render) in FORMATS.items():
        made.append(folder / NAMES[key])
        made[-1].write_text(render(run), encoding="utf-8")
    for finding in run["findings"]:
        made.append(folder / f"repetir-{finding['id']}.py")
        made[-1].write_text(to_repro(finding, scenario), encoding="utf-8")
    return made
