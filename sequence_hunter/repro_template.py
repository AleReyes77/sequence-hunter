"""Repite el fallo __TITLE__ con los pasos justos. Solo necesita Python 3.

Termina con código 1 si el fallo sigue abierto, 0 si ya está corregido y 2 si no se pudo probar.
Las claves se leen del entorno: SH_CLAVE_ANA, por ejemplo.
"""

import json
import os
import re
import sys
import threading
import urllib.error
import urllib.request

PLAN = json.loads(r"""__PLAN__""")
own, shared, jars, frozen = {}, {}, {}, {}


def stop(reason):
    print(f"No se pudo probar: {reason}", file=sys.stderr)
    sys.exit(2)


def fill(value, actor):
    if isinstance(value, dict):
        return {key: fill(item, actor) for key, item in value.items()}
    if isinstance(value, list):
        return [fill(item, actor) for item in value]
    if not isinstance(value, str):
        return value

    def find(match):
        name = match.group(1)
        found = own.get(actor, {}).get(name) or shared.get(name) or os.environ.get("SH_" + name.upper())
        return found or stop(f"falta la variable de entorno SH_{name.upper()}")
    return re.sub(r"\$\{([\w-]+)\}", find, value)


def build(step, actor, bare=False):
    headers = {} if step["login"] or bare else dict(PLAN["actors"][actor].get("headers", {}))
    headers = fill({"Content-Type": "application/json", **headers, **step["headers"]}, actor)
    if jars.get(actor):
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in jars[actor].items())
    body = fill(step["body"], actor)
    data = None if body is None else (body if isinstance(body, str) else json.dumps(body)).encode()
    return step["method"], os.environ.get("SH_TARGET", PLAN["target"]) + fill(step["path"], actor), data, headers


def send(request):
    method, url, data, headers = request
    if data is None and method != "GET":
        data = b""
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data, headers, method=method), timeout=10) as answer:
            return answer.status, answer.read().decode("utf-8", "replace"), answer.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8", "replace"), []
    except OSError as error:
        stop(f"{url} no responde: {error}")


def pick(spec, text):
    value = json.loads(text)
    for key in spec.split(":", 1)[1].split("."):
        value = value[int(key)] if isinstance(value, list) else value[key]
    return value


def allowed(answer):
    status, text, _ = answer
    return 200 <= status < 300 and not re.match(r'\s*\{\s*"(error|ok|success)":\s*("|false)', text)


for step in PLAN["reset"]:
    send(build(step, step["actor"], bare=True))
shots, seen = [], []
for action in PLAN["actions"]:
    step, do = PLAN["steps"][action["step"]], action["do"]
    actor = action["actor"] if do == "as" else step["actor"]
    if do != "replay":
        frozen[step["id"]] = build(step, actor)
    if do == "freeze":
        continue
    if do == "race":
        lane = [threading.Thread(target=lambda: shots.append(send(frozen[step["id"]]))) for _ in range(action["times"])]
        [thread.start() for thread in lane]
        [thread.join() for thread in lane]
        continue
    answer = send(frozen[step["id"]])
    print(f"{answer[0]}  {actor:<10} {step['label']}{'   (petición repetida)' if do == 'replay' else ''}")
    if not action["shot"] and not allowed(answer):
        stop(f"el paso «{step['label']}» respondió {answer[0]}")
    for cookie in answer[2]:
        name, _, value = cookie.split(";")[0].partition("=")
        jars.setdefault(actor, {})[name] = value
    for name, spec in step["capture"].items():
        (own.setdefault(actor, {}) if step["login"] else shared)[name] = str(pick(spec, answer[1]))
    if do == "observe":
        seen.append(float(pick(action["actor"], answer[1])))
    if action["shot"]:
        shots.append(answer)

wins = sum(map(allowed, shots))
if PLAN["kind"] == "repeat":
    still = seen[2] != seen[1] if seen else wins > 1
elif PLAN["kind"] == "race":
    still = abs(seen[1] - seen[0]) > abs(PLAN["single"]) if seen else wins > 1
else:
    still = allowed(shots[-1])
print("\nSIGUE ABIERTO: el servidor permitió lo que debía rechazar." if still else "\nCORREGIDO: el servidor lo rechazó.")
sys.exit(1 if still else 0)
