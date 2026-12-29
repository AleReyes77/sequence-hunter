"""Bóveda, una app de documentos con diez fallos de secuencia sembrados a propósito.

Con fixed=True se comporta bien. Así se mide si el laboratorio acierta y si da falsas alarmas.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).parent
PAGES = {"/": ("page.html", "text/html"), "/page.js": ("page.js", "text/javascript"),
         "/page.css": ("page.css", "text/css")}


class Denied(Exception):
    def __init__(self, status: int, reason: str) -> None:
        super().__init__(reason)
        self.status = status


class Vault:
    """Los datos y las reglas de la aplicación."""

    def __init__(self, fixed: bool = False) -> None:
        self.fixed = fixed
        self.key = secrets.token_bytes(32)
        self.lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        self.users = {
            "ana": {"password": "ana-practica", "role": "analista"},
            "bruno": {"password": "bruno-practica", "role": "lector"},
            "carla": {"password": "carla-practica", "role": "admin"},
        }
        self.sessions: dict[str, dict] = {}
        self.docs = {"3": {"owner": "ana", "state": "activo", "text": "Contrato de la señora Pineda"}}
        self.orders: dict[str, dict] = {}
        self.wallet = dict.fromkeys(self.users, 100)
        self.used: set[str] = set()
        self.export_cache: dict[str, bool] = {}

    # ---- credenciales -----------------------------------------------------

    def sign(self, payload: dict) -> str:
        body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
        return f"{body}.{hmac.new(self.key, body.encode(), hashlib.sha256).hexdigest()}"

    def read(self, token: str) -> dict:
        body, _, mark = token.partition(".")
        good = hmac.new(self.key, body.encode(), hashlib.sha256).hexdigest()
        if not body or not hmac.compare_digest(mark, good):
            raise Denied(401, "credencial inválida")
        return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))

    def who(self, token: str) -> dict:
        """La forma correcta: firma válida y sesión viva."""
        claims = self.read(token)
        session = self.sessions.get(claims["sid"])
        if not session or session.get("revoked"):
            raise Denied(401, "la sesión terminó")
        return claims

    def admin(self, token: str) -> dict:
        claims = self.who(token)
        if self.users[claims["user"]]["role"] != "admin":
            raise Denied(403, "solo para administración")
        return claims

    def close(self, user: str) -> None:
        for session in self.sessions.values():
            if session["user"] == user:
                session["revoked"] = True

    # ---- cuenta y sesiones ------------------------------------------------

    def login(self, token: str, data: dict) -> dict:
        user = self.users.get(str(data.get("user")))
        if not user or not hmac.compare_digest(user["password"], str(data.get("password"))):
            raise Denied(401, "usuario o contraseña incorrectos")
        sid = secrets.token_hex(8)
        self.sessions[sid] = {"user": data["user"]}
        return {"token": self.sign({"sid": sid, "user": data["user"], "role": user["role"]}), "role": user["role"]}

    def me(self, token: str, data: dict) -> dict:
        user = self.who(token)["user"]
        return {"user": user, "role": self.users[user]["role"]}

    def logout(self, token: str, data: dict) -> dict:
        self.sessions[self.who(token)["sid"]]["revoked"] = True
        return {"closed": True}

    def password(self, token: str, data: dict) -> dict:
        user = self.who(token)["user"]
        self.users[user]["password"] = str(data["new"])
        if self.fixed:
            self.close(user)
        # FALLO 5: las sesiones abiertas con la contraseña anterior siguen vivas.
        return {"changed": True}

    def change_role(self, token: str, data: dict, user: str) -> dict:
        self.admin(token)
        self.users[user]["role"] = str(data["role"])
        for sid, session in self.sessions.items():
            if session["user"] == user and not self.fixed:
                # FALLO 4: vuelve a crear la sesión y olvida que estaba revocada.
                self.sessions[sid] = {"user": user}
        return {"user": user, "role": data["role"]}

    def revoke(self, token: str, data: dict, user: str) -> dict:
        self.admin(token)
        self.close(user)
        return {"user": user, "sessions": "revocadas"}

    # ---- informes y archivos ----------------------------------------------

    def report(self, token: str, data: dict) -> dict:
        claims = self.who(token)
        # FALLO 1: confía en el rol que quedó escrito en el token al iniciar sesión.
        role = self.users[claims["user"]]["role"] if self.fixed else claims["role"]
        if role not in ("analista", "admin"):
            raise Denied(403, "hace falta el rol analista")
        return {"id": 7, "title": "Riesgo de clientes 2026", "clients": ["Pineda", "Solís", "Urbina"]}

    def export(self, token: str, data: dict) -> dict:
        claims = self.who(token)
        allowed = self.users[claims["user"]]["role"] in ("analista", "admin")
        if not self.fixed:
            # FALLO 2: guarda la primera decisión y la repite aunque el rol cambie.
            allowed = self.export_cache.setdefault(claims["sid"], allowed)
        if not allowed:
            raise Denied(403, "hace falta el rol analista")
        return {"format": "csv", "rows": ["Pineda;alto", "Solís;medio", "Urbina;bajo"]}

    def file(self, token: str, data: dict) -> str:
        # FALLO 3: revisa la firma, pero no si la sesión fue revocada.
        user = (self.who(token) if self.fixed else self.read(token))["user"]
        return f"Acta interna de la junta\nCopia para {user}\nEl presupuesto se aprobó por unanimidad."

    # ---- documentos -------------------------------------------------------

    def doc(self, token: str, data: dict) -> dict:
        user, doc = self.who(token)["user"], self.docs["3"]
        # FALLO 10: al archivar el documento se deja de comprobar quién es el dueño.
        if doc["owner"] != user and (self.fixed or doc["state"] != "archivado"):
            raise Denied(403, "este documento es de otra persona")
        return {"id": 3, **doc}

    def _own_doc(self, token: str) -> dict:
        if self.docs["3"]["owner"] != self.who(token)["user"]:
            raise Denied(403, "este documento es de otra persona")
        return self.docs["3"]

    def archive(self, token: str, data: dict) -> dict:
        self._own_doc(token)["state"] = "archivado"
        return {"id": 3, "state": "archivado"}

    def transfer(self, token: str, data: dict) -> dict:
        self._own_doc(token)["owner"] = str(data["to"])
        return {"id": 3, "owner": data["to"]}

    # ---- pedidos ----------------------------------------------------------

    def order(self, token: str, data: dict) -> dict:
        number = str(1000 + len(self.orders) + 1)
        self.orders[number] = {"user": self.who(token)["user"], "state": "nuevo", "paid_at": None}
        return {"order": number, "state": "nuevo"}

    def _order(self, token: str, number: str) -> dict:
        order = self.orders.get(number)
        if not order or order["user"] != self.who(token)["user"]:
            raise Denied(404, "pedido no encontrado")
        return order

    def pay(self, token: str, data: dict, number: str) -> dict:
        order = self._order(token, number)
        if order["state"] != "nuevo":
            raise Denied(409, "el pedido ya se pagó")
        order.update(state="pagado", paid_at=time.time())
        return {"order": number, "state": "pagado"}

    def refund(self, token: str, data: dict, number: str) -> dict:
        order = self._order(token, number)
        if order["state"] != "pagado":
            raise Denied(409, "no hay un pago que devolver")
        order["state"] = "reembolsado"
        return {"order": number, "state": "reembolsado"}

    def invoice(self, token: str, data: dict, number: str) -> dict:
        order = self._order(token, number)
        # FALLO 6: entrega la factura sin comprobar que el pedido se pagó.
        if self.fixed and order["state"] != "pagado":
            raise Denied(409, "primero hay que pagar")
        return {"order": number, "invoice": f"F-{number}", "total": 45}

    def ship(self, token: str, data: dict, number: str) -> dict:
        order = self._order(token, number)
        # FALLO 7: mira si alguna vez se pagó, no si sigue pagado.
        paid = order["state"] == "pagado" if self.fixed else order["paid_at"]
        if not paid:
            raise Denied(409, "primero hay que pagar")
        return {"order": number, "shipping": "en camino"}

    # ---- saldo ------------------------------------------------------------

    def balance(self, token: str, data: dict) -> dict:
        return {"balance": self.wallet[self.who(token)["user"]]}

    def _once(self, mark: str) -> None:
        if mark in self.used:
            raise Denied(409, "ya se usó")
        self.used.add(mark)

    def coupon(self, token: str, data: dict) -> dict:
        user = self.who(token)["user"]
        if self.fixed:
            with self.lock:
                self._once(f"cupón {user}")
        else:
            # FALLO 8: entre comprobar y marcar hay un hueco por donde caben otras peticiones.
            if f"cupón {user}" in self.used:
                raise Denied(409, "ya se usó")
            time.sleep(0.01)
            self.used.add(f"cupón {user}")
        with self.lock:
            self.wallet[user] += 50
        return {"added": 50}

    def reward(self, token: str, data: dict) -> dict:
        user = self.who(token)["user"]
        with self.lock:
            if self.fixed:
                self._once(f"premio {user}")
            # FALLO 9: nadie anota que el premio ya se entregó.
            self.wallet[user] += 20
        return {"added": 20}


ROUTES = [
    ("POST", r"/api/login", "login"), ("GET", r"/api/me", "me"), ("POST", r"/api/logout", "logout"),
    ("POST", r"/api/password", "password"), ("POST", r"/api/admin/users/(\w+)/role", "change_role"),
    ("POST", r"/api/admin/users/(\w+)/revoke-sessions", "revoke"), ("GET", r"/api/reports/7", "report"),
    ("GET", r"/api/reports/7/export", "export"), ("GET", r"/api/files/acta", "file"),
    ("GET", r"/api/docs/3", "doc"), ("POST", r"/api/docs/3/archive", "archive"),
    ("POST", r"/api/docs/3/transfer", "transfer"), ("POST", r"/api/orders", "order"),
    ("POST", r"/api/orders/(\d+)/pay", "pay"), ("POST", r"/api/orders/(\d+)/refund", "refund"),
    ("GET", r"/api/orders/(\d+)/invoice", "invoice"), ("POST", r"/api/orders/(\d+)/ship", "ship"),
    ("GET", r"/api/wallet", "balance"), ("POST", r"/api/coupons/BIENVENIDA/redeem", "coupon"),
    ("POST", r"/api/rewards/claim", "reward"),
]


class Handler(BaseHTTPRequestHandler):
    vault: Vault
    protocol_version = "HTTP/1.1"

    def _reply(self, status: int, body: bytes, kind: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _serve(self) -> None:
        size = min(int(self.headers.get("Content-Length") or 0), 100_000)
        raw = self.rfile.read(size)
        if self.command == "GET" and self.path in PAGES:
            name, kind = PAGES[self.path]
            return self._reply(200, (HERE / name).read_bytes(), kind)
        if self.path == "/lab/reset":
            self.vault.reset()
            return self._reply(200, b'{"reset": true}', "application/json")
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        status, answer = 404, {"error": "no existe"}
        for method, pattern, name in ROUTES:
            found = re.fullmatch(pattern, self.path)
            if found and method == self.command:
                try:
                    status, answer = 200, getattr(self.vault, name)(token, json.loads(raw or b"{}"), *found.groups())
                except Denied as denied:
                    status, answer = denied.status, {"error": str(denied)}
                except (KeyError, ValueError):
                    status, answer = 400, {"error": "faltan datos"}
        if isinstance(answer, str):
            return self._reply(status, answer.encode(), "text/plain")
        self._reply(status, json.dumps(answer, ensure_ascii=False).encode(), "application/json")

    do_GET = do_POST = _serve

    def log_message(self, *args: object) -> None:
        """En silencio: el laboratorio recibe miles de peticiones."""


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128


def start(port: int, fixed: bool = False) -> Server:
    """Abre Bóveda solo para esta computadora y la deja atendiendo por detrás."""
    handler = type("LabHandler", (Handler,), {"vault": Vault(fixed)})
    server = Server(("127.0.0.1", port), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
