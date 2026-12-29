"""Los ocho tipos de fallo que sabe reconocer, con su explicación y su arreglo."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    cwe: str
    expected: str
    fix: str


RULES = {rule.id: rule for rule in (
    Rule("SH-01", "La credencial sobrevive al cierre", "alta", "CWE-613",
         "Después de cerrar o revocar la sesión, la petición vieja debe rechazarse.",
         "Consulta en cada petición si la sesión sigue activa en el servidor. "
         "Al cambiar la contraseña o desactivar la cuenta, revoca todas sus sesiones."),
    Rule("SH-02", "El permiso retirado sigue funcionando", "alta", "CWE-863",
         "La petición vieja debe recibir la misma respuesta que una sesión recién abierta.",
         "Lee el permiso actual desde la base de datos al autorizar, no desde el token ni desde una caché. "
         "Si usas caché, bórrala cuando cambien el rol, el equipo o el dueño."),
    Rule("SH-03", "Una sesión revocada vuelve a la vida", "crítica", "CWE-613",
         "Una sesión revocada debe seguir revocada, pase lo que pase después.",
         "Trata la revocación como definitiva: guarda la fecha y no la pises al actualizar la sesión. "
         "Actualiza solo el campo que cambia, en vez de volver a crear el registro."),
    Rule("SH-04", "Se puede saltar un paso obligatorio", "alta", "CWE-841",
         "Sin el paso previo, la acción debe rechazarse.",
         "Comprueba en el servidor el estado del proceso antes de cada acción, aunque la pantalla no la ofrezca."),
    Rule("SH-05", "La acción ignora que el requisito se deshizo", "alta", "CWE-841",
         "Si el requisito se deshizo, la acción debe rechazarse.",
         "Comprueba el estado actual, no si alguna vez ocurrió. Usa un solo campo de estado, "
         "como «pagado» o «reembolsado», en vez de revisar una fecha antigua."),
    Rule("SH-06", "Una acción de un solo uso se repite", "alta", "CWE-837",
         "La segunda vez no debe tener efecto.",
         "Registra el uso con una restricción única en la base de datos y rechaza la repetición."),
    Rule("SH-07", "Varias copias simultáneas ganan la carrera", "alta", "CWE-362",
         "Aunque lleguen juntas, solo una petición debe tener efecto.",
         "Haz la comprobación y el cambio en una sola operación atómica: UPDATE … WHERE usado = 0, "
         "una restricción única o un bloqueo de la fila."),
    Rule("SH-08", "Otra persona entra donde no debe", "alta", "CWE-639",
         "Solo las personas indicadas en only deben tener acceso.",
         "Comprueba el dueño del objeto en todos sus estados, también cuando está archivado o en borrador."),
)}
