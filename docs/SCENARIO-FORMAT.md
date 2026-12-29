# El formato del escenario

Un escenario es un archivo JSON que describe una aplicación, sus personas y las acciones que se pueden hacer.

```json
{
  "name": "Mi aplicación",
  "target": "http://127.0.0.1:3000",
  "authorization": { "hosts": ["staging.ejemplo.com"], "reference": "contrato-2026-14", "until": "2027-06-30" },
  "vars": { "clave_ana": "secreta" },
  "actors": {
    "ana": { "role": "analista", "headers": { "Authorization": "Bearer ${token}" } }
  },
  "reset": [{ "id": "reiniciar", "request": "POST /test/reset" }],
  "steps": [ ... ]
}
```

- **target**: la dirección base. Todo lo que no sea local necesita el bloque **authorization**.
- **authorization**: `hosts` permitidos, `reference` al permiso escrito, `until` (fecha de vencimiento) y, opcional, `per_second` (ritmo).
- **vars**: valores conocidos de antemano, como contraseñas de prueba. Se citan con `${nombre}`.
- **actors**: cada persona, con su `role` (etiqueta para el comparador) y las `headers` que la identifican.
- **reset**: peticiones que dejan la aplicación como nueva antes de cada experimento.

## Un paso

```json
{
  "id": "exportar",
  "actor": "ana",
  "label": "Exportar el informe",
  "request": "GET /api/reports/7/export",
  "requires": ["ver-informe"],
  "capture": { "archivo": "json:file.id" }
}
```

| Campo | Para qué |
|---|---|
| `id` | Nombre único del paso. |
| `actor` | Quién lo hace. |
| `request` | Método y ruta, como `POST /api/orders/${pedido}/pay`. |
| `label` | Texto legible para la pantalla y los informes. |
| `body` | Cuerpo de la petición (JSON o texto). Admite `${variables}`. |
| `headers` | Cabeceras propias de este paso. |
| `login` | `true` si de aquí sale una credencial. |
| `capture` | Datos a guardar de la respuesta: `json:ruta`, `header:Nombre`, `cookie:nombre`, `regex:patrón`. |
| `requires` | Pasos que deben ir antes (para el detector de pasos saltados). |
| `once` | `true` si la acción debe tener efecto una sola vez. |
| `effect` | `{ "step": "ver-saldo", "read": "json:balance" }`: qué número observar para saber si algo ocurrió dos veces. |
| `only` | Las personas que sí pueden hacer esta acción (para el detector de acceso ajeno). |
| `event` | Marca el paso como un evento que cambia permisos (ver abajo). |

## Un evento

```json
"event": { "type": "role_change", "subject": "ana" }
```

| `type` | Qué significa |
|---|---|
| `session_revoked`, `logout`, `password_change`, `account_disabled` | La credencial anterior ya no debe servir para nada. |
| `role_change`, `permission_removed`, `membership_removed`, `ownership_transfer` | La credencial vive, pero con menos permisos. |
| `undo` | Deshace un paso anterior. Lleva `of` con el id de ese paso. |
| `state_change` | Cambia el estado de un objeto (archivar, publicar). |

- `subject`: la persona que pierde el acceso.
- `grants`: personas que *ganan* acceso con el evento (una cesión, por ejemplo).
- `then`: variables que cambian tras el evento, como la contraseña nueva.
