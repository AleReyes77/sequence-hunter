# Política de seguridad

## Reportar un fallo

No abras un *issue* público: así el fallo quedaría a la vista antes de arreglarse. Usa el canal privado de GitHub:
[Reportar en privado](https://github.com/AleReyes77/sequence-hunter/security/advisories/new).

Cuenta qué versión probaste, los pasos para repetirlo y qué efecto tiene. Recibirás una primera respuesta en
un plazo de 7 días.

## Uso responsable

Sequence Hunter es una herramienta para pruebas de seguridad autorizadas. Apúntala solo a sistemas propios o con
permiso escrito de su dueño; tú eres responsable del uso que le des.

- Sin un bloque `authorization` escrito, solo acepta direcciones locales (`127.0.0.1`, `localhost`).
- Para cualquier otro host exige el nombre, una referencia al permiso escrito y una fecha de vencimiento. Caducada, no envía nada.
- Mantiene un presupuesto de peticiones y un límite de ritmo, y no sigue redirecciones (podrían salir de lo autorizado).
- Los informes ocultan las credenciales que aparecen y sellan cada paso en una cadena de huellas que delata cualquier cambio.
- Un escenario que grabes puede contener claves de prueba que escribiste; se guarda solo en tu carpeta local `data/`. No lo compartas si lleva credenciales reales.

## Cómo se protege el repositorio

- A `main` solo se llega con un *pull request* y commits firmados, después de pasar las pruebas. No se puede reescribir ni borrar.
- CodeQL analiza el código, Dependabot vigila las bibliotecas y GitHub rechaza los envíos que contengan claves.
- Cada versión de `main` queda firmada por GitHub junto con la lista de sus bibliotecas (SBOM). Para comprobar que una copia
  es la original, descarga `codigo-….tar` de la ejecución de «Cadena de suministro» y usa:
  `gh attestation verify codigo-….tar --repo AleReyes77/sequence-hunter`
