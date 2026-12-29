# Contribuir

Gracias por el interés. Sequence Hunter es Python puro, sin dependencias en ejecución.

## Preparar
No hace falta instalar nada para usarlo ni para probarlo. Para el estilo:
```
pipx install ruff
```

## Antes de enviar un pull request
```
python -m unittest discover -s tests
python -m sequence_hunter demo
ruff check .
```
Las tres cosas deben pasar. `main` las exige.

## Reglas de la casa
- El código, en inglés en los identificadores; los textos para la persona, en español.
- Cada detector nuevo trae su fallo sembrado en el laboratorio `lab/` y su entrada en `lab/truth.json`, para que `demo` lo compruebe.
- Nunca enviar peticiones a un host que no sea local sin el bloque `authorization`.
- Sin dependencias de terceros en ejecución, para que el repositorio siga siendo auditable de un vistazo.

## Seguridad
Para reportar un fallo de seguridad, ver [SECURITY.md](SECURITY.md). No abras un issue público.
