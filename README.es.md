# Sequence Hunter

[English](README.md)

La mayoría de las herramientas de seguridad miran una petición a la vez: un endpoint, sus parámetros, su respuesta. Pero algunos fallos de autorización solo aparecen cuando varias acciones ocurren **en cierto orden**. Una sesión que debería estar muerta después de revocarla. Un permiso que sigue vivo dentro de un token después de cambiar el rol. Una factura que se imprime antes de pagar el pedido. Un cupón que se canjea dos veces si las dos peticiones llegan juntas.

Sequence Hunter graba un flujo de interacciones HTTP, lo reproduce en mundos limpios y aislados, y recoloca los eventos que *deberían* quitar un permiso. Cuando una petición vieja todavía funciona después de que el permiso desapareció, ha encontrado un fallo de autorización que depende del orden — y reduce la prueba a los pasos mínimos que todavía lo provocan.

> Funciona de principio a fin en tu computadora contra un laboratorio de práctica incluido. Apúntalo a un objetivo real solo con permiso escrito de su dueño.

## Qué encuentra

Ocho familias de fallo que dependen del orden, cada una con una explicación clara y su arreglo:

| Código | Fallo | Ejemplo |
|---|---|---|
| SH-01 | La credencial sobrevive al cierre | Una descarga funciona tras revocar la sesión |
| SH-02 | El permiso retirado sigue funcionando | Una exportación sigue tras bajar el rol a lector |
| SH-03 | Una sesión revocada vuelve a la vida | Revocar y luego cambiar el rol revive la sesión |
| SH-04 | Se puede saltar un paso obligatorio | La factura se imprime sin pagar |
| SH-05 | La acción ignora que su requisito se deshizo | El envío sale tras devolver el pago |
| SH-06 | Una acción de un solo uso se repite | El premio se cobra una y otra vez |
| SH-07 | Copias simultáneas ganan la carrera | El cupón se canjea varias veces a la vez |
| SH-08 | Alguien entra donde no debe | Un documento archivado lo abre cualquiera |

## En qué se diferencia

No es otro escáner de parámetros. La unidad de análisis es la **secuencia**, no la petición. Entiende los eventos que quitan autoridad (cierre de sesión, cambio de rol, revocación, cambio de contraseña, cesión de propiedad, reembolso) y los desliza a propósito por el flujo, repitiendo peticiones congeladas al cruzar el corte y comparando cada respuesta con tres controles: la misma petición antes del cambio, un gemelo recién conectado y un visitante anónimo. La diferencia entre ellos es la diferencia entre un fallo real y el ruido.

## Primeros pasos

Necesitas Python 3.11 o posterior. No hay nada que instalar.

```
python -m sequence_hunter serve
```

Abre `http://127.0.0.1:5620`. En VS Code, F5 también funciona. La consola abre con un laboratorio de práctica, **Bóveda**, que tiene diez fallos sembrados a propósito (y una copia corregida, para demostrar que no da falsas alarmas). Pulsa **Buscar fallos**.

Para comprobar el detector contra la lista sembrada desde la terminal:

```
python -m sequence_hunter demo
```

## Contra tu propio objetivo

1. Escribe un escenario, o grábalo: abre la pestaña **Grabar**, usa la aplicación a través del espejo incluido y Sequence Hunter redacta el escenario por ti. También puedes importar un archivo `Save items` de Burp Suite o un HAR del navegador.
2. Para cualquier cosa que no sea tu propio localhost, el escenario debe llevar un bloque `authorization` — el host, una referencia al permiso escrito y una fecha de vencimiento. Sin él, solo se permiten direcciones locales.
3. Lanza la búsqueda. Exporta el resultado como HTML, Markdown, SARIF (para la pestaña Security de GitHub), JUnit (para CI) o JSON. Cada hallazgo viene además como un programa de Python suelto que lo reproduce, sin claves dentro.

## Burp Suite

- Envía las peticiones elegidas directo a la consola: instala `burp/sequence_hunter_burp.py` en Burp (Jython 2.7) y usa el clic derecho en el HTTP history.
- O pasa el tráfico de Sequence Hunter por Burp: `python -m sequence_hunter serve --proxy http://127.0.0.1:8080`.

## Comandos

| Comando | Qué hace |
|---|---|
| `serve` | Abre la consola web y el laboratorio de práctica |
| `demo` | Caza en ambos laboratorios y compara con los fallos sembrados |
| `hunt <escenario>` | Busca fallos; `--out` escribe todos los formatos de informe |
| `replay <escenario> <resultado>` | Repite los hallazgos guardados para ver qué ya se corrigió |
| `verify <resultado>` | Comprueba que la evidencia no fue alterada |
| `record <objetivo>` | Graba una secuencia mientras usas la aplicación |
| `draft <captura>` | Convierte un archivo de Burp o HAR en escenario |

## Seguridad

Sequence Hunter es para pruebas autorizadas de tus propios sistemas. Rechaza cualquier host que no sea local sin un bloque de autorización escrita, mantiene un presupuesto de peticiones y un límite de ritmo, y no sigue redirecciones. Los informes que genera ocultan las credenciales que ve y sellan cada paso en una cadena de huellas. Un escenario que grabes puede contener claves de prueba que escribiste; se guarda solo en tu carpeta local `data/`, así que no compartas uno que lleve credenciales reales.

## Licencia

[AGPL-3.0-or-later](LICENSE). El núcleo es abierto; ver [docs/OPEN-CORE.md](docs/OPEN-CORE.md).
