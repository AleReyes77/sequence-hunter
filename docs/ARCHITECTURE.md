# Arquitectura

Sequence Hunter es una tubería corta. Cada módulo hace una cosa y pasa el resultado al siguiente.

```
escenario ─▶ model ─▶ variations ─▶ player ─▶ compare ─▶ hunter ─▶ export
                 │         (qué probar)  (ejecutar)  (¿permite?)  (confirmar,     (informes)
                 │                                                 reducir, agrupar)
   capture/draft ┘  (grabar o importar tráfico y redactar el escenario)
```

| Módulo | Responsabilidad |
|---|---|
| `model.py` | El vocabulario: Step, Event, Scenario. Lee el JSON y rechaza referencias rotas. |
| `scope.py` | El límite de alcance: solo local sin autorización escrita; presupuesto y ritmo. |
| `client.py` | Envía una petición HTTP exacta por conexión. No sigue redirecciones. |
| `compare.py` | Traduce una respuesta a `permite / niega / otro / error` y mide diferencias. |
| `player.py` | Reproduce una lista de acciones en un mundo limpio y aislado. |
| `variations.py` | Genera los experimentos: qué orden probar y en qué modo. |
| `hunter.py` | Dirige todo: controles, confirmación, reducción, agrupación por causa, matriz. |
| `evidence.py` | Oculta las claves y encadena las huellas de cada paso. |
| `capture.py` | Grabadora local, lector de Burp y HAR. |
| `draft.py` | Convierte tráfico grabado en un escenario con personas y eventos. |
| `export.py` | HTML, Markdown, SARIF, JUnit, JSON y programas de repetición. |
| `console.py` | Servidor web local que maneja la interfaz. |
| `rules.py` | Los ocho tipos de fallo, con su gravedad, CWE y arreglo. |

## Las tres ideas que lo sostienen

**Mundos limpios.** Cada experimento empieza desde cero: un `reset` deja la aplicación como nueva, y el `World` no comparte sesiones ni cookies con ningún otro. Así, si un fallo aparece, es por el orden que se probó, no por restos de un intento anterior.

**Controles, no corazonadas.** Que una petición vieja responda 200 no basta. Se compara contra la misma petición *antes* del cambio (debía permitir), contra un gemelo recién conectado (la referencia de lo que debería pasar ahora) y contra un anónimo (que siempre debe recibir un no). Solo cuando los controles encajan y la petición vieja se desvía, es un hallazgo.

**Reducir y confirmar.** Un hallazgo se repite varias veces para descartar la casualidad, y se le quitan pasos uno a uno mientras el fallo siga vivo. Lo que queda son los pasos mínimos: la prueba más corta posible.

Ver también [SCORING.md](SCORING.md), [DETECTORS.md](DETECTORS.md), [SCENARIO-FORMAT.md](SCENARIO-FORMAT.md) y [OPEN-CORE.md](OPEN-CORE.md).
