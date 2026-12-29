# Cómo se evita la explosión combinatoria

Si una secuencia tiene *n* pasos, mezclarlos todos da *n!* órdenes. Con los 23 pasos del laboratorio serían más de 10²¹: imposible probarlos todos. Sequence Hunter nunca lo intenta. En su lugar aplica cuatro recortes.

## 1. Solo los órdenes que importan
No mezcla cualquier par de pasos. Parte del recorrido normal y mueve únicamente los **eventos que quitan permisos** a través de las acciones. El resto del orden se deja como está. Una acción solo se cruza con los eventos que afectan a *su* actor.

## 2. Lo que depende de un paso viaja con él
Si para quitar un paso hay que quitar también todo lo que usa sus datos, el generador lo calcula (`dependents`) y arma la secuencia más corta que todavía tiene sentido. No prueba órdenes que ni siquiera se podrían ejecutar.

## 3. De lo simple a lo complejo, con memoria
Los experimentos se entregan por tamaño: primero un evento, luego dos, luego tres (según `--depth`). Mientras avanza, mira los hallazgos ya hechos: si una cadena corta ya falla, no gasta peticiones en las cadenas largas que la contienen. Un fallo con un evento hace innecesarias las pruebas con dos que empiezan igual.

## 4. Reducir después de encontrar
Encontrar el fallo y *explicarlo* son cosas distintas. Una vez hallado, se le quita un paso cada vez; si el fallo persiste, ese paso sobraba. El resultado son los pasos mínimos. Esto no ahorra búsqueda, pero convierte una secuencia larga en una prueba que un desarrollador lee en segundos.

## El número que lo demuestra
Cada informe trae `stats.possible_orders` (el *n!* de fuerza bruta) y `stats.requests` (lo que de verdad se gastó). En el laboratorio son unas 8 000 peticiones frente a más de 10²¹ órdenes posibles: la diferencia entre segundos y nunca.

## Por qué es fiable
Cada hallazgo se confirma varias veces (`--tries`, 3 por defecto) para descartar la casualidad, sobre todo en las carreras, que por naturaleza no siempre salen. El campo `confirmed` dice cuántas de esas veces se reprodujo.
