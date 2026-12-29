# Los ocho detectores

Cada detector nace de una pregunta sobre el orden. Todos siguen la misma disciplina: provocar, comparar con los controles y confirmar.

## SH-01 · La credencial sobrevive al cierre
**Pregunta:** tras cerrar o revocar la sesión, ¿una petición vieja todavía funciona?
**Cómo:** se congela una petición, ocurre el evento que revoca, y se repite la petición congelada. Como el evento revoca, basta con que el anónimo reciba un no y la petición vieja un sí.
**Arreglo:** consultar en cada petición si la sesión sigue activa; al cambiar la contraseña o desactivar la cuenta, revocar todas las sesiones.

## SH-02 · El permiso retirado sigue funcionando
**Pregunta:** tras bajar el rol, ¿la acción que el nuevo rol no permite sigue saliendo?
**Cómo:** se compara contra un gemelo recién conectado con el rol nuevo. Si el gemelo recibe un no y la petición vieja un sí, el permiso quedó atrapado en la credencial o en una caché. El modo *caliente* (usar la acción antes del cambio) frente al *frío* (no usarla) distingue una caché de un token que no se vuelve a consultar.
**Arreglo:** leer el permiso actual desde la base de datos; si hay caché, borrarla al cambiar rol, equipo o dueño.

## SH-03 · Una sesión revocada vuelve a la vida
**Pregunta:** ¿hay un segundo evento que borre una revocación anterior?
**Cómo:** se combinan dos eventos. Solo es SH-03 si por separado ninguno lo provoca y en el orden contrario tampoco: la prueba de que importa este orden exacto.
**Arreglo:** tratar la revocación como definitiva; actualizar solo el campo que cambia, en vez de recrear el registro.

## SH-04 · Se puede saltar un paso obligatorio
**Pregunta:** sin el paso previo que `requires` declara, ¿la acción funciona igual?
**Cómo:** se arma la secuencia sin el requisito y se envía la acción.
**Arreglo:** comprobar en el servidor el estado del proceso antes de cada acción.

## SH-05 · La acción ignora que su requisito se deshizo
**Pregunta:** si el requisito se deshace (un reembolso tras un pago), ¿la acción sigue?
**Cómo:** se hace el requisito, se ejecuta el evento `undo`, y se envía la acción.
**Arreglo:** comprobar el estado actual, no si algo ocurrió alguna vez; un solo campo de estado.

## SH-06 · Una acción de un solo uso se repite
**Pregunta:** una acción marcada `once`, ¿tiene efecto dos veces al repetirla?
**Cómo:** se observa un número (un saldo) antes, después de la primera y después de la segunda. Si cambia las dos veces, se repitió.
**Arreglo:** registrar el uso con una restricción única y rechazar la repetición.

## SH-07 · Copias simultáneas ganan la carrera
**Pregunta:** si varias copias llegan en el mismo instante, ¿cuentan más de una vez?
**Cómo:** ocho copias de la misma petición esperan en una barrera y se sueltan juntas. Si más de una tiene efecto, hay carrera. Solo se busca si la repetición tranquila (SH-06) ya se rechaza.
**Arreglo:** comprobar y cambiar en una sola operación atómica.

## SH-08 · Alguien entra donde no debe
**Pregunta:** una acción con lista `only`, ¿la puede hacer otra persona, quizá tras un cambio de estado?
**Cómo:** se intenta con la sesión de un extraño, antes y después de cada evento (como archivar).
**Arreglo:** comprobar el dueño del objeto en todos sus estados.

## Cómo se decide la gravedad
`crítica` para SH-03 (combinación de eventos que revive un acceso muerto). `alta` para el resto. En SARIF se traduce a `security-severity` 9.3 y 8.0.
