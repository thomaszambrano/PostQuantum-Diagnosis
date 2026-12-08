# 01 · Arquitectura y qué partes son agénticas

## Cómo funciona

Nada se revisa sin la autorización del cliente. La vista externa solo usa lo que
cualquiera ve desde internet; la validación puntual la hace una persona y solo con
alcance acordado.

El flujo del servicio tiene cinco pasos y uno opcional:

1. **Autorización** — contrato que fija dominios, fechas, frecuencia y
   responsabilidades.
2. **Diagnóstico** — cuestionario sobre la ciberseguridad del negocio.
3. **Vista externa** — reconocimiento de lo expuesto a internet.
4. **Informe** — hallazgos ordenados por riesgo, con pasos concretos.
5. **Vigilancia mensual** — revisión programada, comparación y alertas.
6. _(Opcional)_ **Validación puntual** — prueba acotada hecha por una persona.

## Capas del software

- **Escáneres (herramientas fijas y deterministas).** Inspección del saludo TLS,
  certificados, DNS y correo. Son código fijo, no decisiones del modelo. Validan
  siempre la lista de dominios autorizados.
- **Capa de agente.** Interpreta resultados, redacta, prioriza y da seguimiento.
  Decide qué herramienta correr sobre qué activo, pero nunca fuera del alcance.
- **Almacén de evidencia.** Cada hallazgo guarda la salida de la herramienta que lo
  respalda.
- **Registro de auditoría.** Todo lo que hizo el agente queda registrado.
- **Aprobación humana.** Una persona revisa lo que sale al cliente.

## Qué partes pueden ser agénticas

El agente interpreta, redacta y da seguimiento; una persona fija el alcance y
aprueba todo lo que sale al cliente. Los escáneres siguen siendo herramientas
fijas, no decisiones del modelo.

| Paso | ¿Agéntico? | Qué hace el agente | Qué queda en manos de una persona |
| --- | --- | --- | --- |
| Autorización y alcance | No | Solo redacta el borrador del documento de alcance | Definir el alcance y firmar con el cliente |
| Diagnóstico | Sí, mucho | Cuestionario adaptativo: pregunta según lo respondido, pide aclaraciones y lee las políticas que suban | Revisar las conclusiones antes del informe |
| Vista externa | Parcial | Elige qué herramienta corre sobre cada activo autorizado, interpreta resultados, quita duplicados y falsos positivos | Mantener la lista de dominios autorizados |
| Evaluación de proveedores | Sí | Genera las preguntas para cada proveedor, lee su documentación pública y clasifica cada respuesta con su evidencia | Decidir a qué proveedores preguntar |
| Informe | Sí, con revisión | Redacta en español, ordena por riesgo para ese negocio y propone pasos concretos | Aprobar antes de enviar |
| Vigilancia mensual | Sí, el mejor candidato | Corre sola cada mes, compara con el anterior, decide qué cambio merece aviso y deja redactado el mensaje | Aprobar los avisos al principio |
| Validación puntual | No al inicio | Nada: es la parte con más riesgo legal | Hacerla manual, con alcance acordado |

La primera pieza agéntica que conviene construir es la **vigilancia mensual con el
informe automático**, porque es la que más se repite y la que justifica la
mensualidad. El cuestionario adaptativo y la evaluación de proveedores vienen
después.

## Reglas de diseño para que sea confiable

- **El alcance se aplica en el código, no en el prompt.** Las herramientas validan
  siempre una lista de dominios autorizados, así el agente no puede escanear nada
  fuera de ella aunque se equivoque.
- **Solo herramientas de lectura.** Sin explotación ni cambios en los sistemas del
  cliente.
- **Cada hallazgo lleva la salida de la herramienta como evidencia.** Un hallazgo
  sin evidencia no entra al informe.
- **Una persona aprueba lo que sale al cliente**, al menos con los primeros
  clientes.
- **Registro completo de lo que hizo el agente**, para auditoría y para demostrar
  que actuó dentro de la autorización.
