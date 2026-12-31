# 04 · Fase 2 — Vigilancia automatizada (meses 3–5)

**Objetivo:** convertir el diagnóstico en un servicio recurrente que corre solo cada
mes. Es la primera pieza verdaderamente agéntica y la que justifica la mensualidad.

## Qué se construye

> **Estado:** el núcleo de esta fase está construido y probado. La revisión
> programada vive en `pqd/calendario.py`, la comparación en `pqd/estado.py` y
> `pqd/indicador.py`, la decisión de alerta en `pqd/alerta.py` y el borrador con
> su aprobación en `pqd/mensual.py`. Falta la capa que manda el mensaje: la
> decisión y el borrador quedan en estructuras que esa capa puede leer.

- **Revisión programada.** Los escáneres de la vista externa corren en un calendario
  por cliente, siempre contra la lista de dominios autorizados.
- **Comparación con el mes anterior.** El sistema guarda el estado de cada mes y
  detecta qué cambió.
- **Alertas de cambios que importan.** El agente decide qué cambio merece aviso
  (por ejemplo, un certificado que vuelve a configuración clásica, un servicio nuevo
  expuesto, un vencimiento cercano) y descarta el ruido.
- **Borrador del informe redactado por el agente.** Cada mes deja listo el mensaje
  al cliente, que una persona aprueba antes de enviar.

## Por qué esta es la mejor candidata agéntica

Es el trabajo que más se repite, el más tedioso de hacer a mano y el que mejor
justifica un cobro mensual. Correr sola, comparar y redactar es exactamente lo que
un agente hace bien, y el riesgo se controla porque todo es de lectura y sobre
alcance autorizado.

## Reglas que se mantienen

- El alcance sigue aplicándose en el código.
- Cada alerta conserva su evidencia.
- La aprobación humana de los avisos se mantiene al menos durante los primeros
  clientes; después se puede relajar por tipo de alerta, no en bloque.
- Todo queda en el registro de auditoría.

## Criterio de avance

Seguir a la Fase 3 **si hay 5 clientes de pago y se mantienen después del primer
trimestre**.
