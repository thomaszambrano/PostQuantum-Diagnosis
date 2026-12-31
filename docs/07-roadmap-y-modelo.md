# 07 · Roadmap y modelo de ingresos

## Línea de tiempo y criterios de avance

Cada fase tiene una condición para pasar a la siguiente. Los plazos y umbrales son
una propuesta, no datos.

| Fase | Plazo | Criterio para avanzar |
| --- | --- | --- |
| 0 · Validación | Semanas 1–2 | ≥ 3 de 10 empresas describen un dolor concreto |
| 1 · MVP del diagnóstico | Semanas 3–8 | 2 pilotos pagarían y 1 acepta mensualidad |
| 2 · Vigilancia automatizada | Meses 3–5 | 5 clientes de pago que se mantienen tras el primer trimestre |
| 3 · Ampliación | Mes 6+ | — (crecimiento y nuevas líneas) |

Si la Fase 0 no pasa, se pivota a capacitación y diagnósticos sueltos.

## Modelo de ingresos

No tengo precios de Colombia, así que no pongo cifras inventadas: el precio se fija
en las entrevistas, probando dos o tres niveles.

| Oferta | Cobro | Qué se entrega |
| --- | --- | --- |
| Diagnóstico inicial | Pago único | Informe con prioridades y plan de 90 días |
| Vigilancia mensual | Mensualidad por empresa o por dominio | Revisión externa, alertas y avance poscuántico |
| Validación puntual | Por proyecto | Prueba acotada, hecha por una persona |
| Paquete para proveedores | Pago único más mensualidad | Respuestas y evidencias para cuestionarios de sus clientes |

**Referencias de fuera:** una consultora del Reino Unido publica diagnósticos
[desde £4.875 y de 2 a 3 semanas](https://pqcconsultancy.com/), y regala el escaneo
de código. Es un punto de comparación, no un precio para Colombia.

El diagnóstico paga el arranque; el negocio sostenible es la mensualidad. Por eso
conviene medir cuántos clientes se quedan después de los tres primeros meses.

## Decisiones para esta semana

- [ ] Confirmar el cliente inicial (pequeñas, medianas o empresas que exportan
  software).
- [ ] Listar 10 empresas conocidas para las entrevistas.
- [ ] Redactar el contrato modelo de autorización y revisarlo con un abogado.
- [ ] Repartir tareas: quién arma las preguntas, quién el script de revisión externa
  y quién el informe.
- [ ] Probar la revisión externa con 3 dominios propios, con OpenSSL 3.5 o superior.
- [x] Definir qué herramientas puede usar el agente y cómo se valida la lista de
  dominios autorizados. Resuelto en el código: solo `openssl` y `dig`, de lectura,
  y la lista se valida en `pqd/alcance.py` antes de cualquier conexión.
- [ ] Definir el nombre y la oferta en una página para mostrar en las entrevistas.
