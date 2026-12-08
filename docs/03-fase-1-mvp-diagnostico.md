# 03 · Fase 1 — MVP del diagnóstico, semiartesanal (semanas 3–8)

**Objetivo:** entregar el diagnóstico a los 3 pilotos con herramientas abiertas y el
informe armado a mano o con plantilla. Aún no se automatiza.

La revisión poscuántica externa ya es posible: se puede
[detectar el intercambio de llaves híbrido](https://eprint.iacr.org/2026/834) (por
ejemplo X25519MLKEM768) mirando el saludo inicial de la conexión.

## Alcance de la primera versión

| Entra en la primera versión | Queda fuera |
| --- | --- |
| Cuestionario de unas 40 preguntas en tres bloques: identidad y accesos, copias de seguridad, respuesta a incidentes | Monitoreo dentro de la red del cliente |
| Correo y dominio (SPF, DKIM, DMARC), certificados y servicios expuestos | Pruebas de intrusión automáticas |
| Revisión poscuántica externa: versión de TLS, intercambio de llaves y algoritmo de firma del certificado | Inventario de código (después, con CBOMkit) |
| Informe con hallazgos: qué pasa, por qué importa, cómo arreglarlo, esfuerzo y prioridad | Plataforma de capacitación y simulacros de phishing |
| Comparación mes a mes y alertas de cambios (manual al inicio) | Certificado de que la empresa está segura |

## Tres cuidados técnicos que ya se ven

- **Herramienta de prueba actualizada.** Un cliente con OpenSSL 3.0
  [puede informar "clásico" aunque el servidor ya soporte el híbrido](https://www.bitdoze.com/check-post-quantum-tls-ssh/);
  hace falta OpenSSL 3.5 o superior para no dar falsos negativos.
- **Calificaciones que no cuentan lo poscuántico.** Un estudio
  [encontró que testssl.sh y ssh-audit no reflejan lo poscuántico en su nota global](https://arxiv.org/pdf/2609.07849),
  así que ese indicador hay que calcularlo aparte.
- **Lo gratuito ya existe para un dominio.** DigiCert ofrece una
  [revisión gratuita de TLS poscuántico](https://www.digicert.com/pqc-checker). La
  ventaja no puede ser esa sola revisión sino combinarla con seguridad general,
  informe en español, seguimiento y apoyo local.

## Entregables de desarrollo

- Banco de preguntas del cuestionario (versión 1, fija).
- Scripts de revisión externa sobre dominios autorizados, con validación de alcance.
- Plantilla de informe en español con el esquema de priorización.
- Almacén de evidencia: cada hallazgo guarda la salida de la herramienta.

## Criterio de avance

Seguir a la Fase 2 **si 2 pilotos dicen que pagarían y 1 acepta una mensualidad**.
