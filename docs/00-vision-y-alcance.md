# 00 · Visión y alcance

## Qué construimos

Un servicio en dos partes:

- **Diagnóstico inicial** que entrega un informe con prioridades sobre la
  ciberseguridad del negocio y su estado de migración poscuántica.
- **Vigilancia mensual** de lo que se ve desde internet, con alertas de cambios y un
  indicador de avance poscuántico.

El valor no está en una herramienta suelta, sino en combinar seguridad general y
postura poscuántica, con informe en español, seguimiento y apoyo local.

## El componente ofensivo, acotado

El software es de "ciberseguridad ofensiva" en un sentido estricto y legal:

- **Reconocimiento externo**: solo lo que cualquiera puede observar desde internet
  (versión de TLS, intercambio de llaves, algoritmo de firma del certificado,
  configuración de correo y dominio, servicios expuestos).
- **Validación puntual**: pruebas acotadas hechas por una persona, nunca de forma
  autónoma, y solo sobre el alcance acordado por escrito.

Queda **explícitamente fuera**: la explotación de vulnerabilidades, las pruebas de
intrusión automáticas sin supervisión y cualquier cambio en los sistemas del
cliente. Esa frontera es lo que mantiene el producto del lado legítimo y vendible.

## Supuestos de trabajo

Corríjanse los que no apliquen a medida que se validan:

- **Cliente inicial**: pymes y medianas empresas colombianas con equipo de TI
  pequeño o externo, empezando por las que exportan software o servicios.
- **Equipo**: pocas personas, con al menos un desarrollador y poco tiempo; por eso
  se usan herramientas abiertas y se construye solo el pegamento y el informe.
- **Ingreso**: un pago por el diagnóstico y una mensualidad por la vigilancia.

## El detonante del mercado

La presión por migrar a criptografía poscuántica llega a las empresas colombianas
sobre todo a través de los cuestionarios de seguridad de sus clientes
internacionales ("harvest now, decrypt later", preguntas a proveedores, plazos de
reducción de vida de certificados). El producto convierte esa presión difusa en un
diagnóstico concreto y un plan.

## Lo que NO es

- No es un SIEM ni un EDR dentro de la red del cliente.
- No es una plataforma de capacitación ni simulacros de phishing.
- No es un certificado de que "la empresa está segura".
- No es un pentest autónomo.
