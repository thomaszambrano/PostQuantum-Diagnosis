# PostQuantum-Diagnosis

Plan de desarrollo de un software de diagnóstico de ciberseguridad y preparación
poscuántica para empresas, con un componente de reconocimiento externo (seguridad
ofensiva autorizada) y vigilancia mensual.

El servicio tiene dos partes:

1. **Diagnóstico inicial** — un informe con prioridades sobre la ciberseguridad
   general del negocio y su estado de migración poscuántica (PQC).
2. **Vigilancia mensual** — revisión automatizada de lo que se ve desde internet,
   comparación mes a mes y un indicador de avance poscuántico.

No es un software que lo hace todo ni un ataque automático. El componente ofensivo
se limita a reconocimiento externo (lo que cualquiera ve desde internet) y a
validaciones puntuales hechas por una persona, siempre con alcance autorizado por
escrito.

## Para quién

Pymes y medianas empresas colombianas con equipo de TI pequeño o externo,
empezando por las que venden software o servicios a clientes en EE. UU. o Europa
—donde la presión por la migración poscuántica llega antes a través de los
cuestionarios de sus clientes.

## Cómo está organizado este repositorio

El plan está dividido en **fases de desarrollo**. Cada fase tiene un objetivo, un
alcance concreto y un criterio de avance antes de pasar a la siguiente.

| Documento | Contenido |
| --- | --- |
| [docs/00-vision-y-alcance.md](docs/00-vision-y-alcance.md) | Qué construimos, para quién, supuestos y alcance |
| [docs/01-arquitectura.md](docs/01-arquitectura.md) | Componentes, qué partes son agénticas y reglas de diseño |
| [docs/02-fase-0-validacion.md](docs/02-fase-0-validacion.md) | Validación de mercado antes de escribir código (semanas 1–2) |
| [docs/03-fase-1-mvp-diagnostico.md](docs/03-fase-1-mvp-diagnostico.md) | MVP semiartesanal: cuestionario, revisión externa e informe (semanas 3–8) |
| [docs/04-fase-2-vigilancia-automatizada.md](docs/04-fase-2-vigilancia-automatizada.md) | Vigilancia programada, alertas e informe agéntico (meses 3–5) |
| [docs/05-fase-3-ampliacion.md](docs/05-fase-3-ampliacion.md) | Cuestionario adaptativo, evaluación de proveedores, CBOM (mes 6+) |
| [docs/06-seguridad-y-legal.md](docs/06-seguridad-y-legal.md) | Reglas de diseño seguro y requisitos legales |
| [docs/07-roadmap-y-modelo.md](docs/07-roadmap-y-modelo.md) | Línea de tiempo, criterios de avance y modelo de ingresos |

## Reglas no negociables

Estas reglas valen para todas las fases y se aplican en el código, no solo en la
documentación:

- **El alcance se aplica en el código.** Las herramientas validan siempre una lista
  de dominios autorizados; nada se escanea fuera de ella.
- **Solo herramientas de lectura.** Sin explotación ni cambios en los sistemas del
  cliente.
- **Autorización escrita antes de cualquier revisión.** Revisar sistemas ajenos sin
  permiso puede ser delito en Colombia (Ley 1273 de 2009).
- **Cada hallazgo lleva su evidencia.** Un hallazgo sin la salida de la herramienta
  que lo respalda no entra al informe.
- **Una persona aprueba todo lo que sale al cliente**, al menos con los primeros
  clientes.
- **Registro completo de lo que hace el agente**, para auditoría.

> Los plazos, umbrales y precios de este plan son propuestas de trabajo, no datos
> de mercado confirmados. Se ajustan con las entrevistas de la Fase 0.
