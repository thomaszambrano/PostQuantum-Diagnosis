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
| [docs/08-el-codigo.md](docs/08-el-codigo.md) | El código que ya existe: mapa del paquete, cómo se revisa un host, cómo sale el informe, qué cambio merece aviso, quién puede mandar el mensaje mensual, cuándo le toca revisión a cada cliente y lo que aprendió contra la red de verdad |

## Estado del desarrollo

El plan está escrito por fases, pero el código no avanza en ese orden: lo que ya
existe es el núcleo técnico de las fases 1 y 2, porque es la parte que se puede
construir y verificar sin tener clientes todavía.

| Pieza | Estado | Dónde |
| --- | --- | --- |
| Alcance autorizado aplicado en el código | Construido | `pqd/alcance.py` |
| Bitácora de auditoría append-only | Construido | `pqd/auditoria.py` |
| Almacén de evidencia con huella SHA-256 | Construido | `pqd/evidencia.py` |
| Revisión externa de un host: TLS, grupo negociado y certificado | Construido | `pqd/revision.py`, `pqd/escaneres/` |
| Correo y dominio (SPF, DKIM, DMARC) | Construido | `pqd/escaneres/correo.py` |
| Indicador de avance poscuántico | Construido | `pqd/indicador.py` |
| Foto de una revisión y comparación mes a mes | Construido | `pqd/estado.py` |
| Informe en español con priorización y aprobación | Construido | `pqd/informe.py` |
| Decisión de alerta: qué merece aviso y qué se descarta | Construido | `pqd/alerta.py` |
| Borrador mensual del agente y política de aprobación | Construido | `pqd/mensual.py` |
| Calendario de revisiones por cliente | Construido | `pqd/calendario.py` |
| Banco de preguntas del cuestionario | **Bloqueado a propósito** | Depende del perfil de cliente que ninguna entrevista confirmó |
| Envío del mensaje al cliente | Pendiente | La decisión y el borrador están; falta la capa que manda |
| Cuestionario adaptativo, evaluación de proveedores, CBOM | Fase 3 | — |

**Esto no significa que el producto esté validado.** Significa que el núcleo
corre y está probado: 485 pruebas, ninguna toca la red, y los módulos donde
viven las reglas no negociables están al 100% de cobertura. Lo que falta es
justamente lo que no se puede escribir solo: entrevistas, pilotos, el contrato
modelo revisado por un abogado y el precio. Mientras eso no exista, construir el
cuestionario es la parte con más riesgo de desperdicio, y por eso está detenida
a propósito y no por olvido.

El detalle de cada módulo, con las decisiones que hay detrás, está en
[docs/08-el-codigo.md](docs/08-el-codigo.md).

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
  que lo respalda no entra al informe, y una alerta sin evidencia no se construye:
  `Hallazgo` y `Alerta` fallan al crearse, no después.
- **Una persona aprueba todo lo que sale al cliente**, al menos con los primeros
  clientes; después se relaja por tipo de alerta y nunca en bloque, con nombre y
  razón escritos (`mensual.Politica`). `informe.Informe.para_enviar()` falla mientras nadie haya aprobado:
  la regla vive en una excepción, no en un párrafo.
- **Registro completo de lo que hace el agente**, para auditoría.

> Los plazos, umbrales y precios de este plan son propuestas de trabajo, no datos
> de mercado confirmados. Se ajustan con las entrevistas de la Fase 0.

## Desarrollo

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest                      # toda la suite
.venv/bin/pytest -m "not entorno"     # solo las herméticas, como el CI
```

El producto envuelve herramientas del sistema a propósito y **no tiene
dependencias de ejecución**. Las revisiones reales necesitan OpenSSL 3.5 o
superior: por debajo, un servidor que ya soporta intercambio híbrido se
informa como clásico, y el código se niega a correr para no dar ese falso
negativo.

Las pruebas no tocan la red ni lanzan procesos. Un descuido que dejara una
prueba escaneando un host real convertiría el CI en un escáner sin
autorización escrita, así que el guardarraíl está en `pruebas/conftest.py` y lo
impide por construcción. Una prueba que de verdad necesite el entorno se marca
con `@pytest.mark.entorno` y el CI la excluye.

### Criterios de aprobación del CI

| Criterio | Por qué |
| --- | --- |
| Pruebas en Python 3.11 a 3.14 | 3.11 es el mínimo real: `tomllib` entró en la biblioteca estándar ahí |
| `pqd/alcance.py` y `pqd/evidencia.py` al 100% de cobertura | Son los módulos donde viven las reglas no negociables. Una rama sin probar ahí es una vía para escanear fuera de la autorización o para que un hallazgo entre al informe sin evidencia |
| El resto del paquete por encima del 90% | Umbral general |
| El paquete se instala y se importa desde fuera del repositorio | Sin esto, un error de empaquetado solo aparece al desplegar |
| Ninguna dependencia de ejecución | Una dependencia nueva debe ser una decisión, no el accidente de un commit |
| Ningún dato de cliente versionado y reglas del `.gitignore` intactas | El repositorio es público y un informe de debilidades es información sensible |

## Licencia

[MIT](LICENSE). Copyright (c) 2026 Thomas Osorio Zambrano.

La licencia cubre el código de este repositorio. No cubre, ni autoriza, revisar
sistemas ajenos: eso necesita autorización escrita del dueño de los sistemas
(ver [docs/06-seguridad-y-legal.md](docs/06-seguridad-y-legal.md)).
