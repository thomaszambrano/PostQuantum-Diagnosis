"""Qué cambio merece aviso y qué es ruido.

Issue #18. `estado.comparar` y `indicador.comparar` dicen *qué cambió*; este
módulo decide *qué de eso se dice*, y con cuánta urgencia.

Cinco reglas, todas aprendidas de lo que sale mal cuando no están:

1. **Nada se descarta en silencio.** Cada cambio que no produce alerta queda
   registrado con la razón por la que no la produjo. Un filtro que esconde lo
   que descartó no se puede revisar, y este es un producto cuyo argumento
   entero es que se puede revisar.
2. **Toda alerta lleva su evidencia.** Como el `Hallazgo`: una alerta sin la
   captura que la respalda no se construye, levanta `ValueError`.
3. **No poder comprobar algo no es que haya mejorado ni que haya empeorado.**
   Un host que este mes no respondió genera un aviso que dice justamente eso,
   nunca uno que diga que su hallazgo se resolvió.
4. **Un host nuevo no "estrena" hallazgos.** No hay con qué comparar, así que
   sus hallazgos graves se avisan como la primera vez que se ve ese host, no
   como algo que apareció.
5. **Si el producto cambió entre los dos meses, la comparación no es limpia**,
   y eso se avisa antes que cualquier otra cosa: una mejora del escáner se lee
   igual que un cambio en la infraestructura del cliente.

Lo que este módulo no hace: enviar. El borrador mensual y su aprobación son el
issue #19; acá solo se decide, y la decisión queda en una estructura que esa
capa puede leer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .estado import ComparacionDeEstados
from .evidencia import SEVERIDADES
from .indicador import ETIQUETAS
from .indicador import Comparacion as ComparacionDeIndicador

URGENCIAS = ("inmediata", "mensual")

CLASES_DE_ALERTA = (
    "comparacion_no_limpia",
    "retroceso_poscuantico",
    "hallazgo_nuevo",
    "severidad_al_alza",
    "host_nuevo",
    "host_retirado",
    "hallazgo_en_host_nuevo",
    "sin_comprobar",
    "persiste_critico",
)

# Severidad desde la que un hallazgo nuevo interrumpe el mes en vez de esperar
# al informe. "medio" espera; "alto" y "critico" no.
UMBRAL_INMEDIATO = SEVERIDADES.index("alto")
UMBRAL_DE_AVISO = SEVERIDADES.index("medio")


@dataclass(frozen=True)
class Alerta:
    clase: str
    urgencia: str
    objetivo: str
    titulo: str
    detalle: str
    evidencia: str
    datos: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.clase not in CLASES_DE_ALERTA:
            raise ValueError(f"clase de alerta desconocida: {self.clase!r}")
        if self.urgencia not in URGENCIAS:
            raise ValueError(f"urgencia desconocida: {self.urgencia!r}")
        if not self.evidencia:
            raise ValueError(
                f"la alerta {self.clase!r} sobre {self.objetivo!r} no tiene "
                "evidencia; sin evidencia no se avisa"
            )

    @property
    def orden(self) -> tuple[int, int, str, str]:
        """Inmediatas primero, y dentro de cada urgencia por tipo de alerta."""
        return (
            URGENCIAS.index(self.urgencia),
            CLASES_DE_ALERTA.index(self.clase),
            self.objetivo,
            self.titulo,
        )


@dataclass(frozen=True)
class Descarte:
    """Un cambio que se vio y no se avisó, con el motivo."""

    objetivo: str
    clave: str
    razon: str


@dataclass(frozen=True)
class Decision:
    cliente: str
    momento_anterior: str
    momento_actual: str
    alertas: tuple[Alerta, ...] = ()
    descartes: tuple[Descarte, ...] = ()

    @property
    def inmediatas(self) -> tuple[Alerta, ...]:
        return tuple(a for a in self.alertas if a.urgencia == "inmediata")

    @property
    def mensuales(self) -> tuple[Alerta, ...]:
        return tuple(a for a in self.alertas if a.urgencia == "mensual")

    @property
    def merece_aviso(self) -> bool:
        return bool(self.alertas)

    @property
    def merece_aviso_inmediato(self) -> bool:
        return bool(self.inmediatas)

    def resumen(self) -> dict[str, Any]:
        """Lo que el borrador mensual (#19) necesita leer."""
        return {
            "cliente": self.cliente,
            "momento_anterior": self.momento_anterior,
            "momento_actual": self.momento_actual,
            "merece_aviso": self.merece_aviso,
            "merece_aviso_inmediato": self.merece_aviso_inmediato,
            "inmediatas": [a.titulo for a in self.inmediatas],
            "mensuales": [a.titulo for a in self.mensuales],
            # El conteo de descartes va al resumen a propósito: que el informe
            # diga "se vieron 14 cambios y se avisaron 2" es la diferencia
            # entre un filtro revisable y uno que hay que creer.
            "descartados": len(self.descartes),
        }

    @property
    def comparacion_no_limpia(self) -> tuple[Alerta, ...]:
        """El aviso de que el producto cambió entre las dos revisiones.

        No es una alerta sobre un host: es cómo hay que leer todas las demás,
        así que va aparte y encabeza el mensaje.
        """
        return tuple(a for a in self.alertas if a.clase == "comparacion_no_limpia")

    @property
    def sobre_hosts(self) -> tuple[Alerta, ...]:
        return tuple(a for a in self.alertas if a.clase != "comparacion_no_limpia")

    def markdown(self) -> str:
        p: list[str] = [f"## Cambios desde la revisión del {self.momento_anterior}", ""]

        for a in self.comparacion_no_limpia:
            p.append(f"> **Atención.** {a.detalle}")
            p.append(f">")
            p.append(f"> Evidencia: `{a.evidencia}`")
            p.append("")

        if not self.sobre_hosts:
            p.append(
                "Ningún cambio de esta revisión merece aviso. "
                f"Se compararon y descartaron {len(self.descartes)} cambios; "
                "el detalle de cada uno queda en el registro."
            )
            p.append("")
            return "\n".join(p)

        for urgencia, titulo in (
            ("inmediata", "Requieren atención ahora"),
            ("mensual", "Para la revisión del mes"),
        ):
            grupo = [a for a in self.sobre_hosts if a.urgencia == urgencia]
            if not grupo:
                continue
            p.append(f"### {titulo}")
            p.append("")
            for a in grupo:
                p.append(f"- **{a.objetivo} — {a.titulo}.** {a.detalle}")
                p.append(f"  Evidencia: `{a.evidencia}`")
            p.append("")

        p.append(
            f"Se vieron {len(self.sobre_hosts) + len(self.descartes)} cambios "
            f"en total; {len(self.descartes)} no se avisaron por ser ruido, "
            "buenas noticias o puntos que van al informe y no a una alerta; "
            "cada uno queda en el registro con su motivo."
        )
        p.append("")
        return "\n".join(p)


def _urgencia_de(severidad: str) -> str:
    return (
        "inmediata"
        if SEVERIDADES.index(severidad) >= UMBRAL_INMEDIATO
        else "mensual"
    )


def _evidencia_del_host(comparacion: ComparacionDeEstados, objetivo: str) -> str:
    por_objetivo = comparacion.actual.por_objetivo
    if objetivo in por_objetivo:
        return por_objetivo[objetivo].evidencia
    return comparacion.anterior.por_objetivo[objetivo].evidencia


def _de_los_hallazgos(
    comparacion: ComparacionDeEstados,
) -> tuple[list[Alerta], list[Descarte]]:
    alertas: list[Alerta] = []
    descartes: list[Descarte] = []

    for c in comparacion.cambios:
        if c.clase == "aparecio":
            orden = SEVERIDADES.index(c.severidad_actual)
            if orden < UMBRAL_DE_AVISO:
                descartes.append(
                    Descarte(
                        objetivo=c.objetivo,
                        clave=c.clave,
                        razon=(
                            f"apareció con severidad {c.severidad_actual}: va "
                            "al informe del mes, no a un aviso"
                        ),
                    )
                )
                continue
            alertas.append(
                Alerta(
                    clase="hallazgo_nuevo",
                    urgencia=_urgencia_de(c.severidad_actual),
                    objetivo=c.objetivo,
                    titulo=c.titulo,
                    detalle=(
                        f"No estaba en la revisión anterior y ahora sí, con "
                        f"severidad {c.severidad_actual}."
                    ),
                    evidencia=c.evidencia_actual,
                    datos={"clave": c.clave, "severidad": c.severidad_actual},
                )
            )

        elif c.clase == "cambio_de_severidad":
            antes = SEVERIDADES.index(c.severidad_anterior)
            ahora = SEVERIDADES.index(c.severidad_actual)
            if ahora <= antes:
                descartes.append(
                    Descarte(
                        objetivo=c.objetivo,
                        clave=c.clave,
                        razon=(
                            f"bajó de {c.severidad_anterior} a "
                            f"{c.severidad_actual}: mejora, no alerta"
                        ),
                    )
                )
                continue
            alertas.append(
                Alerta(
                    clase="severidad_al_alza",
                    urgencia=_urgencia_de(c.severidad_actual),
                    objetivo=c.objetivo,
                    titulo=c.titulo,
                    detalle=(
                        f"Pasó de {c.severidad_anterior} a "
                        f"{c.severidad_actual} desde la revisión anterior."
                    ),
                    evidencia=c.evidencia_actual,
                    datos={
                        "clave": c.clave,
                        "severidad_anterior": c.severidad_anterior,
                        "severidad_actual": c.severidad_actual,
                    },
                )
            )

        elif c.clase == "sin_dato":
            # No se pudo comprobar. Ni resuelto ni vigente: sin dato.
            alertas.append(
                Alerta(
                    clase="sin_comprobar",
                    urgencia="mensual",
                    objetivo=c.objetivo,
                    titulo=f"No se pudo comprobar: {c.titulo}",
                    detalle=(
                        "El host no respondió en esta revisión, así que el "
                        "hallazgo del mes pasado no se pudo verificar. No se "
                        "afirma que esté resuelto ni que siga."
                    ),
                    evidencia=c.evidencia_anterior,
                    datos={"clave": c.clave},
                )
            )

        elif c.clase == "persiste":
            if c.severidad_actual == "critico":
                # Un crítico que lleva meses ahí no deja de ser crítico por
                # repetirse. Avisarlo es la diferencia entre un informe y un
                # recordatorio.
                alertas.append(
                    Alerta(
                        clase="persiste_critico",
                        urgencia="mensual",
                        objetivo=c.objetivo,
                        titulo=c.titulo,
                        detalle=(
                            "Sigue sin resolverse desde la revisión anterior "
                            "y mantiene severidad crítica."
                        ),
                        evidencia=c.evidencia_actual,
                        datos={"clave": c.clave},
                    )
                )
            else:
                descartes.append(
                    Descarte(
                        objetivo=c.objetivo,
                        clave=c.clave,
                        razon=(
                            f"sigue igual con severidad {c.severidad_actual}: "
                            "ya está en el informe, no es un cambio"
                        ),
                    )
                )

        elif c.clase == "resuelto":
            descartes.append(
                Descarte(
                    objetivo=c.objetivo,
                    clave=c.clave,
                    razon="ya no aparece y el host respondió: buena noticia",
                )
            )

        else:  # primera_lectura
            descartes.append(
                Descarte(
                    objetivo=c.objetivo,
                    clave=c.clave,
                    razon=(
                        "primera revisión que pudo leer este host: no se sabe "
                        "si ya estaba antes, así que no es un cambio"
                    ),
                )
            )

    return alertas, descartes


def _de_los_hosts(
    comparacion: ComparacionDeEstados,
) -> tuple[list[Alerta], list[Descarte]]:
    alertas: list[Alerta] = []
    descartes: list[Descarte] = []
    vigentes = comparacion.actual.por_objetivo

    for c in comparacion.cambios_de_host:
        evidencia = _evidencia_del_host(comparacion, c.objetivo)
        if c.clase == "host_nuevo":
            alertas.append(
                Alerta(
                    clase="host_nuevo",
                    urgencia="mensual",
                    objetivo=c.objetivo,
                    titulo="Host nuevo en la revisión",
                    detalle=(
                        "No estaba en la revisión anterior. No se sabe desde "
                        "cuándo está expuesto: lo único observado es que esta "
                        "revisión lo vio y la anterior no."
                    ),
                    evidencia=evidencia,
                )
            )
            # Sus hallazgos graves se avisan como primera lectura, no como
            # aparición: no hay mes anterior con el que compararlos.
            host = vigentes[c.objetivo]
            for h in host.hallazgos:
                if SEVERIDADES.index(h.severidad) < UMBRAL_INMEDIATO:
                    descartes.append(
                        Descarte(
                            objetivo=c.objetivo,
                            clave=h.clave,
                            razon=(
                                f"host nuevo, hallazgo de severidad "
                                f"{h.severidad}: va al informe del mes"
                            ),
                        )
                    )
                    continue
                alertas.append(
                    Alerta(
                        clase="hallazgo_en_host_nuevo",
                        urgencia=_urgencia_de(h.severidad),
                        objetivo=c.objetivo,
                        titulo=h.titulo,
                        detalle=(
                            f"Severidad {h.severidad} en un host que esta "
                            "revisión vio por primera vez. No se afirma que "
                            "sea nuevo: no hay revisión anterior que lo mire."
                        ),
                        evidencia=h.evidencia,
                        datos={"clave": h.clave, "severidad": h.severidad},
                    )
                )
        else:
            alertas.append(
                Alerta(
                    clase="host_retirado",
                    urgencia="mensual",
                    objetivo=c.objetivo,
                    titulo="Host fuera de la revisión",
                    detalle=(
                        "Estaba en la revisión anterior y no en esta. Puede "
                        "haber salido del alcance o haber dejado de "
                        "responder; conviene confirmarlo con el cliente."
                    ),
                    evidencia=evidencia,
                )
            )

    return alertas, descartes


def _del_indicador(
    comparacion: ComparacionDeIndicador,
) -> tuple[list[Alerta], list[Descarte]]:
    alertas: list[Alerta] = []
    descartes: list[Descarte] = []
    # `CambioHost` no carga evidencia; la del host la tiene el indicador.
    evidencias = {h.objetivo: h.evidencia for h in comparacion.actual.hosts}

    for c in comparacion.cambios:
        if c.clase == "retroceso":
            # El ejemplo del doc 04: un host que vuelve a intercambio clásico.
            alertas.append(
                Alerta(
                    clase="retroceso_poscuantico",
                    urgencia="inmediata",
                    objetivo=c.objetivo,
                    titulo="Retroceso en el intercambio de llaves",
                    detalle=(
                        f"Pasó de {ETIQUETAS[c.nivel_anterior]} a "
                        f"{ETIQUETAS[c.nivel_actual]}. Lo que ya resistía a "
                        "un atacante con computador cuántico dejó de "
                        "hacerlo, normalmente por un cambio de configuración "
                        "o de proveedor."
                    ),
                    evidencia=evidencias[c.objetivo],
                    datos={
                        "nivel_anterior": c.nivel_anterior,
                        "nivel_actual": c.nivel_actual,
                    },
                )
            )
        else:
            descartes.append(
                Descarte(
                    objetivo=c.objetivo,
                    clave=f"indicador:{c.clase}",
                    razon=(
                        f"{c.clase}: el estado poscuántico de este host no "
                        "empeoró"
                    ),
                )
            )

    return alertas, descartes


def decidir(
    estados: ComparacionDeEstados,
    indicador: ComparacionDeIndicador | None = None,
) -> Decision:
    """Convierte dos comparaciones en alertas, con el motivo de lo descartado.

    `indicador` es opcional porque la comparación de hallazgos ya se sostiene
    sola; cuando está, aporta el retroceso poscuántico, que es el único cambio
    que el otro lado no ve (un host puede volver a intercambio clásico sin que
    aparezca ni desaparezca ningún hallazgo).
    """
    alertas: list[Alerta] = []
    descartes: list[Descarte] = []

    aviso = estados.advertencia_de_version
    if aviso:
        # Va primero porque cambia cómo hay que leer todo lo demás.
        alertas.append(
            Alerta(
                clase="comparacion_no_limpia",
                urgencia="mensual",
                objetivo=estados.actual.cliente,
                titulo="La comparación no es limpia",
                detalle=aviso,
                evidencia=f"pqd {estados.anterior.version} -> {estados.actual.version}",
                datos={
                    "version_anterior": estados.anterior.version,
                    "version_actual": estados.actual.version,
                },
            )
        )

    for parte in (_de_los_hallazgos(estados), _de_los_hosts(estados)):
        alertas.extend(parte[0])
        descartes.extend(parte[1])

    if indicador is not None:
        a, d = _del_indicador(indicador)
        alertas.extend(a)
        descartes.extend(d)

    return Decision(
        cliente=estados.actual.cliente,
        momento_anterior=estados.anterior.momento,
        momento_actual=estados.actual.momento,
        alertas=tuple(sorted(alertas, key=lambda a: a.orden)),
        descartes=tuple(descartes),
    )
